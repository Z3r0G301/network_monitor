"""Servidor HTTP y contrato JSON del monitor."""

import json
import logging
import sqlite3
import ssl
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .store import utc_iso
from .admin import AdminStore
from .config import RuntimeConfig
from .scopes import ScopeSpec


def event_matches_scope(scope_id, event):
    """Returns true only for telemetry explicitly produced by one scope."""
    return bool(scope_id and isinstance(event, dict) and event.get("scope_id") == scope_id)


def probe_event_matches_agent(agent_id, scope_ids, event):
    """Returns true only for probe telemetry owned by the requested agent."""
    return bool(
        agent_id and isinstance(event, dict)
        and event.get("agent_id") == agent_id
        and event.get("scope_id") in scope_ids
    )


def make_handler(store, static_dir, config=None, admin=None, auth=None, monitor=None, coordinator=None):
    """Crea un handler ligado a una instancia concreta de HostStore."""
    class Handler(BaseHTTPRequestHandler):
        """Expone la API de estado y los recursos estáticos del frontend."""

        def _json(self, status, payload, headers=None):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _auth_session(self):
            # Even if a handler is accidentally mounted on plain HTTP, it
            # cannot create/use an administrative session or perform writes.
            if not auth or not admin or not isinstance(self.connection, ssl.SSLSocket) or not auth.host_ok(self.headers):
                return None
            return auth.session(self.headers)

        def _request_json(self):
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json" or self.headers.get("Transfer-Encoding"):
                raise ValueError("JSON required")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isdigit() or not 0 < int(lengths[0]) <= 4096:
                self.close_connection = True
                raise ValueError("invalid body length")
            payload = json.loads(self.rfile.read(int(lengths[0])))
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
            return payload

        def _asset(self, name, content_type):
            body = (static_dir / name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _agent_summary(self, agent, owned, runtime_config, local_status):
            summary = dict(agent)
            summary.update({
                "scope_count": len(owned),
                "enabled_scope_count": sum(bool(scope.enabled) for scope in owned),
            })
            if agent["kind"] == "local":
                summary.update({
                    "health": local_status.get("scan_status", "UNKNOWN"),
                    "scan_status": local_status.get("scan_status", "UNKNOWN"),
                    "applied_revision": getattr(runtime_config, "revision", None),
                    "desired_revision": getattr(runtime_config, "revision", None),
                })
            else:
                remote = admin.get_agent_status(agent["agent_id"])
                if remote:
                    summary.update(remote)
                else:
                    summary.update({"health": "NOT_CONNECTED", "scan_status": "UNKNOWN",
                                    "desired_revision": None, "applied_revision": None})
            return summary

        def do_GET(self):  # noqa: N802
            request = urllib.parse.urlsplit(self.path)
            path = request.path
            query = urllib.parse.parse_qs(request.query, keep_blank_values=True)
            # Scope edits are applied by the coordinator. Do not keep serving
            # the bootstrap configuration after a successful atomic revision.
            runtime_config = coordinator.config() if coordinator else config
            scopes = tuple(getattr(runtime_config, "scopes", ()))
            selected_scope_id = query.get("scope_id", [None])[-1]
            selected_scope = None
            if scopes:
                selected_scope = next((scope for scope in scopes if scope.id == selected_scope_id), None) if selected_scope_id else next((scope for scope in scopes if scope.enabled), None)
                if selected_scope_id and selected_scope is None:
                    self._json(404, {"error": "scope not found"})
                    return
            if path == "/api/auth/session":
                try:
                    current = self._auth_session()
                    self._json(200, {"configured": bool(auth and admin and admin.has_admin()), "authenticated": bool(current), "csrf_token": current[1]["csrf"] if current else None})
                except sqlite3.Error:
                    self._json(503, {"error":"authentication unavailable"})
                return
            if path == "/api/agents":
                if not admin:
                    self._json(503, {"error": "agent catalog unavailable"})
                    return
                status_snapshot = monitor.status_snapshot() if monitor else {}
                summaries = []
                registered_agents = admin.list_agents()
                for agent in registered_agents:
                    owned = [scope for scope in scopes if scope.collector_id == agent["agent_id"]]
                    summaries.append(self._agent_summary(agent, owned, runtime_config, status_snapshot))
                self._json(200, {"agents": summaries})
                return
            if path == "/api/overview":
                if not admin:
                    self._json(503, {"error": "agent catalog unavailable"})
                    return
                status_snapshot = monitor.status_snapshot() if monitor else {}
                summaries = []
                registered_agents = admin.list_agents()
                for agent in registered_agents:
                    owned = [scope for scope in scopes if scope.collector_id == agent["agent_id"]]
                    summaries.append(self._agent_summary(agent, owned, runtime_config, status_snapshot))
                activity = []
                for agent in registered_agents:
                    activity.extend(store.scoped_activity(agent_id=agent["agent_id"], limit=50))
                activity.sort(key=lambda event:(event.get("timestamp") or 0,event.get("event_id") or 0),reverse=True)
                self._json(200, {"agents": summaries, "activity": activity[:50]})
                return
            if path.startswith("/api/agents/"):
                parts = path.strip("/").split("/")
                agent_id = urllib.parse.unquote(parts[2]) if len(parts) >= 3 else ""
                if not admin:
                    self._json(503, {"error": "agent catalog unavailable"})
                    return
                agent = admin.get_agent(agent_id)
                if agent is None:
                    self._json(404, {"error": "agent not found"})
                    return
                owned = [scope for scope in scopes if scope.collector_id == agent_id]
                if len(parts) == 3:
                    status_snapshot = monitor.status_snapshot() if monitor else {}
                    self._json(200, {
                        "agent": self._agent_summary(agent, owned, runtime_config, status_snapshot),
                        "scopes": [scope.public_dict() for scope in owned],
                    })
                    return
                view = parts[3] if len(parts) == 4 else ""
                requested_scope_id = query.get("scope_id", [None])[-1]
                requested_scope = next((scope for scope in owned if scope.id == requested_scope_id), None) if requested_scope_id else None
                if requested_scope_id and requested_scope is None:
                    self._json(404, {"error": "scope not found"})
                    return
                if view == "state":
                    selected = requested_scope or next((scope for scope in owned if scope.enabled), None)
                    now = time.time()
                    snapshot = monitor.status_snapshot() if monitor else {"cycle_id": 0, "scanning": False, "scan_status": "UNKNOWN", "heartbeat_at": None, "heartbeat_at_iso": None, "last_probe_activity_at": None, "last_probe_activity_at_iso": None, "stale_after_seconds": 15, "last_error": None, "recent_probes": []}
                    snapshot = dict(snapshot)
                    snapshot["recent_probes"] = [
                        probe for probe in snapshot.get("recent_probes", [])
                        if selected is not None and probe.get("agent_id") == agent_id
                        and probe.get("scope_id") == selected.id
                    ]
                    payload = {"generated_at": now, "generated_at_iso": utc_iso(now),
                               "agent_id": agent_id, "agent": snapshot,
                               "scopes": [scope.public_dict() for scope in owned],
                               "selected_scope_id": selected.id if selected else None,
                               "network": str(selected.network) if selected else None,
                               "hosts": store.active_hosts(selected.id) if selected else [],
                               "events": store.events(selected.id) if selected else []}
                    self._json(200, payload)
                    return
                if view == "events":
                    self._json(200, {"agent_id": agent_id,
                                     "events": store.scoped_activity(agent_id=agent_id, scope_id=requested_scope_id, limit=200)})
                    return
                self._json(404, {"error": "agent endpoint not found"})
                return
            if path == "/api/probes/stream":
                if not monitor:
                    self._json(503, {"error": "probe telemetry unavailable"})
                    return
                requested_agent_id = query.get("agent_id", [None])[-1]
                requested_scope_id = query.get("scope_id", [None])[-1]
                agent_scope_ids = None
                if requested_agent_id is not None:
                    if not admin or admin.get_agent(requested_agent_id) is None:
                        self._json(404, {"error": "agent not found"})
                        return
                    agent_scopes = [scope for scope in scopes if scope.collector_id == requested_agent_id]
                    agent_scope_ids = {scope.id for scope in agent_scopes}
                    if requested_scope_id is not None and requested_scope_id not in agent_scope_ids:
                        self._json(404, {"error": "scope not found"})
                        return
                    if requested_scope_id is not None:
                        agent_scope_ids = {requested_scope_id}
                try:
                    cursor = int(self.headers.get("Last-Event-ID", "0") or 0)
                except ValueError:
                    cursor = 0
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                deadline = time.monotonic() + 30
                try:
                    while time.monotonic() < deadline:
                        events = monitor.probe_events_since(cursor, timeout=1)
                        if not events:
                            self.wfile.write(b": keep-alive\n\n")
                            self.wfile.flush()
                            continue
                        for event in events:
                            cursor = event["event_id"]
                            if requested_agent_id is not None and not probe_event_matches_agent(requested_agent_id, agent_scope_ids, event):
                                continue
                            if requested_agent_id is None and selected_scope is not None and not event_matches_scope(selected_scope.id, event):
                                continue
                            event_type = event.get("type", "probe")
                            body = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
                            self.wfile.write(f"id: {cursor}\nevent: {event_type}\ndata: {body}\n\n".encode())
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return
            if path == "/api/state":
                now = time.time()
                agent = monitor.status_snapshot() if monitor else {"cycle_id": 0, "scanning": False, "scan_status": "UNKNOWN", "heartbeat_at": None, "heartbeat_at_iso": None, "last_probe_activity_at": None, "last_probe_activity_at_iso": None, "stale_after_seconds": 15, "last_error": None, "recent_probes": []}
                if selected_scope is not None:
                    self._json(200, {"generated_at": now, "generated_at_iso": utc_iso(now),
                                     "network": str(selected_scope.network),
                                     "scopes": [scope.public_dict() for scope in scopes],
                                     "selected_scope_id": selected_scope.id, "agent": agent,
                                     "hosts": store.active_hosts(selected_scope.id),
                                     "events": store.events(selected_scope.id)})
                    return
                self._json(200, {"generated_at": now, "generated_at_iso": utc_iso(now), "network": store.network, "agent": agent, "hosts": store.active_hosts(), "events": store.events()})
                return
            if path == "/api/config":
                snapshot = runtime_config.public_snapshot() if runtime_config else {"read_only": True, "timestamp_storage": "UTC", "network": store.network}
                snapshot["administration"] = AdminStore.unavailable_snapshot()
                if admin:
                    try:
                        snapshot["administration"] = admin.public_snapshot(runtime_config)
                    except (sqlite3.Error, ValueError, TypeError, OverflowError, OSError):
                        # A failed diagnostic read must leave the public runtime
                        # settings usable, without serializing the exception.
                        pass
                self._json(200, snapshot)
                return
            if path.startswith("/agents/"):
                parts = path.strip("/").split("/")
                agent_id = urllib.parse.unquote(parts[1]) if len(parts) >= 2 else ""
                view = parts[2] if len(parts) == 3 else None
                valid_views = {"hosts", "scopes", "topology", "events", "configuration"}
                if len(parts) not in (2, 3) or (view is not None and view not in valid_views):
                    self.send_error(404)
                    return
                if not admin or admin.get_agent(agent_id) is None:
                    self.send_error(404)
                    return
                if view == "hosts":
                    self._asset("agent-hosts.html", "text/html; charset=utf-8")
                    return
                if view == "scopes":
                    self._asset("agent-scopes.html", "text/html; charset=utf-8")
                    return
                if view == "topology":
                    self._asset("topology.html", "text/html; charset=utf-8")
                    return
                if view == "events":
                    self._asset("agent-events.html", "text/html; charset=utf-8")
                    return
                if view == "configuration":
                    self._asset("agent-config.html", "text/html; charset=utf-8")
                    return
                self._asset("agent.html", "text/html; charset=utf-8")
                return
            if path == "/topology":
                target = "/agents/local/topology"
                if query.get("scope_id", [None])[-1]:
                    target += "?scope_id=" + urllib.parse.quote(query["scope_id"][-1], safe="")
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            assets = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"), "/agents": ("agents.html", "text/html; charset=utf-8"), "/settings": ("settings.html", "text/html; charset=utf-8"), "/agents.js": ("agents.js", "text/javascript; charset=utf-8"), "/overview.js": ("overview.js", "text/javascript; charset=utf-8"), "/agent-context.js": ("agent-context.js", "text/javascript; charset=utf-8"), "/agent-shell.js": ("agent-shell.js", "text/javascript; charset=utf-8"), "/agent-scopes.js": ("agent-scopes.js", "text/javascript; charset=utf-8"), "/agent-events.js": ("agent-events.js", "text/javascript; charset=utf-8"), "/agent-config.js": ("agent-config.js", "text/javascript; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/settings.js": ("settings.js", "text/javascript; charset=utf-8"), "/topology.js": ("topology.js", "text/javascript; charset=utf-8"), "/topology-page.js": ("topology-page.js", "text/javascript; charset=utf-8"), "/query-engine.js": ("query-engine.js", "text/javascript; charset=utf-8"), "/styles.css": ("styles.css", "text/css; charset=utf-8")}
            if path in assets:
                self._asset(*assets[path])
                return
            self.send_error(404)

        def do_PUT(self):  # noqa: N802
            request = urllib.parse.urlsplit(self.path)
            if request.path == "/api/config/scopes":
                current = self._auth_session()
                if not current:
                    self._json(401, {"error":"authentication required"}); return
                if not auth.origin_ok(self.headers) or not auth.csrf_ok(self.headers, current[1]):
                    self._json(403, {"error":"forbidden"}); return
                if coordinator is None:
                    self._json(503, {"error":"runtime unavailable"}); return
                try:
                    payload = self._request_json()
                    candidate = RuntimeConfig(1, tuple(ScopeSpec.from_mapping(scope) for scope in payload["scopes"]), int(payload["global_workers"]), int(payload["retention_seconds"]))
                    revision = admin.request_runtime_config(current[1]["username"], candidate)
                    desired = RuntimeConfig(revision, candidate.scopes, candidate.global_workers, candidate.retention_seconds)
                    result = coordinator.apply(revision, desired)
                    self._json(200 if result.applied else 409, {"revision":revision,"applied":result.applied,"code":result.code})
                except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
                    # Typed validation errors are safe field-level guidance;
                    # do not return internal exceptions from later operations.
                    self._json(400, {"error":str(error) or "invalid runtime configuration"})
                return
            prefix, suffix = "/api/hosts/", "/description"
            if not (request.path.startswith(prefix) and request.path.endswith(suffix)):
                self.send_error(404)
                return
            identity_key = urllib.parse.unquote(request.path[len(prefix):-len(suffix)])
            current = self._auth_session()
            if not current:
                self._json(401, {"error": "authentication required"})
                return
            if not auth.origin_ok(self.headers) or not auth.csrf_ok(self.headers, current[1]):
                self._json(403, {"error":"forbidden"})
                return
            try:
                payload = self._request_json()
                description = payload.get("description", "")
                if not isinstance(description, str) or len(description) > 200:
                    raise ValueError
                # The two databases cannot commit atomically. Log the intent
                # before changing the host, then log the outcome if available.
                audit_subject = "host_id" if coordinator else "identity_key"
                admin.record_audit(current[1]["username"], "description_change_requested", {audit_subject:identity_key})
                if coordinator:
                    store.set_scoped_description(identity_key, description)
                else:
                    store.set_description(identity_key, description)
            except (ValueError, json.JSONDecodeError):
                self._json(400, {"error": "invalid description"})
                return
            except sqlite3.Error:
                self._json(503, {"error":"storage unavailable"})
                return
            try:
                admin.record_audit(current[1]["username"], "description_changed", {"host_id" if coordinator else "identity_key":identity_key})
            except sqlite3.Error:
                logging.getLogger(__name__).warning("Description saved; administrative outcome log unavailable")
            auth.session(self.headers, touch=True)
            self._json(200, {"ok": True, "identity_key": identity_key, "description": description.strip() or None})

        def do_POST(self):  # noqa: N802
            if self.path == "/api/auth/login":
                if not auth or not admin or not isinstance(self.connection, ssl.SSLSocket) or not auth.host_ok(self.headers) or not auth.origin_ok(self.headers) or self.headers.get("X-Requested-With") != "SOC-Settings":
                    self._json(403, {"error": "forbidden origin"}); return
                try:
                    payload = self._request_json()
                    username, password = payload.get("username"), payload.get("password")
                    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password.encode()) > 1024: raise ValueError
                    result, error = auth.login(username, password, self.client_address[0])
                    if error == "rate": self._json(429, {"error": "too many attempts"}); return
                    if error == "unavailable": self._json(503, {"error":"authentication unavailable"}); return
                    if error: self._json(401, {"error": "invalid credentials"}); return
                    token, csrf = result
                    auth.revoke(self.headers)
                    self._json(200, {"authenticated":True,"csrf_token":csrf}, {"Set-Cookie":f"{auth.COOKIE_NAME}={token}; Path=/; HttpOnly; Secure; SameSite=Strict"})
                    return
                except (ValueError, json.JSONDecodeError): self._json(400, {"error": "invalid login"}); return
            if self.path == "/api/auth/logout":
                current = self._auth_session()
                if not current: self._json(401, {"error":"authentication required"}); return
                if not auth.origin_ok(self.headers) or not auth.csrf_ok(self.headers, current[1]): self._json(403, {"error": "forbidden"}); return
                auth.logout(self.headers)
                self._json(200, {"authenticated":False}, {"Set-Cookie":f"{auth.COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"})
                return
            self.send_error(404)

        def log_message(self, fmt, *args):
            """Evita ruido de access log; systemd conserva errores no controlados."""
            return

    return Handler


def create_tls_context(tls_cert, tls_key):
    """Carga TLS antes de abrir puertos o bases; nunca degrada a HTTP."""
    if not tls_cert or not tls_key:
        raise ValueError("certificado y clave TLS son obligatorios")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    # Do not inherit a system-wide legacy cipher list. TLS 1.2 uses forward
    # secrecy + AEAD with RSA/ECDSA certificates; TLS 1.3 keeps its own suites.
    context.set_ciphers(
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"
    )
    context.set_alpn_protocols(["http/1.1"])
    # No terminal password prompt may hang systemd. Encrypted keys without
    # a separately configured password source fail closed instead.
    context.load_cert_chain(certfile=tls_cert, keyfile=tls_key, password=lambda: "")
    return context


class TLSHTTPServer(ThreadingHTTPServer):
    """HTTPS local con handshake limitado dentro del worker de cada conexión.

    Hacer el handshake en accept() bloquearía el servidor completo si un
    cliente abre TCP sin enviar TLS. Los lectores HTTP también tienen timeout.
    """
    handshake_timeout = 5

    def __init__(self, address, handler, context):
        self.tls_context = context
        super().__init__(address, handler)

    def get_request(self):
        raw, address = super().get_request()
        try:
            raw.settimeout(self.handshake_timeout)
            return self.tls_context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address
        except BaseException:
            raw.close()
            raise

    def process_request_thread(self, request, address):
        try:
            request.do_handshake()
        except OSError:
            self.shutdown_request(request)
            return
        super().process_request_thread(request, address)


def serve(store, monitor, host, port, static_dir, config=None, admin=None, auth=None, coordinator=None, tls_cert=None, tls_key=None, tls_context=None, agent_bind="0.0.0.0", agent_port=8443):
    """Arranca solo HTTPS y polling, y los detiene ordenadamente al salir."""
    context = tls_context if tls_context is not None else create_tls_context(tls_cert, tls_key)
    if context.protocol != ssl.PROTOCOL_TLS_SERVER or context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("se requiere contexto TLS de servidor con mínimo TLS 1.2")
    server = TLSHTTPServer((host, port), make_handler(store, Path(static_dir), config=config, admin=admin, auth=auth, monitor=monitor, coordinator=coordinator), context)
    agent_server = None
    agent_thread = None
    try:
        # Keep machine routes on a second listener. It has no UI, inventory,
        # SSE or browser authentication endpoints mounted on it.
        if admin is not None:
            from .agent_http import AgentHTTPServer, make_agent_handler
            agent_server = AgentHTTPServer((agent_bind, agent_port), make_agent_handler(admin, store), context)
    except BaseException:
        server.server_close()
        raise
    target = (lambda: monitor.run_runtime_forever(coordinator)) if coordinator else monitor.run_forever
    thread = __import__("threading").Thread(target=target, daemon=True, name="icmp-poller")
    thread.start()
    if agent_server is not None:
        agent_thread = __import__("threading").Thread(target=agent_server.serve_forever, daemon=True, name="agent-control-https")
        agent_thread.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        if agent_server is not None:
            agent_server.shutdown()
            agent_server.server_close()
            agent_thread.join(timeout=3)
        server.server_close()
        store.close()
        if admin:
            admin.close()

