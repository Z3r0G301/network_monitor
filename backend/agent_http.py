"""Dedicated, allowlisted HTTPS control plane for enrolled scanner agents."""

import json
import ssl
from http.server import BaseHTTPRequestHandler

from .http import TLSHTTPServer
from .agent_protocol import credential_digest


PROTOCOL_VERSION = 1
CONTROL_LEASE_SECONDS = 15
MAX_ENROLL_BODY = 4096
MAX_CONTROL_BODY = 65536
MAX_OBSERVATION_BODY = 262144


class AgentHTTPServer(TLSHTTPServer):
    """HTTPS listener whose handler contains no browser or inventory routes."""


def make_agent_handler(admin, store=None):
    """Build a machine-only handler bound to the administrative catalog."""
    class AgentHandler(BaseHTTPRequestHandler):
        def _json(self, status, payload):
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _request_json(self, maximum):
            if (self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json"
                    or self.headers.get("Transfer-Encoding")):
                raise ValueError("JSON required")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isdigit() or not 0 < int(lengths[0]) <= maximum:
                self.close_connection = True
                raise ValueError("invalid body length")
            raw = self.rfile.read(int(lengths[0]))
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError("JSON object required")
            return payload

        def _bearer_agent(self):
            value = self.headers.get("Authorization", "")
            if not value.startswith("Bearer ") or len(value) > 128:
                return None
            secret = value[7:]
            return admin.authenticate_agent(secret)

        def do_POST(self):  # noqa: N802
            if not isinstance(self.connection, ssl.SSLSocket):
                self.close_connection = True
                self._json(403, {"error": "https required"})
                return
            if self.path == "/api/agent/v1/enroll":
                try:
                    payload = self._request_json(MAX_ENROLL_BODY)
                    token = payload.get("token")
                    credential = payload.get("credential")
                    key = payload.get("idempotency_key")
                    display_name = payload.get("display_name")
                    version = payload.get("protocol_version")
                    capabilities = payload.get("capabilities")
                    if (version != PROTOCOL_VERSION or not isinstance(capabilities, list)
                            or len(capabilities) > 32
                            or any(not isinstance(item, str) or len(item) > 32 for item in capabilities)):
                        raise ValueError("unsupported agent protocol")
                    secret_hash = credential_digest(credential)
                    enrolled = admin.consume_invitation(token, key, secret_hash, display_name)
                    if not enrolled:
                        self._json(401, {"error": "invitation invalid or expired"})
                        return
                    self._json(200, {"agent_id": enrolled["agent_id"],
                                     "display_name": enrolled["display_name"],
                                     "protocol_version": PROTOCOL_VERSION,
                                     "replayed": enrolled["replayed"]})
                except (ValueError, TypeError, json.JSONDecodeError):
                    self._json(400, {"error": "invalid enrollment"})
                return

            if self.path == "/api/agent/v1/control":
                agent = self._bearer_agent()
                if not agent:
                    self.close_connection = True
                    self._json(401, {"error": "agent authentication required"})
                    return
                try:
                    payload = self._request_json(MAX_CONTROL_BODY)
                    desired = admin.get_agent_control_config(agent["agent_id"])
                    if not desired:
                        self._json(503, {"error": "agent configuration is not authorized for execution"})
                        return
                    ok = admin.record_agent_control(
                        agent["agent_id"], payload.get("reported_revision"),
                        payload.get("protocol_version"), payload.get("capabilities"),
                        payload.get("scan_status"),
                    )
                    if not ok:
                        self._json(400, {"error": "invalid agent control state"})
                        return
                    self._json(200, {
                        "agent_id": agent["agent_id"],
                        "protocol_version": PROTOCOL_VERSION,
                        "lease_seconds": CONTROL_LEASE_SECONDS,
                        "config": {"revision": desired["revision"], **desired["config"]},
                    })
                except (ValueError, TypeError, json.JSONDecodeError):
                    self._json(400, {"error": "invalid agent control request"})
                return

            if self.path == "/api/agent/v1/observations":
                agent = self._bearer_agent()
                if not agent:
                    self._json(401, {"error": "agent authentication required"})
                    return
                if store is None:
                    self._json(503, {"error": "observation store unavailable"})
                    return
                try:
                    payload = self._request_json(MAX_OBSERVATION_BODY)
                    revision = payload.get("revision")
                    desired = admin.get_agent_applied_config(agent["agent_id"])
                    if (not desired or isinstance(revision, bool) or not isinstance(revision, int)
                            or revision < 1 or revision > desired["revision"]):
                        self._json(409, {"error": "agent configuration revision changed"})
                        return
                    result = store.ingest_agent_observations(agent["agent_id"], payload.get("boot_id"),
                        payload.get("observations"), desired["revision"])
                    self._json(200, result)
                except (ValueError, TypeError, json.JSONDecodeError):
                    self._json(400, {"error": "invalid observation batch"})
                return

            if self.path == "/api/agent/v1/telemetry":
                agent = self._bearer_agent()
                if not agent:
                    self._json(401, {"error": "agent authentication required"})
                    return
                if store is None:
                    self._json(503, {"error": "telemetry store unavailable"})
                    return
                try:
                    payload=self._request_json(MAX_OBSERVATION_BODY)
                    revision=payload.get("revision")
                    desired=admin.get_agent_applied_config(agent["agent_id"])
                    if (not desired or isinstance(revision,bool) or not isinstance(revision,int)
                            or revision<1 or revision>desired["revision"]):
                        self._json(409,{"error":"agent configuration revision changed"})
                        return
                    result=store.ingest_agent_telemetry(agent["agent_id"],payload.get("boot_id"),
                        payload.get("events"),desired["revision"])
                    self._json(200,result)
                except (ValueError,TypeError,json.JSONDecodeError):
                    self._json(400,{"error":"invalid probe telemetry"})
                return

            self._json(404, {"error": "not found"})

        def do_GET(self):  # noqa: N802
            self._json(404, {"error": "not found"})

        def do_PUT(self):  # noqa: N802
            self._json(404, {"error": "not found"})

        def do_DELETE(self):  # noqa: N802
            self._json(404, {"error": "not found"})

        def log_message(self, fmt, *args):
            # Credentials and one-use tokens must never enter access logs.
            return

    return AgentHandler
