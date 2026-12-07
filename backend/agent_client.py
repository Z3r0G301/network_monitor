"""Pinned HTTPS client and private durable state for a remote scanner."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import tempfile
import threading
from urllib.parse import urlsplit

from .agent_protocol import parse_invitation_token, credential_digest, generate_agent_credential


class AgentState:
    """Strict 0600 JSON state; edits are replaced atomically under a lock."""

    MAX_OUTBOX_ITEMS = 10000
    PAUSE_OUTBOX_ITEMS = 9000
    MAX_STATE_BYTES = 16 * 1024 * 1024

    def __init__(self, path, data):
        self.path = Path(path)
        self.data = data
        self.lock = threading.RLock()

    @classmethod
    def create(cls, path, server_url, fingerprint, credential=None, idempotency_key=None, token=None):
        parsed = urlsplit(server_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("server URL must be an HTTPS origin")
        pin = str(fingerprint).lower()
        if len(pin) != 64 or any(char not in "0123456789abcdef" for char in pin):
            raise ValueError("invalid server certificate fingerprint")
        if token is not None and parse_invitation_token(token)["cert_fingerprint"] != pin:
            raise ValueError("invitation certificate pin mismatch")
        if credential is not None:
            credential_digest(credential)
        instance = cls(path, {"schema": 1, "server_url": server_url.rstrip("/"), "fingerprint": pin,
            "credential": credential or generate_agent_credential(),
            "idempotency_key": idempotency_key or secrets.token_urlsafe(16),
            "invitation": token, "agent_id": None, "display_name": None,
            "boot_id": secrets.token_urlsafe(18), "next_sequence": 1, "outbox": [],
            "config": None})
        instance.save()
        return instance

    @classmethod
    def load(cls, path):
        target = Path(path)
        mode = target.stat().st_mode & 0o777
        if mode & 0o077:
            raise PermissionError("agent state must be private (mode 0600)")
        data = json.loads(target.read_text(encoding="utf-8"))
        required = {"schema", "server_url", "fingerprint", "credential", "idempotency_key",
                    "invitation", "agent_id", "display_name", "boot_id", "next_sequence", "outbox", "config"}
        if not isinstance(data, dict) or set(data) != required or data["schema"] != 1:
            raise ValueError("unsupported or invalid agent state")
        credential_digest(data["credential"])
        return cls(target, data)

    def save(self):
        with self.lock:
            created_parent = not self.path.parent.exists()
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if created_parent:
                os.chmod(self.path.parent, 0o700)
            payload = json.dumps(self.data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            if len(payload) > self.MAX_STATE_BYTES:
                raise RuntimeError("agent state reached its storage limit")
            descriptor, temporary = tempfile.mkstemp(prefix=".agent-state-", suffix=".tmp", dir=self.path.parent)
            try:
                os.fchmod(descriptor, 0o600)
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
                os.chmod(self.path, 0o600)
                directory_fd = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def enqueue_observation(self, observation):
        with self.lock:
            if len(self.data["outbox"]) >= self.MAX_OUTBOX_ITEMS:
                raise RuntimeError("agent observation outbox is full")
            sequence = self.data["next_sequence"]
            self.data["next_sequence"] += 1
            self.data["outbox"].append({"sequence": sequence, **observation})
            try:
                self.save()
            except BaseException:
                self.data["outbox"].pop()
                self.data["next_sequence"] -= 1
                raise
            return sequence

    def can_probe(self):
        """Pause new probes with reserve space for work already in flight."""
        with self.lock:
            if len(self.data["outbox"]) >= self.PAUSE_OUTBOX_ITEMS:
                return False
            try:
                return not self.path.exists() or self.path.stat().st_size < self.MAX_STATE_BYTES * 0.8
            except OSError:
                return False

    def pending_observations(self, limit=100):
        with self.lock:
            return [dict(row) for row in self.data["outbox"][:limit]]

    def acknowledge(self, results):
        with self.lock:
            accepted = {item["sequence"] for item in results if item.get("status") in ("applied", "duplicate", "rejected")}
            if any(item.get("status") == "conflict" for item in results):
                raise RuntimeError("server reported conflicting observation sequence")
            self.data["outbox"] = [item for item in self.data["outbox"] if item["sequence"] not in accepted]
            self.save()


class AgentClient:
    """One HTTPS connection is pin-checked before a bearer is ever sent."""

    def __init__(self, server_url, fingerprint, timeout=5):
        parsed = urlsplit(server_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("server URL must be an HTTPS origin")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.fingerprint = str(fingerprint).lower()
        if len(self.fingerprint) != 64 or any(char not in "0123456789abcdef" for char in self.fingerprint):
            raise ValueError("invalid server certificate fingerprint")
        self.timeout = timeout

    def _verify_peer_certificate(self, certificate):
        actual = hashlib.sha256(certificate).hexdigest()
        if not secrets.compare_digest(actual, self.fingerprint):
            raise ValueError("server certificate pin mismatch")

    def request(self, method, path, payload, credential=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(self.host, self.port, context=context, timeout=self.timeout)
        try:
            connection.connect()
            self._verify_peer_certificate(connection.sock.getpeercert(binary_form=True))
            headers = {"Content-Type": "application/json", "Connection": "close"}
            if credential:
                headers["Authorization"] = "Bearer " + credential
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            result = json.loads(response.read() or b"{}")
            return response.status, result
        finally:
            connection.close()

    def enroll(self, state, display_name):
        if not state.data.get("invitation"):
            if state.data.get("agent_id"):
                return state.data["agent_id"]
            raise ValueError("no invitation is saved; create a new one on the server")
        payload = {"token": state.data["invitation"], "idempotency_key": state.data["idempotency_key"],
                   "credential": state.data["credential"], "display_name": display_name,
                   "protocol_version": 1, "capabilities": ["icmp", "arp", "tcp"]}
        status, response = self.request("POST", "/api/agent/v1/enroll", payload)
        if status != 200:
            raise RuntimeError("agent enrollment failed: " + str(response.get("error", status)))
        state.data["agent_id"] = response["agent_id"]
        state.data["display_name"] = response["display_name"]
        state.data["invitation"] = None
        state.save()
        return state.data["agent_id"]

    def control(self, state, reported_revision=1, scan_status="IDLE"):
        status, response = self.request("POST", "/api/agent/v1/control", {
            "reported_revision": reported_revision, "protocol_version": 1,
            "capabilities": ["icmp", "arp", "tcp"], "scan_status": scan_status,
        }, state.data["credential"])
        if status != 200:
            raise RuntimeError("agent control failed: " + str(response.get("error", status)))
        return response

    def flush_outbox(self, state, revision):
        rows = state.pending_observations(100)
        if not rows:
            return 0
        status, response = self.request("POST", "/api/agent/v1/observations", {
            "boot_id": state.data["boot_id"], "revision": revision, "observations": rows,
        }, state.data["credential"])
        if status != 200:
            raise RuntimeError("observation delivery failed: " + str(response.get("error", status)))
        state.acknowledge(response.get("results", []))
        return len(rows)

    def send_telemetry(self, state, revision, events):
        """Send a small live probe batch; telemetry is ephemeral, observations are durable."""
        if not events:
            return 0
        status,response=self.request("POST","/api/agent/v1/telemetry",{
            "boot_id":state.data["boot_id"],"revision":revision,"events":events,
        },state.data["credential"])
        if status!=200:
            raise RuntimeError("probe telemetry delivery failed: "+str(response.get("error",status)))
        return sum(item.get("status")=="applied" for item in response.get("results",[]))
