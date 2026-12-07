"""Dedicated TLS agent API exposes no browser or inventory routes."""
import hashlib
import http.client
import json
import os
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from backend.admin import AdminStore
from backend.agent_protocol import credential_digest, generate_agent_credential
from backend.agent_http import AgentHTTPServer, make_agent_handler
from backend.http import create_tls_context
from backend.store import HostStore
from backend.config import RuntimeConfig
from backend.config import MonitorConfig
from backend.scopes import ScopeSpec
from uuid import uuid4
from backend.agent_client import AgentClient, AgentState


PROFILE = {"interval_seconds": 5, "timeout_seconds": 1, "retry_delays_seconds": [1, 2],
           "max_in_flight": 4, "discovery_rate_per_second": 10,
           "max_candidates": 16, "tcp_ports": [80, 443]}


class AgentHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert = Path(cls.tmp.name) / "agent.crt"
        cls.key = Path(cls.tmp.name) / "agent.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(cls.key), "-out", str(cls.cert), "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory()
        self.admin = AdminStore(Path(self.case.name) / "admin.sqlite3", MonitorConfig())
        self.store = HostStore(Path(self.case.name) / "hosts.sqlite3")
        certificate = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        self.fingerprint = hashlib.sha256(certificate).hexdigest()
        self.invite = self.admin.create_invitation("operator", self.fingerprint)
        self.credential = generate_agent_credential()
        self.server = AgentHTTPServer(
            ("127.0.0.1", 0), make_agent_handler(self.admin, self.store),
            create_tls_context(self.cert, self.key),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.admin.close()
        self.store.close()
        self.case.cleanup()

    def request(self, method, path, body=None, credential=None):
        context = ssl.create_default_context(cafile=self.cert)
        connection = http.client.HTTPSConnection("localhost", self.server.server_port, context=context, timeout=3)
        headers = {"Content-Type": "application/json"}
        if credential:
            headers["Authorization"] = "Bearer " + credential
        encoded = json.dumps(body).encode() if body is not None else None
        try:
            connection.request(method, path, encoded, headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            connection.close()

    def test_enrolls_over_tls_and_returns_no_bearer_secret(self):
        body = {
            "token": self.invite["token"], "idempotency_key": "i" * 22,
            "credential": self.credential, "display_name": "rack-agent",
            "protocol_version": 1, "capabilities": ["icmp", "tcp"],
        }
        status, payload = self.request("POST", "/api/agent/v1/enroll", body)
        self.assertEqual(status, 200)
        self.assertTrue(payload["agent_id"].startswith("agent-"))
        self.assertNotIn(self.credential, json.dumps(payload))
        self.assertNotIn(self.invite["token"], json.dumps(payload))
        self.assertEqual(self.admin.authenticate_agent(self.credential)["agent_id"], payload["agent_id"])

    def test_standalone_client_pins_leaf_before_enrollment_and_saves_identity(self):
        state=AgentState.create(Path(self.case.name)/"agent-state.json",
            f"https://localhost:{self.server.server_port}",self.fingerprint,
            credential=self.credential,idempotency_key="i"*22,token=self.invite["token"])
        client=AgentClient(state.data["server_url"],self.fingerprint)

        agent_id=client.enroll(state,"Pinned node")

        self.assertEqual(agent_id,self.admin.authenticate_agent(self.credential)["agent_id"])
        self.assertIsNone(state.data["invitation"])
        self.assertEqual(state.data["display_name"],"Pinned node")
        self.assertEqual(os.stat(state.path).st_mode & 0o777,0o600)

    def test_control_renews_lease_returns_only_agent_config_and_heartbeat_uses_server_time(self):
        enrolled = self.enroll()
        status, payload = self.request("POST", "/api/agent/v1/control", {
            "reported_revision": 1, "protocol_version": 1,
            "capabilities": ["icmp"], "scan_status": "IDLE",
        }, self.credential)
        self.assertEqual(status, 200)
        self.assertEqual(payload["agent_id"], enrolled["agent_id"])
        self.assertEqual(payload["lease_seconds"], 15)
        self.assertEqual(payload["config"]["scopes"], [])
        self.assertNotIn("credential", json.dumps(payload).lower())
        summary = self.admin.get_agent_status(enrolled["agent_id"])
        self.assertIsNotNone(summary["last_seen"])
        self.assertEqual(summary["health"], "HEALTHY")

    def test_failed_global_revision_is_never_authorized_for_remote_control(self):
        enrolled = self.enroll()
        scope = ScopeSpec.from_mapping({"id": str(uuid4()), "slug": "failed", "name": "Failed",
            "cidr": "198.51.100.0/29", "mode": "l3", "collector_id": enrolled["agent_id"],
            "interface": "eth0", "methods": ["icmp"], "enabled": True, "probe_profile": PROFILE})
        revision = self.admin.request_runtime_config("operator", RuntimeConfig(1, (scope,), 48, 900))
        self.admin.mark_config_failed(revision, "runtime")
        self.assertIsNone(self.admin.get_agent_control_config(enrolled["agent_id"]))
        self.assertIsNone(self.admin.get_agent_applied_config(enrolled["agent_id"]))
        status, _ = self.request("POST", "/api/agent/v1/control", {
            "reported_revision": 1, "protocol_version": 1,
            "capabilities": ["icmp"], "scan_status": "IDLE",
        }, self.credential)
        self.assertEqual(status, 503)
        self.assertIsNone(self.admin.get_agent_status(enrolled["agent_id"])["last_seen"])

    def test_identical_scope_retry_after_failed_global_revision_gets_a_new_agent_revision(self):
        enrolled = self.enroll()
        agent_id = enrolled["agent_id"]
        scope = ScopeSpec.from_mapping({"id": str(uuid4()), "slug": "retry", "name": "Retry",
            "cidr": "198.51.100.0/29", "mode": "l3", "collector_id": agent_id,
            "interface": "eth0", "methods": ["icmp"], "enabled": False, "probe_profile": PROFILE})
        first_global = self.admin.request_runtime_config("operator", RuntimeConfig(1, (scope,), 48, 900))
        first_agent_revision = self.admin.get_agent_runtime_config(agent_id)["revision"]
        self.admin.mark_config_failed(first_global, "runtime")
        self.assertIsNone(self.admin.get_agent_control_config(agent_id))

        second_global = self.admin.request_runtime_config("operator", RuntimeConfig(1, (scope,), 48, 900))
        retry = self.admin.get_agent_runtime_config(agent_id)

        self.assertGreater(retry["revision"], first_agent_revision)
        self.assertEqual(retry["global_revision"], second_global)
        self.assertEqual(retry["status"], "pending")
        self.admin.mark_config_applied(second_global)
        self.assertEqual(self.admin.get_agent_control_config(agent_id)["revision"], retry["revision"])

    def test_replay_is_idempotent_and_machine_listener_has_no_user_routes(self):
        enrolled = self.enroll()
        repeated = self.enroll()
        self.assertEqual(enrolled["agent_id"], repeated["agent_id"])
        status, _ = self.request("GET", "/api/state", credential=self.credential)
        self.assertEqual(status, 404)
        status, _ = self.request("GET", "/api/agents", credential=self.credential)
        self.assertEqual(status, 404)

    def test_missing_or_revoked_bearer_cannot_get_control_or_refresh_status(self):
        enrolled = self.enroll()
        status, _ = self.request("POST", "/api/agent/v1/control", {
            "reported_revision": 1, "protocol_version": 1,
            "capabilities": [], "scan_status": "IDLE",
        }, "ag1." + "x" * 43)
        self.assertEqual(status, 401)
        self.assertTrue(self.admin.revoke_agent(enrolled["agent_id"], "operator"))
        before = self.admin.get_agent_status(enrolled["agent_id"])["last_seen"]
        status, _ = self.request("POST", "/api/agent/v1/control", {
            "reported_revision": 1, "protocol_version": 1,
            "capabilities": [], "scan_status": "IDLE",
        }, self.credential)
        self.assertEqual(status, 401)
        self.assertEqual(self.admin.get_agent_status(enrolled["agent_id"])["last_seen"], before)

    def test_observation_endpoint_authenticates_and_deduplicates_after_lost_ack(self):
        enrolled = self.enroll()
        agent_id = enrolled["agent_id"]
        scope = ScopeSpec.from_mapping({"id": str(uuid4()), "slug": "remote", "name": "Remote LAN",
            "cidr": "198.51.100.0/29", "mode": "l3", "collector_id": agent_id,
            "interface": "eth0", "methods": ["icmp"], "enabled": True, "probe_profile": PROFILE})
        global_revision = self.admin.request_runtime_config("operator", RuntimeConfig(1, (scope,), 48, 900))
        self.admin.mark_config_applied(global_revision)
        agent_config = self.admin.get_agent_runtime_config(agent_id)
        self.admin.record_agent_control(agent_id, agent_config["revision"], 1, ["icmp"], "IDLE")
        self.store.apply_scopes((scope,), agent_config["revision"])
        body = {"boot_id": "boot-12345678", "revision": agent_config["revision"], "observations": [
            {"sequence": 1, "scope_id": scope.id, "revision": agent_config["revision"],
             "ip": "198.51.100.2", "method": "icmp", "target": "198.51.100.2",
             "is_up": True, "latency_ms": 2.4, "observed_at": 1_800_000_000},
        ]}
        # Use the same observation timestamp as the bounded server test clock.
        body["observations"][0]["observed_at"] = __import__("time").time()

        status, first = self.request("POST", "/api/agent/v1/observations", body, self.credential)
        repeated_status, repeated = self.request("POST", "/api/agent/v1/observations", body, self.credential)

        self.assertEqual(status, 200)
        self.assertEqual(first["results"][0]["status"], "applied")
        self.assertEqual(repeated_status, 200)
        self.assertEqual(repeated["results"][0]["status"], "duplicate")
        self.assertEqual(len(self.store.events(scope.id)), 1)

    def test_agent_telemetry_endpoint_accepts_only_current_owned_scope_events(self):
        enrolled=self.enroll(); agent_id=enrolled["agent_id"]
        scope=ScopeSpec.from_mapping({"id":str(uuid4()),"slug":"remote","name":"Remote LAN",
            "cidr":"198.51.100.0/29","mode":"l3","collector_id":agent_id,"interface":"eth0",
            "methods":["icmp"],"enabled":True,"probe_profile":PROFILE})
        global_revision=self.admin.request_runtime_config("operator",RuntimeConfig(1,(scope,),48,900))
        self.admin.mark_config_applied(global_revision)
        revision=self.admin.get_agent_runtime_config(agent_id)["revision"]
        self.admin.record_agent_control(agent_id,revision,1,["icmp"],"IDLE")
        self.store.apply_scopes((scope,),revision)
        now=time.time()
        event={"client_event_id":"boot-12345678:probe-1:probe_started","probe_id":"probe-1",
            "scope_id":scope.id,"config_revision":revision,"type":"probe_started","ip":"198.51.100.2",
            "method":"icmp","target":"198.51.100.2","started_at":now}
        status,result=self.request("POST","/api/agent/v1/telemetry",{
            "boot_id":"boot-12345678","revision":revision,"events":[event]},self.credential)
        duplicate_status,duplicate=self.request("POST","/api/agent/v1/telemetry",{
            "boot_id":"boot-12345678","revision":revision,"events":[event]},self.credential)
        self.assertEqual(status,200)
        self.assertEqual(result["results"][0]["status"],"applied")
        self.assertEqual(duplicate_status,200)
        self.assertEqual(duplicate["results"][0]["status"],"duplicate")
        live=self.store.recent_agent_probes(agent_id,scope.id,now=now)
        self.assertEqual([item["probe_id"] for item in live],["probe-1"])

    def enroll(self):
        status, payload = self.request("POST", "/api/agent/v1/enroll", {
            "token": self.invite["token"], "idempotency_key": "i" * 22,
            "credential": self.credential, "display_name": "rack-agent",
            "protocol_version": 1, "capabilities": ["icmp"],
        })
        self.assertEqual(status, 200)
        return payload


if __name__ == "__main__":
    unittest.main()
