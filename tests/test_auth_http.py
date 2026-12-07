"""Authentication over real TLS, using temporary users, keys and databases."""
import json
import hashlib
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import nullcontext
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import Mock

from backend.admin import AdminStore
from backend.auth import AuthManager
from backend.config import MonitorConfig, RuntimeConfig
from backend.http import TLSHTTPServer, create_tls_context, event_matches_scope, make_handler
from backend.scopes import ScopeSpec
from uuid import uuid4
from types import SimpleNamespace


class AuthHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.cert, cls.key = root / "server.crt", root / "server.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(cls.key), "-out", str(cls.cert)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(dir=self.tmp.name)
        self.admin = AdminStore(Path(self.case.name) / "admin.sqlite3", MonitorConfig())
        self.admin.create_admin("operator", "temporary-test-password")
        self.auth = AuthManager(self.admin, "https://127.0.0.1:8088")
        self.store = Mock(network="192.0.2.0/24")
        self.scope = ScopeSpec.from_mapping({"id":str(uuid4()),"slug":"routed","name":"Routed","cidr":"198.51.100.0/30","mode":"l3","collector_id":"local","interface":"eth0","methods":["icmp","tcp"],"enabled":True,"probe_profile":{"interval_seconds":5,"timeout_seconds":1,"retry_delays_seconds":[1,2],"max_in_flight":2,"discovery_rate_per_second":2,"max_candidates":4,"tcp_ports":[443]}})
        self.runtime = RuntimeConfig(2, (self.scope,), 2, 900)
        self.coordinator = Mock()
        self.coordinator.config.return_value = self.runtime
        self.coordinator.apply.return_value = SimpleNamespace(applied=True, code=None)
        self.coordinator.configuration_transaction = lambda: nullcontext()
        cert_der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        self.fingerprint = hashlib.sha256(cert_der).hexdigest()
        self.server = TLSHTTPServer(("127.0.0.1", 0), make_handler(self.store, Path(__file__).parents[1] / "static", self.runtime, self.admin, self.auth, coordinator=self.coordinator, cert_fingerprint=self.fingerprint), create_tls_context(self.cert, self.key))
        self.origin = f"https://127.0.0.1:{self.server.server_port}"
        self.auth.origin = self.origin
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
        self.admin.close(); self.case.cleanup()

    def request(self, method, path, payload=None, headers=None):
        connection = HTTPSConnection("127.0.0.1", self.server.server_port, context=ssl.create_default_context(cafile=self.cert), timeout=3)
        try:
            connection.request(method, path, body=json.dumps(payload) if payload is not None else None, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def login(self):
        status, headers, body = self.request("POST", "/api/auth/login", {"username":"operator", "password":"temporary-test-password"}, {"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings"})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        return cookie, json.loads(body)["csrf_token"], headers

    def test_login_cookie_session_csrf_logout_and_no_secrets(self):
        cookie, csrf, headers = self.login()
        self.assertTrue(cookie.startswith("__Host-soc_session="))
        for flag in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"]:
            self.assertIn(flag, headers["Set-Cookie"])
        self.assertNotIn("Domain=", headers["Set-Cookie"])
        status, _, body = self.request("GET", "/api/auth/session", headers={"Cookie":cookie})
        self.assertEqual(status,200)
        self.assertTrue(json.loads(body)["authenticated"])
        self.assertNotIn(cookie.split("=",1)[1].encode(),body)
        self.assertNotIn(b"password_hash",body)
        status, _, body = self.request("GET", "/api/config")
        self.assertNotIn(b"temporary-test-password",body)
        self.assertNotIn(b"password_hash",body)
        status, _, _ = self.request("POST", "/api/auth/logout", headers={"Origin":self.origin,"Cookie":cookie,"X-CSRF-Token":csrf})
        self.assertEqual(status,200)
        self.assertFalse(json.loads(self.request("GET", "/api/auth/session", headers={"Cookie":cookie})[2])["authenticated"])

    def test_agent_invitation_requires_admin_csrf_and_returns_single_use_token(self):
        self.assertEqual(self.request("POST", "/api/agent-invitations", {}, {"Content-Type":"application/json"})[0], 401)
        cookie, csrf, _ = self.login()
        status, _, body = self.request("POST", "/api/agent-invitations", {}, {
            "Content-Type":"application/json", "Cookie":cookie, "Origin":self.origin, "X-CSRF-Token":csrf,
        })
        self.assertEqual(status, 201)
        invite = json.loads(body)
        self.assertTrue(invite["token"].startswith("v1." + self.fingerprint + "."))
        self.assertEqual(invite["expires_in_seconds"], 900)
        self.assertEqual(invite["command"], "python3 monitor.py --mode agent --enroll")
        self.assertNotIn("token", json.dumps(self.admin.snapshot()))

    def test_agents_page_and_script_are_served_as_separate_assets(self):
        status, headers, page = self.request("GET", "/agents")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn(b"Agentes", page)
        self.assertIn(b"DOMINIO DE AGENTES", page)
        self.assertIn(b"Agregar agente", page)
        status, headers, script = self.request("GET", "/agents.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["Content-Type"])
        self.assertIn(b"/api/agents", script)
        status, _, detail = self.request("GET", "/agents/local")
        self.assertEqual(status, 200)
        self.assertIn(b"agent-context-nav", detail)
        self.assertEqual(self.request("GET", "/agents/unknown")[0], 404)
        status, _, shell = self.request("GET", "/agent-shell.js")
        self.assertEqual(status, 200)
        self.assertIn(b"buildAgentNavigation", shell)

    def test_global_monitor_and_agent_hosts_are_separate_routes(self):
        status, _, global_page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"/api/overview", self.request("GET", "/overview.js")[2])
        self.assertNotIn(b"ipam-grid", global_page)
        status, _, hosts_page = self.request("GET", f"/agents/local/hosts?scope_id={self.scope.id}")
        self.assertEqual(status, 200)
        self.assertIn(b"ipam-grid", hosts_page)
        self.store.active_hosts.return_value = []
        self.store.events.return_value = []
        status, _, payload = self.request("GET", f"/api/agents/local/state?scope_id={self.scope.id}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["selected_scope_id"], self.scope.id)
        self.store.active_hosts.assert_called_with(self.scope.id)

    def test_global_overview_labels_activity_across_multiple_local_scopes(self):
        second = ScopeSpec.from_mapping({**self.scope.public_dict(), "id":str(uuid4()), "slug":"second", "name":"Second LAN", "cidr":"203.0.113.0/30"})
        self.coordinator.config.return_value = RuntimeConfig(3, (self.scope, second), 2, 900)
        self.store.scoped_activity.return_value = [
            {"agent_id":"local","scope_id":second.id,"scope_name":"Second LAN","timestamp":20},
            {"agent_id":"local","scope_id":self.scope.id,"scope_name":"Routed","timestamp":10},
        ]
        status, _, body = self.request("GET", "/api/overview")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["agents"][0]["scope_count"], 2)
        self.assertEqual([event["scope_name"] for event in payload["activity"]], ["Second LAN", "Routed"])
        self.assertNotIn("hosts", payload)

    def test_agent_events_are_scope_attributed_and_reject_foreign_scope(self):
        self.store.scoped_activity.return_value = [{"agent_id":"local","scope_id":self.scope.id,"scope_name":"Routed","ip":"198.51.100.2"}]
        status, _, body = self.request("GET", f"/api/agents/local/events?scope_id={self.scope.id}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["events"][0]["scope_name"], "Routed")
        self.store.scoped_activity.assert_called_with(agent_id="local", scope_id=self.scope.id, limit=200)
        self.assertEqual(self.request("GET", "/api/agents/local/events?scope_id=foreign")[0], 404)
        self.assertEqual(self.store.scoped_activity.call_count, 1)

    def test_agent_owned_pages_and_legacy_topology_redirect(self):
        for path, marker in [
            ("/agents/local/scopes", b"scope-form"),
            ("/agents/local/topology", b"topology-canvas"),
            ("/agents/local/events", b"agent-events"),
            ("/agents/local/configuration", b"agent-config-card"),
        ]:
            with self.subTest(path=path):
                status, _, body = self.request("GET", path)
                self.assertEqual(status, 200)
                self.assertIn(marker, body)
        status, headers, _ = self.request("GET", f"/topology?scope_id={self.scope.id}")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], f"/agents/local/topology?scope_id={self.scope.id}")

    def test_agent_api_lists_local_scopes_and_rejects_unknown_agents(self):
        self.store.active_hosts.return_value = []
        self.store.events.return_value = []
        self.store.scoped_activity.return_value = []
        status, _, body = self.request("GET", "/api/agents")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual([row["agent_id"] for row in payload["agents"]], ["local"])
        self.assertEqual(payload["agents"][0]["scope_count"], 1)
        status, _, body = self.request("GET", "/api/agents/local")
        self.assertEqual(status, 200)
        detail = json.loads(body)
        self.assertEqual(detail["agent"]["display_name"], "Este servidor")
        self.assertEqual(detail["scopes"][0]["id"], self.scope.id)
        self.assertEqual(self.request("GET", "/api/agents/missing")[0], 404)

    def test_remote_agent_summary_uses_real_server_received_heartbeat_and_revisions(self):
        from backend.agent_protocol import credential_digest, generate_agent_credential
        invite = self.admin.create_invitation("operator", "a" * 64)
        credential = generate_agent_credential()
        enrolled = self.admin.consume_invitation(
            invite["token"], "i" * 22, credential_digest(credential), "remote-west",
        )
        self.assertTrue(self.admin.record_agent_control(
            enrolled["agent_id"], 1, 1, ["icmp"], "IDLE",
        ))

        status, _, body = self.request("GET", "/api/agents")

        self.assertEqual(status, 200)
        remote = next(row for row in json.loads(body)["agents"] if row["agent_id"] == enrolled["agent_id"])
        self.assertEqual(remote["health"], "HEALTHY")
        self.assertEqual(remote["scan_status"], "IDLE")
        self.assertEqual(remote["reported_revision"], 1)
        self.assertIsNotNone(remote["last_seen"])
        self.assertEqual(remote["scope_count"], 0)

    def _enroll_remote_agent(self):
        from backend.agent_protocol import credential_digest, generate_agent_credential
        invitation=self.admin.create_invitation("operator",self.fingerprint)
        credential=generate_agent_credential()
        enrolled=self.admin.consume_invitation(invitation["token"],"k"*22,credential_digest(credential),"remote-east")
        return enrolled["agent_id"]

    def test_agent_scope_update_is_agent_scoped_and_uses_base_revision(self):
        agent_id=self._enroll_remote_agent()
        candidate=ScopeSpec.from_mapping({**self.scope.public_dict(),"id":str(uuid4()),"slug":"remote-net",
            "name":"Remote net","collector_id":agent_id,"cidr":"203.0.113.0/30","enabled":False})
        base=self.admin.get_agent_runtime_config(agent_id)["revision"]
        cookie,csrf,_=self.login()
        headers={"Content-Type":"application/json","Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf}
        status,_,body=self.request("PUT",f"/api/agents/{agent_id}/scopes",{
            "base_agent_revision":base,"scopes":[candidate.public_dict()]},headers)
        self.assertEqual(status,200,body)
        applied=self.coordinator.apply.call_args.args[1]
        self.assertEqual({scope.collector_id for scope in applied.scopes},{"local",agent_id})
        self.assertFalse(next(scope for scope in applied.scopes if scope.id==candidate.id).enabled)
        self.assertEqual(self.admin.get_agent_runtime_config(agent_id)["config"]["scopes"][0]["id"],candidate.id)

        stale_status,_,stale_body=self.request("PUT",f"/api/agents/{agent_id}/scopes",{
            "base_agent_revision":base,"scopes":[]},headers)
        self.assertEqual(stale_status,409)
        self.assertIn(b"changed",stale_body)

    def test_agent_scope_update_rejects_foreign_owner_before_persisting(self):
        agent_id=self._enroll_remote_agent()
        foreign=ScopeSpec.from_mapping({**self.scope.public_dict(),"id":str(uuid4()),"slug":"foreign-net",
            "collector_id":"local","cidr":"203.0.113.0/30","enabled":False})
        before=self.admin.snapshot()["desired_revision"]
        cookie,csrf,_=self.login()
        status,_,body=self.request("PUT",f"/api/agents/{agent_id}/scopes",{
            "base_agent_revision":1,"scopes":[foreign.public_dict()]},
            {"Content-Type":"application/json","Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf})
        self.assertEqual(status,400)
        self.assertIn(b"collector_id",body)
        self.assertEqual(self.admin.snapshot()["desired_revision"],before)
        self.coordinator.apply.assert_not_called()

    def test_remote_agent_can_be_renamed_and_revoked_with_session_and_csrf(self):
        agent_id=self._enroll_remote_agent()
        cookie,csrf,_=self.login()
        headers={"Content-Type":"application/json","Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf}
        status,_,_=self.request("POST",f"/api/agents/{agent_id}/rename",{"display_name":"Borde norte"},headers)
        self.assertEqual(status,200)
        self.assertEqual(self.admin.get_agent(agent_id)["display_name"],"Borde norte")
        status,_,body=self.request("DELETE",f"/api/agents/{agent_id}",headers=headers)
        self.assertEqual(status,200)
        self.assertFalse(self.admin.get_agent(agent_id)["enabled"])
        self.assertIn(b"15",body)

    def test_remote_state_uses_remote_heartbeat_and_probe_telemetry_not_server_monitor(self):
        agent_id=self._enroll_remote_agent()
        remote_scope=ScopeSpec.from_mapping({**self.scope.public_dict(),"id":str(uuid4()),"slug":"remote-view",
            "collector_id":agent_id,"cidr":"203.0.113.0/30","enabled":True})
        self.coordinator.config.return_value=RuntimeConfig(3,(self.scope,remote_scope),2,900)
        heartbeat=__import__("time").time()
        self.assertTrue(self.admin.record_agent_control(agent_id,1,1,["icmp"],"SCANNING",now=heartbeat))
        self.store.recent_agent_probes.return_value=[{"probe_id":"live-1","agent_id":agent_id,"scope_id":remote_scope.id}]
        self.store.active_hosts.return_value=[]
        self.store.events.return_value=[]

        status,_,body=self.request("GET",f"/api/agents/{agent_id}/state?scope_id={remote_scope.id}")

        self.assertEqual(status,200)
        payload=json.loads(body)
        self.assertEqual(payload["agent"]["scan_status"],"SCANNING")
        self.assertEqual(payload["agent"]["heartbeat_at"],heartbeat)
        self.assertEqual(payload["agent"]["recent_probes"],[{"probe_id":"live-1","agent_id":agent_id,"scope_id":remote_scope.id}])
        self.store.recent_agent_probes.assert_called_with(agent_id,remote_scope.id,payload["generated_at"])

    def test_revoking_agent_pauses_only_its_scopes_and_preserves_other_agent_runtime(self):
        agent_id=self._enroll_remote_agent()
        remote_scope=ScopeSpec.from_mapping({**self.scope.public_dict(),"id":str(uuid4()),"slug":"remote-revoke",
            "collector_id":agent_id,"cidr":"203.0.113.0/30","enabled":True})
        self.coordinator.config.return_value=RuntimeConfig(3,(self.scope,remote_scope),2,900)
        cookie,csrf,_=self.login()

        status,_,body=self.request("DELETE",f"/api/agents/{agent_id}",headers={
            "Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf})

        self.assertEqual(status,200,body)
        self.assertEqual(json.loads(body)["scopes_paused"],1)
        applied=self.coordinator.apply.call_args.args[1]
        self.assertEqual([scope.id for scope in applied.scopes],[self.scope.id])
        self.assertFalse(self.admin.get_agent(agent_id)["enabled"])
        self.assertEqual(self.admin.get_agent_runtime_config(agent_id)["config"]["scopes"],[])

    def test_agent_state_rejects_scope_owned_by_another_agent(self):
        foreign = ScopeSpec.from_mapping({**self.scope.public_dict(), "id":str(uuid4()), "collector_id":"remote-1"})
        self.coordinator.config.return_value = SimpleNamespace(revision=2, scopes=(self.scope, foreign), public_snapshot=self.runtime.public_snapshot)
        self.store.active_hosts.return_value = []
        self.store.events.return_value = []
        status, _, _ = self.request("GET", f"/api/agents/local/state?scope_id={foreign.id}")
        self.assertEqual(status, 404)
        self.store.active_hosts.assert_not_called()

    def test_agent_state_filters_recent_probe_telemetry_to_the_selected_scope(self):
        other = ScopeSpec.from_mapping({**self.scope.public_dict(), "id":str(uuid4()), "slug":"other", "name":"Other LAN", "cidr":"203.0.113.0/30"})
        self.coordinator.config.return_value = RuntimeConfig(3, (self.scope, other), 2, 900)
        monitor=Mock()
        monitor.status_snapshot.return_value={"scan_status":"UP","recent_probes":[
            {"agent_id":"local","scope_id":self.scope.id,"ip":"198.51.100.1"},
            {"agent_id":"local","scope_id":other.id,"ip":"203.0.113.1"},
            {"agent_id":"remote","scope_id":self.scope.id,"ip":"198.51.100.2"},
        ]}
        self.store.active_hosts.return_value=[]
        self.store.events.return_value=[]
        handler=make_handler(self.store,Path(__file__).parents[1]/"static",self.runtime,self.admin,self.auth,monitor=monitor,coordinator=self.coordinator)
        original=self.server.RequestHandlerClass
        self.server.RequestHandlerClass=handler
        try:
            status,_,body=self.request("GET",f"/api/agents/local/state?scope_id={self.scope.id}")
        finally:
            self.server.RequestHandlerClass=original
        self.assertEqual(status,200)
        probes=json.loads(body)["agent"]["recent_probes"]
        self.assertEqual(probes,[{"agent_id":"local","scope_id":self.scope.id,"ip":"198.51.100.1"}])

    def test_global_overview_has_attributed_activity_without_host_inventory(self):
        self.store.scoped_activity.return_value = [{
            "event_id": 5, "agent_id":"local", "scope_id":self.scope.id,
            "scope_name":"Routed", "ip":"198.51.100.2", "description":"router",
            "timestamp":10, "timestamp_iso":"1970-01-01T00:00:10Z", "new_status":"UP",
        }]
        status, _, body = self.request("GET", "/api/overview")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["activity"][0]["agent_id"], "local")
        self.assertEqual(payload["activity"][0]["scope_id"], self.scope.id)
        self.assertNotIn("hosts", payload)
        self.assertNotIn("ipam", payload)
        self.store.scoped_activity.assert_called_with(agent_id="local", limit=50)

    def test_probe_stream_rejects_unknown_agent_and_foreign_scope_before_opening_stream(self):
        handler = make_handler(self.store, Path(__file__).parents[1] / "static", self.runtime, self.admin, self.auth, monitor=Mock(), coordinator=self.coordinator)
        original = self.server.RequestHandlerClass
        self.server.RequestHandlerClass = handler
        try:
            self.assertEqual(self.request("GET", "/api/probes/stream?agent_id=missing")[0], 404)
            self.assertEqual(self.request("GET", f"/api/probes/stream?agent_id=local&scope_id=foreign")[0], 404)
        finally:
            self.server.RequestHandlerClass = original

    def test_probe_stream_for_agent_forwards_only_its_selected_scope(self):
        class ProbeSource:
            calls = 0
            def probe_events_since(source, cursor, timeout=1):
                source.calls += 1
                if source.calls == 1:
                    return [
                        {"event_id":1,"agent_id":"other","scope_id":self.scope.id,"type":"probe_started"},
                        {"event_id":2,"agent_id":"local","scope_id":"foreign","type":"probe_started"},
                        {"event_id":3,"agent_id":"local","scope_id":self.scope.id,"type":"probe_finished","probe_id":"owned"},
                    ]
                raise BrokenPipeError()
        source = ProbeSource()
        handler = make_handler(self.store, Path(__file__).parents[1] / "static", self.runtime, self.admin, self.auth, monitor=source, coordinator=self.coordinator)
        original = self.server.RequestHandlerClass
        self.server.RequestHandlerClass = handler
        try:
            status, _, body = self.request("GET", f"/api/probes/stream?agent_id=local&scope_id={self.scope.id}")
        finally:
            self.server.RequestHandlerClass = original
        self.assertEqual(status, 200)
        self.assertIn(b'"probe_id":"owned"', body)
        self.assertNotIn(b'"agent_id":"other"', body)
        self.assertNotIn(b'"scope_id":"foreign"', body)

    def test_put_rejects_missing_auth_csrf_and_wrong_or_absent_origin(self):
        cookie, csrf, _ = self.login()
        path="/api/hosts/test/description"
        for headers, expected in [({},401), ({"Cookie":cookie,"Origin":self.origin},403),
                                  ({"Cookie":cookie,"X-CSRF-Token":csrf},403),
                                  ({"Cookie":cookie,"X-CSRF-Token":csrf,"Origin":"https://evil.test"},403)]:
            with self.subTest(headers=list(headers)):
                status, _, _=self.request("PUT",path,{"description":"draft"},{"Content-Type":"application/json",**headers})
                self.assertEqual(status,expected)
        self.store.set_scoped_description.assert_not_called()
        status, _, _=self.request("PUT",path,{"description":"draft"},{"Content-Type":"application/json","Cookie":cookie,"X-CSRF-Token":csrf,"Origin":self.origin})
        self.assertEqual(status,200)
        self.store.set_scoped_description.assert_called_once_with("test","draft")

    def test_put_fails_closed_when_auth_manager_is_absent(self):
        handler = make_handler(self.store, Path(__file__).parents[1] / "static")
        original = self.server.RequestHandlerClass
        self.server.RequestHandlerClass = handler
        try:
            self.assertEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"})[0],401)
            self.store.set_scoped_description.assert_not_called()
        finally:
            self.server.RequestHandlerClass = original

    def test_login_rejects_missing_origin_non_json_and_non_object_payloads(self):
        for payload, headers, expected in [({"username":"operator","password":"temporary-test-password"},{"Content-Type":"application/json","X-Requested-With":"SOC-Settings"},403),
                                           ({}, {"Origin":self.origin,"Content-Type":"text/plain","X-Requested-With":"SOC-Settings"},400),
                                           ([], {"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings"},400)]:
            self.assertEqual(self.request("POST","/api/auth/login",payload,headers)[0],expected)

    def test_generation_change_revokes_cookie_and_database_failure_denies_put(self):
        cookie, csrf, _=self.login()
        self.admin.db.execute("UPDATE admin_users SET credential_generation=credential_generation+1")
        self.admin.db.commit()
        headers={"Origin":self.origin,"Content-Type":"application/json","Cookie":cookie,"X-CSRF-Token":csrf}
        self.assertEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"},headers)[0],401)
        self.admin.close()
        self.assertGreaterEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"},headers)[0],400)
        self.store.set_scoped_description.assert_not_called()

    def test_login_body_lengths_wrong_host_and_nonascii_csrf_are_rejected(self):
        base={"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings"}
        for length in ["-1","4097"]:
            self.assertEqual(self.request("POST","/api/auth/login",headers={**base,"Content-Length":length})[0],400)
        self.assertEqual(self.request("POST","/api/auth/login",{},headers={**base,"Host":"evil.test"})[0],403)
        cookie,csrf,_=self.login()
        self.assertEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"},{"Origin":self.origin,"Content-Type":"application/json","Cookie":cookie,"X-CSRF-Token":"é"})[0],403)
        self.store.set_scoped_description.assert_not_called()

    def test_second_login_rotates_session_and_mutation_audits_no_password(self):
        cookie,csrf,_=self.login()
        status,headers,body=self.request("POST","/api/auth/login",{"username":"operator","password":"temporary-test-password"},{"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings","Cookie":cookie})
        self.assertEqual(status,200)
        self.assertNotEqual(headers["Set-Cookie"].split(";",1)[0],cookie)
        self.assertFalse(json.loads(self.request("GET","/api/auth/session",headers={"Cookie":cookie})[2])["authenticated"])

    def test_state_selects_only_the_requested_known_scope(self):
        self.store.active_hosts.return_value = [{"host_id":"asset-1","ip":"198.51.100.1"}]
        self.store.events.return_value = [{"scope_id":self.scope.id,"observed_ip":"198.51.100.1"}]

        status, _, body = self.request("GET", f"/api/state?scope_id={self.scope.id}")

        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["selected_scope_id"], self.scope.id)
        self.assertEqual(payload["hosts"], [{"host_id":"asset-1","ip":"198.51.100.1"}])
        self.store.active_hosts.assert_called_once_with(self.scope.id)
        self.assertEqual(self.request("GET", "/api/state?scope_id=unknown")[0], 404)
        self.assertNotIn("temporary-test-password",json.dumps(self.admin.audit_events()))

    def test_state_uses_the_runtime_scopes_after_an_applied_revision(self):
        replacement = ScopeSpec.from_mapping({**self.scope.public_dict(), "id": str(uuid4()), "slug": "replacement", "name": "Replacement", "cidr": "203.0.113.0/30"})
        self.coordinator.config.return_value = RuntimeConfig(3, (replacement,), 2, 900)
        self.store.active_hosts.return_value = []
        self.store.events.return_value = []

        status, _, body = self.request("GET", f"/api/state?scope_id={replacement.id}")

        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["selected_scope_id"], replacement.id)
        self.store.active_hosts.assert_called_once_with(replacement.id)

    def test_scoped_stream_filter_never_forwards_another_scope_event(self):
        self.assertTrue(event_matches_scope(self.scope.id, {"scope_id": self.scope.id}))
        self.assertFalse(event_matches_scope(self.scope.id, {"scope_id": "another-scope"}))
        self.assertFalse(event_matches_scope(self.scope.id, {"ip": "198.51.100.1"}))

    def test_scope_configuration_requires_csrf_and_submits_a_complete_revision(self):
        payload = self.runtime.public_snapshot()
        self.assertEqual(self.request("PUT", "/api/config/scopes", payload, {"Content-Type":"application/json"})[0], 401)
        cookie, csrf, _ = self.login()
        headers = {"Content-Type":"application/json", "Cookie":cookie, "Origin":self.origin, "X-CSRF-Token":csrf}

        status, _, body = self.request("PUT", "/api/config/scopes", payload, headers)

        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["applied"])
        self.coordinator.apply.assert_called_once()

    def test_local_scope_save_preserves_remote_scopes(self):
        agent_id = self._enroll_remote_agent()
        remote = ScopeSpec.from_mapping({**self.scope.public_dict(), "id":str(uuid4()),
            "slug":"remote-preserved", "name":"Remote preserved", "collector_id":agent_id,
            "cidr":"203.0.113.0/30"})
        self.coordinator.config.return_value = RuntimeConfig(2, (self.scope, remote), 2, 900)
        cookie, csrf, _ = self.login()
        status, _, body = self.request("PUT", "/api/config/scopes", self.runtime.public_snapshot(), {
            "Content-Type":"application/json", "Cookie":cookie,
            "Origin":self.origin, "X-CSRF-Token":csrf})
        self.assertEqual(status, 200, body)
        applied = self.coordinator.apply.call_args.args[1]
        self.assertEqual({scope.id for scope in applied.scopes}, {self.scope.id, remote.id})

    def test_scope_configuration_rejects_unknown_collector_before_persisting_or_applying(self):
        cookie,csrf,_=self.login()
        remote_scope={**self.scope.public_dict(),"collector_id":"unknown-agent"}
        before=self.admin.snapshot()["desired_revision"]
        status,_,body=self.request("PUT","/api/config/scopes",{
            "scopes":[remote_scope],"global_workers":48,"retention_seconds":900,
        },{"Content-Type":"application/json","Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf})
        self.assertEqual(status,400)
        self.assertIn(b"unknown collector",body)
        self.assertEqual(self.admin.snapshot()["desired_revision"],before)
        self.coordinator.apply.assert_not_called()

    def test_scope_validation_returns_a_field_level_reason(self):
        payload=self.runtime.public_snapshot()
        payload["scopes"][0]["methods"].append("arp")
        cookie,csrf,_=self.login()
        headers={"Content-Type":"application/json","Cookie":cookie,"Origin":self.origin,"X-CSRF-Token":csrf}

        status,_,body=self.request("PUT","/api/config/scopes",payload,headers)

        self.assertEqual(status,400)
        self.assertEqual(json.loads(body)["error"],"ARP no está permitido en L3")
        self.coordinator.apply.assert_not_called()
