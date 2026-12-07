import tempfile
import threading
import time
import unittest
import json
import subprocess
from unittest.mock import patch
from uuid import uuid4
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from monitor import HostStore, MonitorService, arping_host, make_handler, tcp_connect_host
from backend.admin import AdminStore
from backend.config import MonitorConfig, RuntimeConfig
from backend.scopes import ScopeSpec
from backend.scheduler import MultiScopeScheduler, ProbeJob, PrioritizedProbeScheduler


class HostStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = HostStore(Path(self.tmp.name) / "test.sqlite3", retention_seconds=900)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_never_seen_host_is_not_active(self):
        self.assertEqual(self.store.active_hosts(1000), [])

    def test_admin_store_bootstraps_versioned_applied_configuration_and_audit(self):
        admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3", MonitorConfig("198.51.100.0/24", interval=7))
        snapshot = admin.snapshot()
        self.assertEqual(snapshot["desired_revision"], 1)
        self.assertEqual(snapshot["applied_revision"], 1)
        self.assertEqual(snapshot["status"], "applied")
        self.assertEqual(snapshot["desired"]["network"], "198.51.100.0/24")
        self.assertEqual(len(admin.audit_events()), 1)
        public = admin.public_snapshot(MonitorConfig("198.51.100.0/24", interval=7))
        self.assertTrue(public["available"])
        self.assertTrue(public["runtime_matches_applied"])
        self.assertEqual(public["last_event"]["action"], "configuration_bootstrapped")
        self.assertNotIn("desired", public)
        divergent = admin.public_snapshot(MonitorConfig("198.51.100.0/24", interval=11))
        self.assertFalse(divergent["runtime_matches_applied"])
        admin.close()

    def test_first_success_creates_up_host_and_event(self):
        result = self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        self.assertEqual(result["status"], "UP")
        self.assertEqual([h["ip"] for h in self.store.active_hosts(1000)], ["192.0.2.10"])
        self.assertEqual(self.store.events()[0]["new_status"], "UP")

    def test_two_failures_confirm_down_but_keep_host_visible(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        first = self.store.record_probe("192.0.2.10", False, None, 1005)
        second = self.store.record_probe("192.0.2.10", False, None, 1010)
        third = self.store.record_probe("192.0.2.10", False, None, 1015)
        self.assertEqual(first["status"], "RETRYING")
        self.assertEqual(second["status"], "RETRYING")
        self.assertEqual(third["status"], "DOWN")
        self.assertEqual(self.store.active_hosts(1015)[0]["status"], "DOWN")

    def test_recovery_is_newest_and_preserves_down_event(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        self.store.record_probe("192.0.2.10", False, None, 1005)
        self.store.record_probe("192.0.2.10", False, None, 1010)
        self.store.record_probe("192.0.2.10", False, None, 1015)
        self.store.record_probe("192.0.2.10", True, 9.0, 1020)
        self.assertEqual(self.store.active_hosts(1020)[0]["status"], "UP")
        host_events = [e for e in self.store.events() if e["details"] in ("first icmp response", "host status via icmp")]
        self.assertEqual([e["new_status"] for e in host_events], ["UP", "DOWN", "RETRYING", "UP"])

    def test_hosts_are_sorted_by_latest_activity(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        self.store.record_probe("192.0.2.11", True, 8.0, 1010)
        self.store.record_probe("192.0.2.10", False, None, 1015)
        self.store.record_probe("192.0.2.10", False, None, 1020)
        self.store.record_probe("192.0.2.10", False, None, 1025)
        self.store.record_probe("192.0.2.10", True, 7.0, 1030)
        self.assertEqual([h["ip"] for h in self.store.active_hosts(1020)], ["192.0.2.10", "192.0.2.11"])

    def test_host_is_archived_after_retention_but_history_remains(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        self.store.record_probe("192.0.2.10", False, None, 1005)
        self.store.record_probe("192.0.2.10", False, None, 1010)
        self.store.record_probe("192.0.2.10", False, None, 1015)
        self.assertEqual(self.store.active_hosts(1900)[0]["ip"], "192.0.2.10")
        self.assertEqual(self.store.active_hosts(1915), [])
        host_events = [e for e in self.store.events() if e["details"] in ("first icmp response", "host status via icmp")]
        self.assertEqual(len(host_events), 3)

    def test_web_api_and_html_shell(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, Path(__file__).parents[1] / "static"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/api/state")
            response = connection.getresponse()
            payload = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn('"192.0.2.10"', payload)
            connection.close()

            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/api/config")
            response = connection.getresponse()
            config = json.loads(response.read().decode())
            self.assertEqual(response.status, 200)
            self.assertTrue(config["read_only"])
            self.assertEqual(config["timestamp_storage"], "UTC")
            self.assertEqual(config["network"], "192.0.2.0/24")
            connection.close()

            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/")
            response = connection.getresponse()
            html = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn("SOC Host Monitor", html)
            self.assertIn('href="/styles.css"', html)
            self.assertLess(html.index('src="/agent-context.js"'), html.index('src="/overview.js"'))
            self.assertIn('src="/overview.js"', html)
            self.assertIn('href="/settings"', html)
            self.assertIn('href="/agents"', html)
            self.assertNotIn('id="ipam-grid"', html)
            connection.close()

            host_html = (Path(__file__).parents[1] / "static/agent-hosts.html").read_text()
            self.assertLess(host_html.index('src="/query-engine.js"'), host_html.index('src="/app.js"'))
            self.assertIn('role="combobox"', host_html)
            for path, marker in (("/app.js", "state.cards"), ("/query-engine.js", "function parseQuery(input)"), ("/styles.css", ".ipam-grid"), ("/topology.js", "SocTopology"), ("/topology-page.js", "refreshTopology")):
                connection = HTTPConnection("127.0.0.1", server.server_port)
                connection.request("GET", path)
                response = connection.getresponse()
                asset = response.read().decode()
                self.assertEqual(response.status, 200)
                self.assertIn(marker, asset)
                connection.close()
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/settings")
            response = connection.getresponse()
            settings_html = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn('id="time-zone"', settings_html)
            connection.close()
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/topology")
            response = connection.getresponse()
            self.assertEqual(response.status, 302)
            self.assertEqual(response.getheader("Location"), "/agents/local/topology")
            response.read()
            topology_html = (Path(__file__).parents[1] / "static/topology.html").read_text()
            self.assertIn("Topología de observación", topology_html)
            self.assertIn('id="topology-canvas"', topology_html)
            connection.close()
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/settings.js")
            response = connection.getresponse()
            settings_js = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn("loadSettings", settings_js)
            connection.close()
            app_connection = HTTPConnection("127.0.0.1", server.server_port)
            app_connection.request("GET", "/app.js")
            app_response = app_connection.getresponse()
            app_asset = app_response.read().decode()
            self.assertEqual(app_response.status, 200)
            self.assertIn("described", app_asset)
            app_connection.close()

            identity = self.store.active_hosts(1000)[0]["identity_key"]
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("PUT", f"/api/hosts/{identity}/description", '{"description":"Ampolleta oficina"}', {"Content-Type": "application/json"})
            response = connection.getresponse()
            self.assertEqual(response.status, 401)
            connection.close()
            self.assertIsNone(self.store.active_hosts(1000)[0]["description"])

        finally:
            server.shutdown()
            server.server_close()

    def test_described_host_uses_edit_description_control(self):
        app = (Path(__file__).parents[1] / "static/app.js").read_text()
        styles = (Path(__file__).parents[1] / "static/styles.css").read_text()
        self.assertIn("description-edit", app)
        self.assertIn("Editar descripción", app)
        self.assertNotIn("Descripción configurada", app)
        self.assertIn(".description-edit", styles)
        self.assertIn(".description-controls [hidden]", styles)

    def test_settings_panel_contract(self):
        root = Path(__file__).parents[1]
        html = (root / "static/settings.html").read_text()
        settings = (root / "static/settings.js").read_text()
        monitor = (root / "static/app.js").read_text()
        self.assertIn("settings-panel", html)
        self.assertIn('id="time-zone"', html)
        self.assertIn("setting-admin-status", html)
        self.assertIn("setting-last-event", html)
        self.assertIn("formatTimestamp", settings)
        self.assertIn("loadSettings", settings)
        self.assertIn("runtime_matches_applied", settings)
        self.assertIn("href=\"/settings\"", (root / "static/index.html").read_text())
        self.assertIn("formatTimestamp", monitor)

    def test_tls_service_contract(self):
        root = Path(__file__).parents[1]
        service = (root / "soc-icmp-monitor.service").read_text()
        app = (root / "backend/app.py").read_text()
        http = (root / "backend/http.py").read_text()
        self.assertIn("--tls-cert", service)
        self.assertIn("--tls-key", service)
        self.assertIn("PROTOCOL_TLS_SERVER", http)
        self.assertIn("DEFAULT_TLS_CERT", app)

    def test_monitor_cycle_exposes_agent_heartbeat(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30", interval=5))
        initial = service.status_snapshot()
        self.assertIsNone(initial["heartbeat_at"])
        self.assertFalse(initial["scanning"])
        service._run_once = lambda: None
        service.run_once()
        snapshot = service.status_snapshot()
        self.assertEqual(snapshot["cycle_id"], 1)
        self.assertFalse(snapshot["scanning"])
        self.assertIsNotNone(snapshot["heartbeat_at"])
        self.assertEqual(snapshot["stale_after_seconds"], 15)

    def test_failed_monitor_cycle_does_not_refresh_heartbeat(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30"))
        service._run_once = lambda: None
        service.run_once()
        before = service.status_snapshot()["heartbeat_at"]
        service._run_once = lambda: (_ for _ in ()).throw(RuntimeError("probe failed"))
        with self.assertRaises(RuntimeError):
            service.run_once()
        after = service.status_snapshot()
        self.assertEqual(after["heartbeat_at"], before)
        self.assertEqual(after["last_error"], "RuntimeError")

    def test_long_cycle_with_recent_probe_activity_stays_scanning(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30"))
        service._cycle_started_at = 100.0
        service._last_probe_activity_at = 119.0
        with __import__("unittest.mock").mock.patch("backend.service.time.time", return_value=120.0):
            self.assertEqual(service.status_snapshot()["scan_status"], "SCANNING")
        service._last_probe_activity_at = 100.0
        with __import__("unittest.mock").mock.patch("backend.service.time.time", return_value=120.0):
            self.assertEqual(service.status_snapshot()["scan_status"], "STALE")

    def test_agent_reports_recent_probe_lifecycle(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30"))
        result = service._probe("icmp", "192.0.2.2", "192.0.2.2", lambda: (True, 1.5))
        self.assertEqual(result, (True, 1.5))
        probes = service.status_snapshot()["recent_probes"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["method"], "icmp")
        self.assertTrue(probes[0]["success"])
        self.assertIsNotNone(probes[0]["started_at"])
        self.assertIsNotNone(probes[0]["finished_at"])

    def test_state_api_exposes_agent_heartbeat_without_removing_hosts(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, Path(__file__).parents[1] / "static", monitor=service))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request("GET", "/api/state")
            response = connection.getresponse()
            payload = json.loads(response.read().decode())
            self.assertEqual(response.status, 200)
            self.assertIn("agent", payload)
            self.assertIn("stale_after_seconds", payload["agent"])
            self.assertIn("hosts", payload)
            connection.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_probe_stream_delivers_started_event(self):
        service = MonitorService(self.store, MonitorConfig("192.0.2.0/30"))
        service._probe("icmp", "192.0.2.2", "192.0.2.2", lambda: (True, 1.5))
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, Path(__file__).parents[1] / "static", monitor=service))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            connection.request("GET", "/api/probes/stream")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn("text/event-stream", response.getheader("Content-Type"))
            self.assertTrue(response.fp.readline().decode().startswith("id: "))
            connection.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_query_and_autocomplete_behavioral_regressions(self):
        # Execute the real JS functions/handlers; source-string markers alone
        # cannot detect cursor, deletion, quote or precedence regressions.
        result = subprocess.run(
            ["node", "--test", "tests/test_queries.js"],
            cwd=Path(__file__).parents[1], capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_query_language_supports_logic_precedence_groups_and_quotes(self):
        script = r'''const q = require('./static/query-engine.js');
const host = {ip:'192.0.2.2', mac:'aa:bb:cc:dd:ee:ff', status:'DOWN', description:'Ampolleta oficina', methods:[{name:'tcp',target:'443',status:'UP'}], events:[{details:'method retrying'}]};
const queries = process.argv.slice(1);
process.stdout.write(JSON.stringify(queries.map(query => ({query, matches:q.matchesHost(host, query), error:q.parseQuery(query).error || null}))));'''
        queries = [
            'status:DOWN AND method:tcp:443',
            'status:UP OR status:DOWN',
            'status:UP OR status:DOWN method:icmp',
            'NOT status:UP',
            '(status:UP OR status:DOWN) AND description:"Ampolleta oficina"',
            'description:"UP OR DOWN"',
            'method:tcp:443:extra',
        ]
        result = subprocess.run(['node', '-e', script, '--', *queries], cwd=Path(__file__).parents[1], capture_output=True, text=True, check=True)
        values = json.loads(result.stdout)
        self.assertEqual([value['matches'] for value in values], [True, True, False, True, True, False, False])
        self.assertTrue(all(value['error'] is None for value in values))

    def test_mac_identity_survives_ip_change_and_keeps_description(self):
        self.store.record_probe("192.0.2.104", True, 12.5, 1000, mac="AA:BB:CC:DD:EE:FF")
        identity = self.store.active_hosts(1000)[0]["identity_key"]
        self.store.set_description(identity, "Ampolleta oficina")
        self.store.record_probe("192.0.2.150", True, 9.0, 1010, mac="aa:bb:cc:dd:ee:ff")
        hosts = self.store.active_hosts(1010)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["ip"], "192.0.2.150")
        self.assertEqual(hosts[0]["description"], "Ampolleta oficina")
        self.assertEqual(hosts[0]["mac"], "aa:bb:cc:dd:ee:ff")

    def test_layer3_host_uses_segment_ip_identity_without_mac(self):
        self.store.record_probe("198.51.100.100", True, 1.2, 1000, segment="198.51.100.0/24")
        host = self.store.active_hosts(1000)[0]
        self.assertEqual(host["identity_source"], "layer3-ip")
        self.assertEqual(host["identity_key"], "198.51.100.0/24:198.51.100.100")
        self.assertIsNone(host["mac"])

    def test_description_is_trimmed_and_can_be_cleared(self):
        self.store.record_probe("192.0.2.104", True, 12.5, 1000, mac="AA:BB:CC:DD:EE:FF")
        identity = self.store.active_hosts(1000)[0]["identity_key"]
        self.store.set_description(identity, "  Ampolleta oficina  ")
        self.assertEqual(self.store.active_hosts(1000)[0]["description"], "Ampolleta oficina")
        self.store.set_description(identity, "")
        self.assertIsNone(self.store.active_hosts(1000)[0]["description"])

    def test_arp_is_recorded_as_independent_known_method(self):
        self.store.record_probe("192.0.2.104", True, 12.5, 1000, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.104", True, 1.1, 1001, method="arp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        host = self.store.active_hosts(1001)[0]
        self.assertEqual({method["name"] for method in host["methods"]}, {"icmp", "arp"})
        self.assertEqual(host["status"], "UP")

    def test_arp_keeps_host_up_when_icmp_fails(self):
        self.store.record_probe("192.0.2.104", True, 12.5, 1000, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.104", True, 1.1, 1001, method="arp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.104", False, None, 1005, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.104", False, None, 1010, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.assertEqual(self.store.active_hosts(1010)[0]["status"], "UP")

    def test_method_that_never_succeeded_is_not_listed(self):
        self.store.record_probe("192.0.2.123", True, 1.1, 1000, method="arp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.123", False, None, 1005, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        host = self.store.active_hosts(1005)[0]
        self.assertEqual({method["name"] for method in host["methods"]}, {"arp"})

    def test_retrying_is_yellow_state_without_host_activity_update(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        before = self.store.active_hosts(1000)[0]["last_activity"]
        self.store.record_probe("192.0.2.10", False, None, 1005)
        host = self.store.active_hosts(1005)[0]
        self.assertEqual(host["status"], "RETRYING")
        self.assertEqual(host["last_activity"], before)
        self.assertEqual(host["methods"][0]["status"], "RETRYING")
        self.assertEqual(self.store.retry_targets(), [{"ip": "192.0.2.10", "method": "icmp", "target": "192.0.2.10"}])

    def test_host_retrying_waits_until_all_methods_are_retrying(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000, method="icmp", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.10", True, 1.1, 1001, method="arp", segment="192.0.2.0/24")
        before = self.store.active_hosts(1001)[0]["last_activity"]
        self.store.record_probe("192.0.2.10", False, None, 1005, method="icmp", segment="192.0.2.0/24")
        self.assertEqual(self.store.active_hosts(1005)[0]["status"], "UP")
        self.store.record_probe("192.0.2.10", False, None, 1006, method="arp", segment="192.0.2.0/24")
        host = self.store.active_hosts(1006)[0]
        self.assertEqual(host["status"], "RETRYING")
        self.assertEqual(host["last_activity"], before)

    def test_host_activity_changes_only_on_confirmed_host_transition(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000)
        self.store.record_probe("192.0.2.10", False, None, 1005)
        self.store.record_probe("192.0.2.10", False, None, 1010)
        retrying_activity = self.store.active_hosts(1010)[0]["last_activity"]
        self.store.record_probe("192.0.2.10", False, None, 1015)
        down_activity = self.store.active_hosts(1015)[0]["last_activity"]
        self.assertEqual(retrying_activity, 1000)
        self.assertEqual(down_activity, 1015)

    def test_method_flap_while_host_stays_up_does_not_update_host_activity(self):
        self.store.record_probe("192.0.2.10", True, 12.5, 1000, method="icmp")
        self.store.record_probe("192.0.2.10", True, 1.1, 1001, method="arp")
        for now in (1005, 1010, 1015):
            self.store.record_probe("192.0.2.10", False, None, now, method="arp")
        self.store.record_probe("192.0.2.10", True, 1.0, 1020, method="arp")
        host = self.store.active_hosts(1020)[0]
        self.assertEqual(host["status"], "UP")
        self.assertEqual(host["last_activity"], 1000)

    def test_tcp_is_recorded_as_known_method_and_keeps_host_up(self):
        self.store.record_probe("198.51.100.100", True, 2.0, 1000, method="tcp", target="443", segment="198.51.100.0/24")
        self.store.record_probe("198.51.100.100", False, None, 1005, method="icmp", segment="198.51.100.0/24")
        host = self.store.active_hosts(1005)[0]
        self.assertEqual(host["status"], "UP")
        self.assertEqual([(m["name"], m["target"]) for m in host["methods"]], [("tcp", "443")])

    def test_tcp_probe_function_is_available(self):
        self.assertTrue(callable(tcp_connect_host))

    def test_scheduler_prioritizes_due_retry_before_known_checks(self):
        config = MonitorConfig(
            "192.0.2.0/30", interval=5, workers=4,
            discovery_workers=1, icmp_discovery_interval=900,
            arp_discovery_interval=900,
        )
        scheduler = PrioritizedProbeScheduler(config)
        retries = [{"ip": "192.0.2.1", "method": "icmp", "target": "192.0.2.1", "last_failure": 99, "fail_count": 1}]
        known = [
            {"ip": "192.0.2.1", "method": "icmp", "target": "192.0.2.1", "last_probe": 99, "status": "RETRYING", "fail_count": 1},
            {"ip": "192.0.2.2", "method": "arp", "target": "192.0.2.2", "last_probe": 95, "status": "UP", "fail_count": 0},
            {"ip": "192.0.2.2", "method": "tcp", "target": "443", "last_probe": 85, "status": "DOWN", "fail_count": 3},
        ]

        jobs = scheduler.plan(now=100, retries=retries, known_checks=known)

        self.assertEqual((jobs[0].reason, jobs[0].method, jobs[0].ip, jobs[0].target),
                         ("retry", "icmp", "192.0.2.1", "192.0.2.1"))
        self.assertEqual({(job.reason, job.method, job.ip, job.target) for job in jobs[1:3]}, {
            ("steady", "arp", "192.0.2.2", "192.0.2.2"),
            ("steady", "tcp", "192.0.2.2", "443"),
        })
        self.assertEqual(len({job.key for job in jobs}), len(jobs))

    def test_scheduler_keeps_method_discovery_independent_and_capped(self):
        config = MonitorConfig(
            "192.0.2.0/29", workers=8,
            discovery_workers=2, icmp_discovery_interval=900,
            arp_discovery_interval=900,
            tcp_ports=(80,),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [{"ip": "192.0.2.1", "method": "arp", "target": "192.0.2.1", "last_probe": 0, "status": "UP", "fail_count": 0}]

        jobs = scheduler.plan(now=0, retries=[], known_checks=known)

        discovery = [job for job in jobs if job.reason == "discovery"]
        self.assertLessEqual(len(discovery), 2)
        self.assertNotIn(("arp", "192.0.2.1", "192.0.2.1"), {(job.method, job.ip, job.target) for job in discovery})
        self.assertTrue(any(job.method == "icmp" and job.ip == "192.0.2.1" for job in discovery))
        self.assertEqual(scheduler.next_wake_delay(now=100, retries=[]), 1)

    def test_scheduler_bootstraps_tcp_only_after_presence_is_observed(self):
        config = MonitorConfig(
            "192.0.2.0/30", workers=16, discovery_workers=16,
            icmp_discovery_interval=1, arp_discovery_interval=1,
            tcp_ports=(80,),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [{"ip": "192.0.2.1", "method": "arp", "target": "192.0.2.1", "last_probe": 0, "status": "UP", "fail_count": 0}]

        jobs = scheduler.plan(now=0, retries=[], known_checks=known)
        tcp_targets = {(job.ip, job.target) for job in jobs if job.method == "tcp"}

        self.assertEqual(tcp_targets, {("192.0.2.1", "80")})

    def test_default_scheduler_budget_prioritizes_fast_presence_discovery(self):
        config = MonitorConfig()

        self.assertEqual(config.workers, 48)
        self.assertEqual(config.discovery_workers, 16)
        self.assertEqual(config.tcp_discovery_workers, 1)
        self.assertEqual(config.icmp_discovery_interval, 1)
        self.assertEqual(config.arp_discovery_interval, 1)

    def test_scheduler_reserves_most_discovery_slots_for_presence(self):
        config = MonitorConfig(
            "192.0.2.0/28", workers=16, discovery_workers=16,
            tcp_discovery_workers=4, icmp_discovery_interval=1,
            arp_discovery_interval=1, tcp_ports=(22, 80, 443, 445, 3389, 8000, 8080, 8443),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [{"ip": "192.0.2.1", "method": "arp", "target": "192.0.2.1", "last_probe": 0, "status": "UP", "fail_count": 0}]

        jobs = scheduler.plan(now=0, retries=[], known_checks=known)

        self.assertEqual(sum(job.method in ("icmp", "arp") for job in jobs), 12)
        self.assertEqual(sum(job.method == "tcp" for job in jobs), 4)

    def test_scheduler_never_fills_unused_presence_slots_with_more_tcp(self):
        config = MonitorConfig(
            "192.0.2.0/30", workers=16, discovery_workers=16,
            tcp_discovery_workers=4, icmp_discovery_interval=1,
            arp_discovery_interval=1, tcp_ports=(22, 80, 443, 445, 3389, 8000, 8080, 8443),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [
            {"ip": ip, "method": method, "target": ip, "last_probe": 0, "status": "UP", "fail_count": 0}
            for ip in ("192.0.2.1", "192.0.2.2") for method in ("icmp", "arp")
        ]

        jobs = scheduler.plan(now=0, retries=[], known_checks=known)

        self.assertEqual(len(jobs), 4)
        self.assertTrue(all(job.method == "tcp" for job in jobs))

    def test_scheduler_rotates_unsuccessful_tcp_candidates_continuously(self):
        config = MonitorConfig(
            "192.0.2.0/30", workers=16, discovery_workers=16,
            tcp_discovery_workers=1, icmp_discovery_interval=1,
            arp_discovery_interval=1, tcp_ports=(80, 443),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [{"ip": "192.0.2.1", "method": "arp", "target": "192.0.2.1", "last_probe": 0, "status": "UP", "fail_count": 0}]

        first = [job.target for job in scheduler.plan(now=0, retries=[], known_checks=known) if job.method == "tcp"]
        second = [job.target for job in scheduler.plan(now=1, retries=[], known_checks=known) if job.method == "tcp"]
        third = [job.target for job in scheduler.plan(now=2, retries=[], known_checks=known) if job.method == "tcp"]

        self.assertEqual([first, second, third], [["80"], ["443"], ["80"]])

    def test_scheduler_restarts_discovery_after_its_interval(self):
        config = MonitorConfig(
            "192.0.2.0/30", workers=20, discovery_workers=20,
            icmp_discovery_interval=900, arp_discovery_interval=900,
            tcp_ports=(),
        )
        scheduler = PrioritizedProbeScheduler(config)

        scheduler.plan(now=0, retries=[], known_checks=[])
        scheduler.plan(now=1, retries=[], known_checks=[])
        next_round = scheduler.plan(now=900, retries=[], known_checks=[])

        self.assertTrue(any(job.reason == "discovery" for job in next_round))

    def test_scheduler_reserves_discovery_capacity_after_retries(self):
        config = MonitorConfig(
            "192.0.2.0/30", workers=4, discovery_workers=1,
            icmp_discovery_interval=900, arp_discovery_interval=900,
            tcp_ports=(),
        )
        scheduler = PrioritizedProbeScheduler(config)
        known = [
            {"ip": f"192.0.2.{index}", "method": "icmp", "target": f"192.0.2.{index}", "last_probe": 0, "status": "UP", "fail_count": 0}
            for index in range(1, 5)
        ]

        jobs = scheduler.plan(now=10, retries=[], known_checks=known)

        self.assertEqual(len(jobs), 4)
        self.assertEqual(sum(job.reason == "steady" for job in jobs), 3)
        self.assertEqual(sum(job.reason == "discovery" for job in jobs), 1)

    def test_scheduler_wakes_immediately_for_overdue_known_check(self):
        config = MonitorConfig("192.0.2.0/30", interval=5)
        scheduler = PrioritizedProbeScheduler(config)
        known = [{"ip": "192.0.2.1", "method": "icmp", "target": "192.0.2.1", "last_probe": 95, "status": "UP", "fail_count": 0}]

        self.assertEqual(scheduler.next_wake_delay(now=100, retries=[], known_checks=known), 0)

    def test_scheduler_configuration_rejects_non_positive_limits(self):
        with self.assertRaises(ValueError):
            MonitorConfig(workers=0)
        with self.assertRaises(ValueError):
            MonitorConfig(discovery_workers=-1)
        with self.assertRaises(ValueError):
            MonitorConfig(retry_delays=())

    def test_disabled_discovery_does_not_keep_scheduler_awake(self):
        config = MonitorConfig("192.0.2.0/30", interval=5, discovery_workers=0)
        scheduler = PrioritizedProbeScheduler(config)

        self.assertEqual(scheduler.plan(now=0, retries=[], known_checks=[]), [])
        self.assertEqual(scheduler.next_wake_delay(now=0, retries=[]), 5)

    def test_service_accounts_for_discovery_execution_time_when_waiting(self):
        service = MonitorService(self.store, MonitorConfig(discovery_tick_interval=1))
        service.scheduler.next_wake_delay = lambda *args: 5
        jobs = [ProbeJob("192.0.2.1", "icmp", "192.0.2.1", "discovery")]

        with __import__("unittest.mock").mock.patch("backend.service.time.monotonic", return_value=100.25):
            self.assertEqual(service._wait_delay(100.0, jobs), 0.75)

    def test_service_only_steadily_probes_methods_known_for_that_host(self):
        self.store.record_probe("192.0.2.1", True, 1.0, now=0, method="arp")
        config = MonitorConfig("192.0.2.0/30", workers=4, discovery_workers=0)
        service = MonitorService(self.store, config)
        calls = []
        service._ping = lambda ip, reason="steady": calls.append(("icmp", ip, reason)) or (False, None)
        service._arp = lambda ip, reason="steady": calls.append(("arp", ip, reason)) or (True, 1.0, None)
        service._tcp = lambda ip, port, reason="steady": calls.append(("tcp", ip, str(port), reason)) or (False, None)

        service._run_once()

        self.assertEqual(calls, [("arp", "192.0.2.1", "steady")])

    def test_scheduler_policy_is_visible_in_runtime_configuration(self):
        config = MonitorConfig(
            icmp_discovery_interval=901, arp_discovery_interval=902,
            tcp_interval=16,
            discovery_workers=5, retry_delays=(1, 2),
        )
        snapshot = config.public_snapshot()
        app = (Path(__file__).parents[1] / "backend/app.py").read_text()

        self.assertEqual(snapshot["icmp_discovery_interval_seconds"], 901)
        self.assertEqual(snapshot["tcp_interval_seconds"], 16)
        self.assertEqual(snapshot["discovery_workers"], 5)
        self.assertEqual(snapshot["retry_delays_seconds"], [1.0, 2.0])
        self.assertIn("--icmp-discovery-interval", app)
        self.assertIn("--tcp-interval", app)
        self.assertIn("--discovery-workers", app)

    def test_host_goes_down_only_when_all_known_methods_fail(self):
        self.store.record_probe("192.0.2.104", True, 12.5, 1000, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.store.record_probe("192.0.2.104", True, 1.1, 1001, method="arp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        for now in (1005, 1010, 1015):
            self.store.record_probe("192.0.2.104", False, None, now, method="icmp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        for now in (1020, 1025, 1030):
            self.store.record_probe("192.0.2.104", False, None, now, method="arp", mac="AA:BB:CC:DD:EE:FF", segment="192.0.2.0/24")
        self.assertEqual(self.store.active_hosts(1030)[0]["status"], "DOWN")

    def test_arping_parser_is_available(self):
        self.assertTrue(callable(arping_host))

    def test_arping_formats_float_timeout_as_integer_deadline(self):
        output = "Unicast reply from 192.0.2.1 [aa:bb:cc:dd:ee:ff]  0.500ms\n"
        completed = subprocess.CompletedProcess([], 0, stdout=output, stderr="")
        with patch("backend.probes.subprocess.run", return_value=completed) as run:
            self.assertTrue(arping_host("192.0.2.1", "eth0", 1.0)[0])
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("-w") + 1], "1")


class MultiScopeSchedulerTests(unittest.TestCase):
    """L3 TCP discovery must not depend on a local-layer presence signal."""

    def _scope(self, mode, cidr, slug):
        return ScopeSpec.from_mapping({
            "id": str(uuid4()), "slug": slug, "name": slug, "cidr": cidr,
            "mode": mode, "collector_id": "local", "interface": "eth0",
            "methods": ["icmp", "arp", "tcp"] if mode == "l2" else ["icmp", "tcp"], "enabled": True,
            "probe_profile": {"interval_seconds": 5, "timeout_seconds": 1, "retry_delays_seconds": [1, 2],
                              "max_in_flight": 4, "discovery_rate_per_second": 10,
                              "max_candidates": 16, "tcp_ports": [443]},
        })

    def test_l3_discovery_runs_icmp_and_tcp_without_presence(self):
        l3 = self._scope("l3", "198.51.100.0/30", "l3")
        scheduler = MultiScopeScheduler(RuntimeConfig(7, (l3,), 4, 900))
        jobs = scheduler.plan(0, {l3.id: {"retries": [], "known_checks": []}}, available_slots=2)
        self.assertEqual({job.method for job in jobs}, {"icmp", "tcp"})
        self.assertTrue(all(job.scope_id == l3.id and job.reason == "discovery" for job in jobs))
        self.assertTrue(all(job.config_revision == 7 for job in jobs))

    def test_l2_discovery_continuously_schedules_icmp_arp_and_tcp(self):
        l2 = self._scope("l2", "192.0.2.0/30", "l2")
        scheduler = MultiScopeScheduler(RuntimeConfig(9, (l2,), 4, 900))
        jobs = scheduler.plan(0, {l2.id: {"retries": [], "known_checks": []}}, available_slots=3)
        self.assertEqual({job.method for job in jobs}, {"icmp", "arp", "tcp"})
        self.assertTrue(all(job.reason == "discovery" for job in jobs))
        self.assertTrue(all(job.ip == "192.0.2.1" for job in jobs))

    def test_l2_discovery_obeys_rate_and_fairly_advances_with_one_slot(self):
        arp_only = self._scope("l2", "192.0.2.0/30", "arp-only")
        arp_only = ScopeSpec.from_mapping({**arp_only.public_dict(), "methods": ["arp"]})
        scheduler = MultiScopeScheduler(RuntimeConfig(10, (arp_only,), 1, 900))
        snapshot = {arp_only.id: {"retries": [], "known_checks": [], "in_flight": 0}}
        first = scheduler.plan(0, snapshot, available_slots=1)
        self.assertEqual([(job.method, job.ip) for job in first], [("arp", "192.0.2.1")])
        self.assertEqual(scheduler.plan(0.05, snapshot, available_slots=1), [])
        second = scheduler.plan(0.1, snapshot, available_slots=1)
        self.assertEqual([(job.method, job.ip) for job in second], [("arp", "192.0.2.2")])

    def test_retry_preempts_discovery_in_another_scope(self):
        l2 = self._scope("l2", "192.0.2.0/30", "l2")
        l3 = self._scope("l3", "198.51.100.0/30", "l3")
        scheduler = MultiScopeScheduler(RuntimeConfig(8, (l2, l3), 4, 900))
        retries = [{"host_id": "host-a", "ip": "192.0.2.1", "method": "icmp", "target": "192.0.2.1",
                    "assignment_version": 1, "last_failure": 0, "fail_count": 1}]
        jobs = scheduler.plan(5, {l2.id: {"retries": retries, "known_checks": []}, l3.id: {"retries": [], "known_checks": []}}, 2)
        self.assertEqual(jobs[0].reason, "retry")
        self.assertEqual(jobs[0].scope_id, l2.id)

    def test_tcp_discovery_respects_scope_rate_and_in_flight_limit(self):
        l3 = self._scope("l3", "198.51.100.0/30", "l3")
        scheduler = MultiScopeScheduler(RuntimeConfig(7, (l3,), 4, 900))
        snapshot = {l3.id: {"retries": [], "known_checks": [], "in_flight": 0}}
        self.assertEqual({job.method for job in scheduler.plan(0, snapshot, 2)}, {"icmp", "tcp"})
        self.assertEqual(scheduler.plan(0.05, snapshot, 2), [])
        self.assertEqual(scheduler.plan(1, {l3.id: {"retries": [], "known_checks": [], "in_flight": 4}}, 1), [])

    def test_service_dispatches_scoped_jobs_without_waiting_for_a_slow_probe(self):
        l3 = self._scope("l3", "198.51.100.0/30", "l3")
        service = MonitorService(object(), MonitorConfig(workers=1))
        service.apply_runtime(RuntimeConfig(7, (l3,), 1, 900))
        gate = threading.Event()
        first = service.dispatch_scoped({l3.id: {"retries": [], "known_checks": []}}, lambda job: gate.wait(0.2), now=0)
        self.assertEqual(len(first), 1)
        started = time.monotonic()
        second = service.dispatch_scoped({l3.id: {"retries": [], "known_checks": []}}, lambda job: None, now=1)
        self.assertLess(time.monotonic() - started, 0.05)
        self.assertEqual(second, [])
        gate.set()
        time.sleep(0.01)
        self.assertEqual(len(service.dispatch_scoped({l3.id: {"retries": [], "known_checks": []}}, lambda job: None, now=2)), 1)
        service.stop()


if __name__ == "__main__":
    unittest.main()
