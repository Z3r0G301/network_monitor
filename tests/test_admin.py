"""Read-only administrative API regressions; all databases are temporary."""
import json
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from backend.admin import AdminStore
from backend.config import MonitorConfig
from backend.http import make_handler


class AdminReadOnlyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.config = MonitorConfig(interval=7)
        self.path = Path(self.tmp.name) / "admin.sqlite3"
        self.admin = AdminStore(self.path, self.config)

    def tearDown(self):
        self.admin.close()
        self.tmp.cleanup()

    def test_runtime_state_recognizes_only_explicit_legacy_config_and_rejects_corruption(self):
        state, legacy = self.admin.runtime_config_state("applied")
        self.assertEqual(state, "legacy")
        self.assertEqual(str(legacy.network), "192.0.2.0/24")
        self.admin.db.execute("UPDATE config_revisions SET config_json=? WHERE revision=1", ('{"schema":999}',))
        self.admin.db.commit()
        self.assertEqual(self.admin.runtime_config_state("applied"), ("invalid", None))
        self.assertEqual(self.admin.latest_config_status(), "applied")

    def add_revision(self, status="pending", config="not-json"):
        self.admin.db.execute(
            "INSERT INTO config_revisions VALUES (2,?,?,?,?,?)",
            (status, config, 1000, None, "SENSITIVE_ERROR"),
        )
        self.admin.db.commit()

    def test_pending_desired_does_not_break_public_applied_comparison(self):
        self.add_revision()
        snapshot = self.admin.public_snapshot(self.config)
        self.assertTrue(snapshot["available"])
        self.assertEqual(snapshot["desired_revision"], 2)
        self.assertEqual(snapshot["applied_revision"], 1)
        self.assertEqual(snapshot["status"], "pending")
        self.assertTrue(snapshot["runtime_matches_applied"])
        self.assertFalse(self.admin.public_snapshot(MonitorConfig(interval=11))["runtime_matches_applied"])

    def test_schema_one_to_four_migrate_to_five_without_changing_revisions_or_users(self):
        for version in (1, 2, 3, 4):
            with self.subTest(version=version):
                path = Path(self.tmp.name) / f"legacy-{version}.sqlite3"
                db = sqlite3.connect(path)
                db.executescript("""
                    CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE config_revisions (revision INTEGER PRIMARY KEY, status TEXT NOT NULL, config_json TEXT NOT NULL, created_at REAL NOT NULL, applied_at REAL, error TEXT);
                    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, revision INTEGER, details_json TEXT NOT NULL);
                    CREATE TABLE admin_users (user_id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash BLOB NOT NULL, salt BLOB NOT NULL, algorithm TEXT NOT NULL, parameters_json TEXT NOT NULL, credential_generation INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL, updated_at REAL NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
                """)
                db.execute("INSERT INTO schema_meta VALUES ('schema_version', ?)", (str(version),))
                db.execute("INSERT INTO config_revisions VALUES (7,'applied','{\"sentinel\":true}',10,11,NULL)")
                db.execute("INSERT INTO audit_log VALUES (4,12,'operator','configuration_applied',7,'{}')")
                db.execute("INSERT INTO admin_users VALUES (3,'operator',X'01',X'02','scrypt','{}',1,13,14,0)")
                db.commit()
                db.close()

                migrated = AdminStore(path, self.config)
                try:
                    self.assertEqual(migrated.snapshot()["schema_version"], 5)
                    revision = migrated.db.execute("SELECT revision,status,config_json,created_at,applied_at,error FROM config_revisions").fetchone()
                    self.assertEqual(tuple(revision), (7, "applied", '{"sentinel":true}', 10.0, 11.0, None))
                    user = migrated.db.execute("SELECT user_id,username,password_hash,salt,created_at,updated_at,disabled FROM admin_users").fetchone()
                    self.assertEqual(tuple(user), (3, "operator", b"\x01", b"\x02", 13.0, 14.0, 0))
                    self.assertEqual(migrated.list_agents(), [{"agent_id": "local", "display_name": "Este servidor", "kind": "local", "created_at": migrated.get_agent("local")["created_at"], "enabled": True}])
                    self.assertIsNone(migrated.get_agent("remote-unknown"))
                    before = list(migrated.db.iterdump())
                finally:
                    migrated.close()

                reopened = AdminStore(path, self.config)
                try:
                    self.assertEqual(reopened.get_agent("local")["display_name"], "Este servidor")
                    self.assertEqual(list(reopened.db.iterdump()), before)
                finally:
                    reopened.close()

    def test_summary_is_allowlisted_and_last_event_is_latest_insert(self):
        self.admin.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (1,'SENSITIVE_ACTOR','configuration_requested',2,'SENSITIVE_DETAILS')")
        self.admin.db.commit()
        snapshot = self.admin.public_snapshot(self.config)
        self.assertEqual(set(snapshot), {"available", "schema_version", "desired_revision", "applied_revision", "status", "runtime_matches_applied", "applied_at_iso", "last_event"})
        self.assertEqual(set(snapshot["last_event"]), {"action", "revision", "timestamp_iso"})
        self.assertEqual(snapshot["last_event"]["action"], "configuration_requested")
        self.assertEqual(snapshot["last_event"]["timestamp_iso"], "1970-01-01T00:00:01Z")
        self.assertNotIn("SENSITIVE", json.dumps(snapshot))

    def test_failed_revision_empty_audit_and_unknown_runtime(self):
        self.add_revision(status="failed", config="{}")
        self.admin.db.execute("DELETE FROM audit_log")
        self.admin.db.commit()
        snapshot = self.admin.public_snapshot()
        self.assertEqual(snapshot["status"], "failed")
        self.assertEqual(snapshot["applied_revision"], 1)
        self.assertIsNone(snapshot["runtime_matches_applied"])
        self.assertIsNone(snapshot["last_event"])

    def test_no_applied_revision_is_unverifiable_not_a_mismatch(self):
        self.admin.db.execute("UPDATE config_revisions SET status='pending',applied_at=NULL")
        self.admin.db.commit()
        snapshot = self.admin.public_snapshot(self.config)
        self.assertIsNone(snapshot["applied_revision"])
        self.assertIsNone(snapshot["applied_at_iso"])
        self.assertIsNone(snapshot["runtime_matches_applied"])

    def test_corrupt_applied_json_does_not_hide_revision_metadata(self):
        self.admin.db.execute("UPDATE config_revisions SET config_json='invalid'")
        self.admin.db.commit()
        snapshot = self.admin.public_snapshot(self.config)
        self.assertTrue(snapshot["available"])
        self.assertIsNone(snapshot["runtime_matches_applied"])

    def test_reopened_store_detects_drift_without_new_revisions(self):
        self.admin.close()
        self.admin = AdminStore(self.path, MonitorConfig(interval=11))
        before = list(self.admin.db.iterdump())
        public = self.admin.public_snapshot(MonitorConfig(interval=11))
        self.assertFalse(public["runtime_matches_applied"])
        self.assertEqual(public["applied_revision"], 1)
        self.assertEqual(list(self.admin.db.iterdump()), before)

    def test_unknown_codes_are_not_free_form_public_messages(self):
        self.admin.db.execute("UPDATE config_revisions SET status='SENSITIVE_STATUS'")
        self.admin.db.execute("UPDATE audit_log SET action='SENSITIVE_ACTION'")
        self.admin.db.commit()
        public = self.admin.public_snapshot(self.config)
        self.assertEqual(public["status"], "unknown")
        self.assertEqual(public["last_event"]["action"], "unknown")
        self.assertNotIn("SENSITIVE", json.dumps(public))

    def test_empty_or_unsupported_schema_reports_unavailable_without_repair(self):
        for statement in ("DELETE FROM config_revisions", "UPDATE schema_meta SET value='999'"):
            with self.subTest(statement=statement):
                self.admin.db.execute(statement)
                self.admin.db.commit()
                before = list(self.admin.db.iterdump())
                self.assertFalse(self.admin.public_snapshot(self.config)["available"])
                self.assertEqual(list(self.admin.db.iterdump()), before)

    def test_public_snapshot_uses_one_select_under_the_store_lock(self):
        queries = []
        class Guard:
            depth = 0
            def __enter__(guard): guard.depth += 1
            def __exit__(guard, *args): guard.depth -= 1
        guard = Guard()
        original = self.admin.lock
        self.admin.lock = guard
        def traced(sql):
            if guard.depth == 0:
                queries.append("UNLOCKED")
            queries.append(sql)
        self.admin.db.set_trace_callback(traced)
        try:
            self.admin.public_snapshot(self.config)
        finally:
            self.admin.lock = original
            self.admin.db.set_trace_callback(None)
        self.assertNotIn("UNLOCKED", queries)
        self.assertEqual(len(queries), 1)

    def test_http_gets_and_rejected_mutations_leave_database_unchanged(self):
        self.add_revision(config='{"token":"SENSITIVE_CONFIG"}')
        class Store:
            network = "192.0.2.0/24"
        before = list(self.admin.db.iterdump())
        traces = []
        self.admin.db.set_trace_callback(traces.append)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Store(), Path(__file__).parents[1] / "static", self.config, self.admin))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for method, path in [("GET", "/api/config")] * 3 + [("GET", "/settings"), ("GET", "/settings.js"), ("POST", "/api/config"), ("PUT", "/api/config"), ("PATCH", "/api/config"), ("DELETE", "/api/config")]:
                connection = HTTPConnection("127.0.0.1", server.server_port)
                connection.request(method, path)
                response = connection.getresponse()
                body = response.read().decode()
                if method == "GET":
                    self.assertEqual(response.status, 200)
                    if path == "/api/config":
                        payload = json.loads(body)
                        self.assertTrue(payload["read_only"])
                        self.assertEqual(payload["interval_seconds"], 7)
                        self.assertNotIn("SENSITIVE", body)
                        self.assertEqual(response.getheader("Cache-Control"), "no-store")
                else:
                    self.assertGreaterEqual(response.status, 400)
                connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
            self.admin.db.set_trace_callback(None)
        self.assertEqual(list(self.admin.db.iterdump()), before)
        self.assertTrue(all(sql.lstrip().upper().startswith(("SELECT", "WITH")) for sql in traces), traces)

    def test_http_keeps_runtime_visible_if_administration_read_fails(self):
        class Store:
            network = "192.0.2.0/24"
        class BrokenAdmin:
            def public_snapshot(self, config):
                raise sqlite3.OperationalError("SENSITIVE_SQL_PATH")
        for admin in (None, BrokenAdmin()):
            with self.subTest(admin=type(admin).__name__):
                server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Store(), Path(__file__).parents[1] / "static", self.config, admin))
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                connection = HTTPConnection("127.0.0.1", server.server_port)
                try:
                    connection.request("GET", "/api/config")
                    response = connection.getresponse()
                    body = response.read().decode()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(json.loads(body)["interval_seconds"], 7)
                    self.assertFalse(json.loads(body)["administration"]["available"])
                    self.assertNotIn("SENSITIVE", body)
                finally:
                    connection.close()
                    server.shutdown()
                    server.server_close()
                    thread.join()

    def test_settings_javascript_behaviors(self):
        result = subprocess.run(["node", "--test", "tests/test_settings.js"], cwd=Path(__file__).parents[1], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
