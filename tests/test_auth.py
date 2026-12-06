import tempfile
import unittest
import json
import sqlite3
import warnings
from contextlib import closing
from unittest.mock import patch
from pathlib import Path

from backend.admin import AdminStore
from backend.auth import AuthManager


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AdminStore(Path(self.tmp.name) / "admin.sqlite3", {"read_only": True})
        self.store.create_admin("operator", "correct-horse-battery")
        self.auth = AuthManager(self.store, "https://monitor.test:8088")

    def tearDown(self):
        self.store.close(); self.tmp.cleanup()

    def test_login_returns_opaque_session_and_csrf(self):
        result, error = self.auth.login("operator", "correct-horse-battery", "127.0.0.1")
        self.assertIsNone(error)
        token, csrf = result
        current = self.auth.session({"Cookie": f"{self.auth.COOKIE_NAME}={token}"})
        self.assertEqual(current[1]["csrf"], csrf)
        self.assertTrue(self.auth.csrf_ok({"X-CSRF-Token": csrf}, current[1]))

    def test_invalid_login_and_rate_limit(self):
        for _ in range(5): self.assertEqual(self.auth.login("operator", "wrong-password", "127.0.0.2")[1], "invalid")
        self.assertEqual(self.auth.login("operator", "wrong-password", "127.0.0.2")[1], "rate")

    def test_origin_is_exact(self):
        self.assertTrue(self.auth.origin_ok({"Origin": "https://monitor.test:8088"}))
        self.assertFalse(self.auth.origin_ok({"Origin": "https://evil.test"}))
        self.assertFalse(self.auth.origin_ok({}))
        self.assertFalse(self.auth.origin_ok({"Origin": "null"}))

    def test_auth_ui_regressions(self):
        import subprocess
        result = subprocess.run(["node", "--test", "tests/test_auth_ui.js"], cwd=Path(__file__).parents[1], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_session_does_not_renew_on_background_reads_and_honors_expiry(self):
        (token, _), _ = self.auth.login("operator", "correct-horse-battery", "127.0.0.1")
        headers = {"Cookie": f"{self.auth.COOKIE_NAME}={token}"}
        last_seen = self.auth.sessions[token]["last_seen"]
        self.auth.session(headers)
        self.assertEqual(self.auth.sessions[token]["last_seen"], last_seen)
        self.auth.sessions[token]["created"] -= 28801
        self.assertIsNone(self.auth.session(headers))

    def test_generation_change_and_disabled_account_invalidate_active_sessions(self):
        (token, _), _ = self.auth.login("operator", "correct-horse-battery", "127.0.0.1")
        self.store.db.execute("UPDATE admin_users SET credential_generation=credential_generation+1")
        self.store.db.commit()
        self.assertIsNone(self.auth.session({"Cookie": f"{self.auth.COOKIE_NAME}={token}"}))
        (token, _), _ = self.auth.login("operator", "correct-horse-battery", "127.0.0.1")
        self.store.db.execute("UPDATE admin_users SET disabled=1")
        self.store.db.commit()
        self.assertIsNone(self.auth.session({"Cookie": f"{self.auth.COOKIE_NAME}={token}"}))

    def test_hash_cost_is_bounded_and_verification_returns_no_hash_material(self):
        row = self.store.db.execute("SELECT * FROM admin_users").fetchone()
        params = json.loads(row["parameters_json"])
        self.assertGreaterEqual(params["n"] * params["p"], 131072)
        user = self.store.verify_admin("operator", "correct-horse-battery")
        self.assertEqual(set(user), {"user_id", "username", "credential_generation"})
        self.store.db.execute("UPDATE admin_users SET algorithm='unsupported'")
        self.store.db.commit()
        self.assertIsNone(self.store.verify_admin("operator", "correct-horse-battery"))

    def test_authentication_limits_do_not_hold_session_lock_during_hash(self):
        original = self.store.verify_admin
        def verify(username, password):
            self.assertFalse(self.auth.lock._is_owned())
            return original(username, password)
        with patch.object(self.store, "verify_admin", side_effect=verify):
            self.assertIsNone(self.auth.login("operator", "correct-horse-battery", "127.0.0.1")[1])

    def test_sessions_and_remote_attempt_records_are_bounded(self):
        self.auth.MAX_SESSIONS = 2
        self.auth.MAX_REMOTES = 2
        for index in range(3):
            self.auth.login("operator", "correct-horse-battery", f"remote-{index}")
        self.assertLessEqual(len(self.auth.sessions), 2)
        for index in range(4):
            self.auth.login("absent", "wrong-password", f"invalid-{index}")
        self.assertLessEqual(len(self.auth.failures), 2)

    def test_idle_expiry_restart_and_hash_slot_fail_closed(self):
        (token, _), _ = self.auth.login("operator", "correct-horse-battery", "127.0.0.1")
        headers={"Cookie":f"{self.auth.COOKIE_NAME}={token}"}
        restarted=AuthManager(self.store,self.auth.origin)
        self.assertIsNone(restarted.session(headers))
        self.auth.sessions[token]["last_seen"] -= 1801
        self.assertIsNone(self.auth.session(headers))
        with patch.object(self.auth._verify_slot,"acquire",return_value=False), patch.object(self.store,"verify_admin") as verify:
            self.assertEqual(self.auth.login("operator","correct-horse-battery","127.0.0.1")[1],"rate")
            verify.assert_not_called()

    def test_public_origin_is_canonical_and_rejects_wildcards_or_bad_ports(self):
        self.assertEqual(AuthManager.normalize_origin("https://Monitor.Test:443/"),"https://monitor.test")
        for origin in ["http://monitor.test", "https://0.0.0.0:8088", "https://monitor.test:invalid", "https://user:password@monitor.test", "https://monitor.test/path"]:
            with self.assertRaises(ValueError): AuthManager(self.store,origin)

    def test_cli_does_not_bootstrap_fake_monitor_configuration(self):
        from backend.admin_cli import main
        path = Path(self.tmp.name) / "cli.sqlite3"
        with patch("sys.argv", ["admin_cli", "--db", str(path)]), patch("builtins.input", return_value="operator"), patch("getpass.getpass", side_effect=["temporary-test-password", "temporary-test-password"]), patch("builtins.print"):
            main()
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM config_revisions").fetchone()[0], 0)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_cli_aborts_on_getpass_fallback_without_creating_database(self):
        from backend.admin_cli import main
        from getpass import GetPassWarning
        path = Path(self.tmp.name) / "no-tty.sqlite3"
        def insecure(*args):
            warnings.warn("no echo control", GetPassWarning)
            return "temporary-test-password"
        with patch("sys.argv", ["admin_cli", "--db", str(path)]), patch("builtins.input", return_value="operator"), patch("getpass.getpass", side_effect=insecure):
            with self.assertRaises(SystemExit):
                main()
        self.assertFalse(path.exists())

    def test_schema_migration_preserves_revisions_and_keeps_public_diagnostics(self):
        revisions = list(self.store.db.execute("SELECT * FROM config_revisions"))
        self.store.db.execute("UPDATE schema_meta SET value='1'")
        self.store.db.commit()
        path=self.store.db_path
        self.store.close()
        self.store=AdminStore(path,{"read_only":True})
        self.assertEqual([tuple(r) for r in self.store.db.execute("SELECT * FROM config_revisions")],[tuple(r) for r in revisions])
        self.assertEqual(self.store.public_snapshot({"read_only":True})["schema_version"],3)
        self.assertTrue(self.store.public_snapshot({"read_only":True})["available"])


if __name__ == "__main__": unittest.main()
