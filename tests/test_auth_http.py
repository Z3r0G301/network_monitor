"""Authentication over real TLS, using temporary users, keys and databases."""
import json
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import Mock

from backend.admin import AdminStore
from backend.auth import AuthManager
from backend.config import MonitorConfig
from backend.http import TLSHTTPServer, create_tls_context, make_handler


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
        self.server = TLSHTTPServer(("127.0.0.1", 0), make_handler(self.store, Path(__file__).parents[1] / "static", MonitorConfig(), self.admin, self.auth), create_tls_context(self.cert, self.key))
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

    def test_put_rejects_missing_auth_csrf_and_wrong_or_absent_origin(self):
        cookie, csrf, _ = self.login()
        path="/api/hosts/test/description"
        for headers, expected in [({},401), ({"Cookie":cookie,"Origin":self.origin},403),
                                  ({"Cookie":cookie,"X-CSRF-Token":csrf},403),
                                  ({"Cookie":cookie,"X-CSRF-Token":csrf,"Origin":"https://evil.test"},403)]:
            with self.subTest(headers=list(headers)):
                status, _, _=self.request("PUT",path,{"description":"draft"},{"Content-Type":"application/json",**headers})
                self.assertEqual(status,expected)
        self.store.set_description.assert_not_called()
        status, _, _=self.request("PUT",path,{"description":"draft"},{"Content-Type":"application/json","Cookie":cookie,"X-CSRF-Token":csrf,"Origin":self.origin})
        self.assertEqual(status,200)
        self.store.set_description.assert_called_once_with("test","draft")

    def test_put_fails_closed_when_auth_manager_is_absent(self):
        handler = make_handler(self.store, Path(__file__).parents[1] / "static")
        original = self.server.RequestHandlerClass
        self.server.RequestHandlerClass = handler
        try:
            self.assertEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"})[0],401)
            self.store.set_description.assert_not_called()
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
        self.store.set_description.assert_not_called()

    def test_login_body_lengths_wrong_host_and_nonascii_csrf_are_rejected(self):
        base={"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings"}
        for length in ["-1","4097"]:
            self.assertEqual(self.request("POST","/api/auth/login",headers={**base,"Content-Length":length})[0],400)
        self.assertEqual(self.request("POST","/api/auth/login",{},headers={**base,"Host":"evil.test"})[0],403)
        cookie,csrf,_=self.login()
        self.assertEqual(self.request("PUT","/api/hosts/test/description",{"description":"draft"},{"Origin":self.origin,"Content-Type":"application/json","Cookie":cookie,"X-CSRF-Token":"é"})[0],403)
        self.store.set_description.assert_not_called()

    def test_second_login_rotates_session_and_mutation_audits_no_password(self):
        cookie,csrf,_=self.login()
        status,headers,body=self.request("POST","/api/auth/login",{"username":"operator","password":"temporary-test-password"},{"Origin":self.origin,"Content-Type":"application/json","X-Requested-With":"SOC-Settings","Cookie":cookie})
        self.assertEqual(status,200)
        self.assertNotEqual(headers["Set-Cookie"].split(";",1)[0],cookie)
        self.assertFalse(json.loads(self.request("GET","/api/auth/session",headers={"Cookie":cookie})[2])["authenticated"])
        self.assertNotIn("temporary-test-password",json.dumps(self.admin.audit_events()))
