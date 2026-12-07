"""TLS behavior with temporary certificates, no production databases or keys."""
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import warnings
from http.client import HTTPSConnection
from pathlib import Path
from unittest.mock import Mock, patch

from backend import http
from backend import app
from backend.admin import AdminStore


class TLSBehaviorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert = Path(cls.tmp.name) / "leaf.crt"
        cls.key = Path(cls.tmp.name) / "leaf.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(cls.key), "-out", str(cls.cert), "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:FALSE"], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_serve_rejects_missing_tls_before_binding_or_polling(self):
        for cert, key in [(None, None), (self.cert, None), (None, self.key)]:
            with self.subTest(cert=bool(cert), key=bool(key)), patch.object(http, "ThreadingHTTPServer") as server:
                monitor = Mock()
                with self.assertRaises(ValueError):
                    http.serve(Mock(), monitor, "127.0.0.1", 0, ".", tls_cert=cert, tls_key=key)
                server.assert_not_called()
                monitor.run_forever.assert_not_called()

    def test_cli_validates_tls_before_opening_databases(self):
        with patch("sys.argv", ["monitor", "--tls-cert", str(self.cert)+".missing", "--tls-key", str(self.key)]), \
             patch.object(app, "HostStore") as hosts, patch.object(app, "AdminStore") as admin:
            with self.assertRaises((OSError, ssl.SSLError)):
                app.main()
            hosts.assert_not_called()
            admin.assert_not_called()

    def test_git_ignores_future_pem_and_certificate_files(self):
        root = Path(__file__).parents[1]
        for name in ["tls/server.key", "tls/server.crt", "tls/future.pem", "tls/archive/old.key"]:
            result = subprocess.run(["git", "check-ignore", name], cwd=root, capture_output=True)
            self.assertEqual(result.returncode, 0, name)

    def test_service_template_uses_only_a_disabled_documentation_scope(self):
        root = Path(__file__).parents[1]
        unit = (root / "soc-icmp-monitor.service").read_text()
        self.assertIn("--network 192.0.2.0/24", unit)
        self.assertIn("--interface documentation-only", unit)
        self.assertNotIn("192.168.", unit)
        self.assertNotIn("--tcp-interval", unit)
        self.assertNotIn("--icmp-discovery-interval", unit)
        self.assertIn("--bootstrap-disabled", unit)
        self.assertIn("--agent-port 8443", unit)
        self.assertIn("--admin-db /var/lib/network-monitor/admin.sqlite3", unit)
        agent_unit=(root / "soc-icmp-agent.service").read_text()
        self.assertIn("--mode agent",agent_unit)
        self.assertIn("StateDirectory=network-monitor-agent",agent_unit)
        self.assertNotIn("--enroll",agent_unit)

    def test_bootstrap_scope_requires_explicit_enablement(self):
        from types import SimpleNamespace
        from backend.scopes import bootstrap_scope_from_cli

        scope = bootstrap_scope_from_cli(SimpleNamespace(
            network="192.0.2.0/24", interface="documentation-only", workers=16,
            bootstrap_disabled=True,
        ))

        self.assertFalse(scope.enabled)

    def test_invalid_tls_never_binds_or_starts_monitor(self):
        with patch.object(http, "TLSHTTPServer") as server:
            monitor = Mock()
            with self.assertRaises(OSError):
                http.serve(Mock(), monitor, "127.0.0.1", 0, ".", tls_cert=str(self.cert)+".missing", tls_key=self.key)
            server.assert_not_called()
            monitor.run_forever.assert_not_called()

    def test_context_minimum_cipher_policy_and_mismatched_keys(self):
        context = http.create_tls_context(self.cert, self.key)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(context.options & ssl.OP_NO_COMPRESSION)
        self.assertFalse(any(cipher["protocol"] in {"SSLv3", "TLSv1", "TLSv1.1"} for cipher in context.get_ciphers()))
        other_key = Path(self.tmp.name) / "other.key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(other_key)], check=True, capture_output=True)
        with self.assertRaises(ssl.SSLError):
            http.create_tls_context(self.cert, other_key)

    def test_ca_signed_ecdsa_certificate_and_full_chain_are_supported(self):
        root = Path(self.tmp.name)
        ca, ca_key = root / "ca.crt", root / "ca.key"
        leaf, key, csr = root / "signed.crt", root / "signed.key", root / "signed.csr"
        commands = [
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Temporary Test CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(ca_key), "-out", str(ca)],
            ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(key), "-out", str(csr)],
            ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key), "-set_serial", "2", "-days", "1", "-copy_extensions", "copy", "-out", str(leaf)],
        ]
        for command in commands:
            subprocess.run(command, check=True, capture_output=True)
        chain = root / "fullchain.pem"
        chain.write_bytes(leaf.read_bytes() + ca.read_bytes())
        context = http.create_tls_context(chain, key)
        class Store:
            network = "192.0.2.0/24"
        server = http.TLSHTTPServer(("127.0.0.1", 0), http.make_handler(Store(), root), context)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = ssl.create_default_context(cafile=ca)
        client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_2
        connection = HTTPSConnection("127.0.0.1", server.server_port, context=client, timeout=2)
        try:
            connection.request("GET", "/api/config")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_https_handshake_isolated_from_accept_loop_and_routes_protected(self):
        # Exercise the real serve entry point, using a stopped-in-place fake
        # monitor/store. All sockets and certificates are temporary.
        class Store:
            network = "192.0.2.0/24"
            def close(self): pass
        monitor = Mock()
        holder = {}
        errors = []
        ready = threading.Event()
        original = http.TLSHTTPServer
        def capture_server(*args, **kwargs):
            server = original(*args, **kwargs)
            holder["server"] = server
            ready.set()
            return server
        def run():
            try:
                http.serve(Store(), monitor, "127.0.0.1", 0, Path(__file__).parents[1] / "static", tls_cert=self.cert, tls_key=self.key)
            except BaseException as exc:
                errors.append(exc)
                ready.set()
        with patch.object(http, "TLSHTTPServer", side_effect=capture_server):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.assertTrue(ready.wait(3))
            self.assertFalse(errors, errors)
            server = holder["server"]
            port = server.server_address[1]
            stalled = socket.create_connection(("127.0.0.1", port), timeout=1)
            try:
                context = ssl.create_default_context(cafile=self.cert)
                connection = HTTPSConnection("localhost", port, context=context, timeout=1)
                try:
                    connection.request("GET", "/api/config")
                    response = connection.getresponse()
                    self.assertEqual(response.status, 200)
                    response.read()
                finally:
                    connection.close()
                for version in [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]:
                    if version == ssl.TLSVersion.TLSv1_3 and not ssl.HAS_TLSv1_3:
                        continue
                    context.minimum_version = context.maximum_version = version
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                        with context.wrap_socket(raw, server_hostname="localhost") as tls:
                            self.assertEqual(tls.version(), "TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3")
                            tls.sendall(b"GET /api/config HTTP/1.0\r\n\r\n")
                            self.assertIn(b"200 OK", tls.recv(4096))
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    raw.sendall(b"GET /api/config HTTP/1.0\r\n\r\n")
                    try:
                        plain = raw.recv(1024)
                    except ConnectionResetError:
                        plain = b""
                    self.assertNotIn(b"HTTP/", plain)
                context = ssl.create_default_context(cafile=self.cert)
                for target in ["/tls/server.key", "/../tls/server.key", "/tls/server.crt", "/data/admin.sqlite3"]:
                    connection = HTTPSConnection("localhost", port, context=context, timeout=2)
                    try:
                        connection.request("GET", target)
                        response = connection.getresponse()
                        self.assertEqual(response.status, 404, target)
                        self.assertNotIn(b"PRIVATE KEY", response.read())
                    finally:
                        connection.close()
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    legacy.check_hostname = False
                    legacy.verify_mode = ssl.CERT_NONE
                    legacy.minimum_version = legacy.maximum_version = ssl.TLSVersion.TLSv1_1
                    legacy.set_ciphers("ALL:@SECLEVEL=0")
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    with self.assertRaises(ssl.SSLError):
                        legacy.wrap_socket(raw, server_hostname="localhost")
            finally:
                stalled.close()
                server.shutdown()
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)

    def test_serve_starts_separate_agent_tls_listener_with_machine_routes_only(self):
        class Store:
            network = "192.0.2.0/24"
            def close(self): pass
        holder = {}
        errors = []
        ready = threading.Event()
        monitor = Mock()
        admin = AdminStore(Path(self.tmp.name) / "listener-admin.sqlite3")
        original_ui = http.TLSHTTPServer
        from backend import agent_http
        original_agent = agent_http.AgentHTTPServer

        def capture_ui(*args, **kwargs):
            server = original_ui(*args, **kwargs)
            holder["ui"] = server
            return server

        def capture_agent(*args, **kwargs):
            server = original_agent(*args, **kwargs)
            holder["agent"] = server
            ready.set()
            return server

        def run():
            try:
                http.serve(Store(), monitor, "127.0.0.1", 0,
                           Path(__file__).parents[1] / "static", admin=admin,
                           tls_cert=self.cert, tls_key=self.key,
                           agent_bind="127.0.0.1", agent_port=0)
            except BaseException as exc:
                errors.append(exc)
                ready.set()

        with patch.object(http, "TLSHTTPServer", side_effect=capture_ui), \
             patch.object(agent_http, "AgentHTTPServer", side_effect=capture_agent):
            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.assertTrue(ready.wait(3))
            self.assertFalse(errors, errors)
            ui = holder["ui"]
            agent = holder["agent"]
            context = ssl.create_default_context(cafile=self.cert)
            for server, path, expected in ((agent, "/api/state", 404),
                                           (agent, "/api/agent/v1/control", 401),
                                           (ui, "/api/config", 200)):
                connection = HTTPSConnection("localhost", server.server_port, context=context, timeout=2)
                try:
                    connection.request("GET" if path != "/api/agent/v1/control" else "POST", path,
                                       None if path != "/api/agent/v1/control" else b"{}",
                                       {"Content-Type":"application/json"})
                    response = connection.getresponse()
                    self.assertEqual(response.status, expected, path)
                    response.read()
                finally:
                    connection.close()
            ui.shutdown()
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)
