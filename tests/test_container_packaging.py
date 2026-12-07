"""Static contracts for container packaging without launching scanners."""
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # Container packaging validation is optional in minimal test environments.
    yaml = None


ROOT = Path(__file__).parents[1]


class UniqueKeyLoader(yaml.SafeLoader if yaml else object):
    """Reject duplicate Compose keys instead of silently accepting the last one."""


if yaml:
    def _construct_unique_mapping(loader, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping", node.start_mark,
                    f"found duplicate key {key!r}", key_node.start_mark,
                )
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping,
    )


@unittest.skipIf(yaml is None, "PyYAML is required to validate Compose manifests")
class ContainerPackagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.load((ROOT / "compose.yaml").read_text(), Loader=UniqueKeyLoader)
        cls.server = cls.compose["services"]["server"]
        cls.agent = cls.compose["services"]["agent"]

    def test_compose_runs_server_by_default_and_gates_remote_agent_profile(self):
        self.assertNotIn("profiles", self.server)
        self.assertEqual(self.agent["profiles"], ["agent"])
        self.assertIn("--mode", self.server["command"])
        self.assertEqual(self.server["command"][self.server["command"].index("--mode") + 1], "server")
        self.assertIn("--mode", self.agent["command"])
        self.assertEqual(self.agent["command"][self.agent["command"].index("--mode") + 1], "agent")
        server_url = self.agent["command"][self.agent["command"].index("--server") + 1]
        self.assertIn("SOC_SERVER_URL:?", server_url)

    def test_l2_services_use_host_network_with_only_raw_socket_capability(self):
        for service in (self.server, self.agent):
            with self.subTest(service=service):
                self.assertEqual(service["network_mode"], "host")
                self.assertEqual(service["cap_add"], ["NET_RAW"])
                self.assertIn("ALL", service["cap_drop"])
                self.assertNotIn("privileged", service)
                self.assertNotIn("ports", service)

    def test_raw_socket_capability_is_limited_to_probe_binaries(self):
        for service in (self.server, self.agent):
            with self.subTest(service=service):
                self.assertNotIn("no-new-privileges:true", service.get("security_opt", []))
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("libcap2-bin", dockerfile)
        self.assertIn("setcap cap_net_raw+ep /usr/bin/ping", dockerfile)
        self.assertIn("setcap cap_net_raw+ep /usr/bin/arping", dockerfile)

    def test_network_listeners_default_to_loopback(self):
        self.assertIn("127.0.0.1", self.server["environment"]["SOC_BIND"])
        agent_bind = self.server["command"][self.server["command"].index("--agent-bind") + 1]
        self.assertIn("127.0.0.1", agent_bind)
        env_example = (ROOT / ".env.example").read_text()
        self.assertIn("SOC_BIND=127.0.0.1", env_example)
        self.assertIn("SOC_AGENT_BIND=127.0.0.1", env_example)

    def test_server_persists_databases_and_mounts_tls_read_only(self):
        mounts = self.server["volumes"]
        self.assertTrue(any("/var/lib/network-monitor" in mount for mount in mounts))
        self.assertTrue(any("/run/tls/server-leaf.crt:ro" in mount for mount in mounts))
        self.assertTrue(any("/run/tls/server.key:ro" in mount for mount in mounts))
        self.assertIn("--bootstrap-disabled", self.server["command"])
        self.assertIn("--public-origin", self.server["command"])
        public_origin = self.server["command"][self.server["command"].index("--public-origin") + 1]
        self.assertIn("127.0.0.1", public_origin)
        for argument in ("--bind", "--port", "--agent-bind", "--agent-port", "--interface", "--tls-cert", "--tls-key"):
            self.assertIn(argument, self.server["command"])
        interface = self.server["command"][self.server["command"].index("--interface") + 1]
        self.assertIn("SOC_INTERFACE", interface)

    def test_server_healthcheck_command_is_valid_python(self):
        code = self.server["healthcheck"]["test"][-1]
        compile(code, "compose-healthcheck", "exec")

    def test_agent_persists_state_independently(self):
        self.assertTrue(any("/var/lib/network-monitor-agent" in mount for mount in self.agent["volumes"]))
        self.assertIn("--state", self.agent["command"])
        self.assertIn("unless-stopped", self.agent["restart"])

    def test_image_is_nonroot_and_contains_network_probe_utilities(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        for package in ("iproute2", "iputils-ping", "iputils-arping"):
            self.assertIn(package, dockerfile)
        self.assertRegex(dockerfile, r"(?m)^USER\s+")
        self.assertIn('test "${APP_UID}" -gt 0', dockerfile)
        self.assertIn('test "${APP_GID}" -gt 0', dockerfile)
        self.assertIn("ENTRYPOINT", dockerfile)

    def test_build_context_excludes_runtime_data_and_local_secrets(self):
        dockerignore = (ROOT / ".dockerignore").read_text()
        for pattern in ("data/", "tls/", ".env", ".git"):
            self.assertIn(pattern, dockerignore)
        gitignore = (ROOT / ".gitignore").read_text()
        self.assertIn("!/.env.example", gitignore)
        self.assertTrue((ROOT / ".env.example").is_file())

    def test_development_override_mounts_source_without_replacing_runtime_volumes(self):
        override = yaml.load((ROOT / "compose.dev.yaml").read_text(), Loader=UniqueKeyLoader)
        mounts = override["services"]["server"]["volumes"]
        self.assertTrue(any("/opt/network-monitor/backend:ro" in mount for mount in mounts))
        self.assertFalse(any("/tls" in mount for mount in mounts))

    def test_operator_guide_covers_l2_tls_bind_firewall_and_volume_preservation(self):
        readme = (ROOT / "README.md").read_text()
        for phrase in ("Docker Engine en Linux", "network_mode: host", "CAP_NET_RAW",
                       "SOC_PUBLIC_ORIGIN", "firewall", "docker compose down -v",
                       "compose.dev.yaml", "--enroll"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, readme)

    def test_compose_cli_validates_the_complete_env_example_when_available(self):
        import shutil
        import subprocess
        if not shutil.which("docker"):
            self.skipTest("Docker CLI is not installed in this environment")
        result = subprocess.run(["docker", "compose", "--env-file", ".env.example",
                                 "config", "--quiet"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
