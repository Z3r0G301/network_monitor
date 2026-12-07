"""Server-side per-agent revision and heartbeat state behavior."""
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from backend.admin import AdminStore
from backend.agent_protocol import credential_digest, generate_agent_credential
from backend.config import RuntimeConfig
from backend.scopes import ScopeSpec


PROFILE = {
    "interval_seconds": 5, "timeout_seconds": 1, "retry_delays_seconds": [1, 2],
    "max_in_flight": 2, "discovery_rate_per_second": 1,
    "max_candidates": 16, "tcp_ports": [443],
}


def scope(owner, cidr, name):
    return ScopeSpec.from_mapping({
        "id": str(uuid4()), "slug": f"{owner[-8:]}-{name.lower().replace(' ', '-')}", "name": name,
        "cidr": cidr, "mode": "l3", "collector_id": owner, "interface": "eth0",
        "methods": ["icmp", "tcp"], "enabled": False, "probe_profile": PROFILE,
    })


class AgentControlStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3")

    def tearDown(self):
        self.admin.close()
        self.tmp.cleanup()

    def enroll(self, name):
        invite = self.admin.create_invitation("operator", "a" * 64, now=1000)
        credential = generate_agent_credential()
        agent = self.admin.consume_invitation(
            invite["token"], "i" * 22, credential_digest(credential), name, now=1001,
        )
        return agent["agent_id"], credential

    def test_new_agent_has_empty_safe_config_and_heartbeat_sets_real_health(self):
        agent_id, _ = self.enroll("agent-west")
        config = self.admin.get_agent_runtime_config(agent_id)
        self.assertEqual(config["revision"], 1)
        self.assertEqual(config["config"]["scopes"], [])
        self.assertEqual(config["status"], "pending")
        self.assertTrue(self.admin.record_agent_control(agent_id, 1, 1, [], "HEALTHY", now=1002))
        status = self.admin.get_agent_status(agent_id, now=1003)
        self.assertEqual(status["last_seen"], 1002)
        self.assertEqual(status["reported_revision"], 1)
        self.assertEqual(status["health"], "HEALTHY")
        self.assertEqual(status["applied_revision"], 1)
        self.assertEqual(self.admin.get_agent_status(agent_id, now=1018)["health"], "STALE")

    def test_agent_config_revision_changes_only_when_its_scope_set_changes(self):
        agent_a, _ = self.enroll("agent-a")
        agent_b, _ = self.enroll("agent-b")
        local = scope("local", "192.0.2.0/28", "Casa")
        a = scope(agent_a, "198.51.100.0/28", "A")
        b = scope(agent_b, "198.18.0.0/28", "B")
        first_global = self.admin.request_runtime_config("operator", RuntimeConfig(1, (local, a, b), 8, 900))
        self.admin.mark_config_applied(first_global)
        a_rev = self.admin.get_agent_runtime_config(agent_a)["revision"]
        b_rev = self.admin.get_agent_runtime_config(agent_b)["revision"]

        changed_b = scope(agent_b, str(b.network), "B renamed")
        second_global = self.admin.request_runtime_config("operator", RuntimeConfig(1, (local, a, changed_b), 8, 900))
        self.admin.mark_config_applied(second_global)

        self.assertEqual(self.admin.get_agent_runtime_config(agent_a)["revision"], a_rev)
        self.assertEqual(self.admin.get_agent_runtime_config(agent_b)["revision"], b_rev + 1)
        self.assertEqual(self.admin.get_agent_runtime_config(agent_b)["config"]["scopes"][0]["name"], "B renamed")

    def test_heartbeat_from_revoked_agent_is_rejected_and_does_not_refresh_last_seen(self):
        agent_id, _ = self.enroll("agent-west")
        self.assertTrue(self.admin.revoke_agent(agent_id, "operator", now=1002))
        self.assertFalse(self.admin.record_agent_control(agent_id, 1, 1, [], "HEALTHY", now=1010))
        status = self.admin.get_agent_status(agent_id, now=1010)
        self.assertEqual(status["health"], "DISABLED")
        self.assertIsNone(status["last_seen"])

    def test_agent_control_allowlist_never_returns_credential_or_invitation_material(self):
        agent_id, credential = self.enroll("agent-west")
        self.admin.record_agent_control(agent_id, 1, 1, ["icmp"], "HEALTHY", now=1002)
        status = self.admin.get_agent_status(agent_id, now=1003)
        serialized = repr(status)
        self.assertNotIn(credential, serialized)
        self.assertNotIn("secret_hash", serialized)
        self.assertEqual(set(status), {
            "agent_id", "display_name", "kind", "enabled", "last_seen",
            "last_seen_iso", "reported_revision", "desired_revision",
            "applied_revision", "health", "protocol_version", "capabilities",
            "scan_status",
        })


if __name__ == "__main__":
    unittest.main()
