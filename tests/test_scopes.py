"""Behavioral tests for typed, safe network-scope configuration."""

import unittest
from types import SimpleNamespace
from uuid import uuid4

from backend.scopes import ScopeSpec, bootstrap_scope_from_cli, validate_scope_set
from backend.config import RuntimeConfig


PROFILE = {
    "interval_seconds": 5,
    "timeout_seconds": 1,
    "retry_delays_seconds": [1, 2],
    "max_in_flight": 4,
    "discovery_rate_per_second": 10,
    "max_candidates": 256,
    "tcp_ports": [80, 443],
}


def scope(**overrides):
    """Returns an independently valid L3 scope payload."""
    payload = {
        "id": str(uuid4()),
        "slug": "routed",
        "name": "Routed network",
        "cidr": "198.51.100.0/30",
        "mode": "l3",
        "collector_id": "local",
        "interface": "eth0",
        "methods": ["icmp", "tcp"],
        "enabled": True,
        "probe_profile": PROFILE,
    }
    payload.update(overrides)
    return payload


class ScopeValidationTests(unittest.TestCase):
    """Validation rejects configurations that could misidentify or flood hosts."""

    def test_l3_rejects_arp_ipv6_and_overlapping_scope(self):
        routed = ScopeSpec.from_mapping(scope())
        self.assertEqual(routed.mode, "l3")
        with self.assertRaises(ValueError):
            ScopeSpec.from_mapping(scope(methods=["arp"]))
        with self.assertRaises(ValueError):
            ScopeSpec.from_mapping(scope(cidr="2001:db8::/64"))
        with self.assertRaises(ValueError):
            validate_scope_set((routed, ScopeSpec.from_mapping(scope(
                slug="overlap", cidr="198.51.100.2/31",
            ))))

    def test_l2_requires_interface_and_l3_profile_has_safe_bounds(self):
        with self.assertRaises(ValueError):
            ScopeSpec.from_mapping(scope(
                mode="l2", methods=["icmp", "arp"], interface=None,
            ))
        with self.assertRaises(ValueError):
            ScopeSpec.from_mapping(scope(probe_profile={**PROFILE, "max_candidates": 257}))
        with self.assertRaises(ValueError):
            ScopeSpec.from_mapping(scope(probe_profile={**PROFILE, "tcp_ports": [0]}))

    def test_bootstrap_preserves_the_existing_authorized_l2_scope(self):
        bootstrap = bootstrap_scope_from_cli(SimpleNamespace(
            network="192.0.2.0/30", interface="eth0", interval=5, timeout=1,
            retry_delays=(1, 2), workers=8, tcp_ports=(80, 443),
        ))
        self.assertEqual(bootstrap.mode, "l2")
        self.assertEqual(str(bootstrap.network), "192.0.2.0/30")
        self.assertEqual(bootstrap.interface, "eth0")
        self.assertTrue(bootstrap.enabled)
        self.assertEqual(bootstrap.methods, ("icmp", "arp", "tcp"))

    def test_runtime_configuration_exposes_scopes_without_runtime_secrets(self):
        runtime = RuntimeConfig(
            revision=7, scopes=(ScopeSpec.from_mapping(scope()),),
            global_workers=12, retention_seconds=900,
        )
        snapshot = runtime.public_snapshot()
        self.assertEqual(snapshot["revision"], 7)
        self.assertEqual(snapshot["scopes"][0]["cidr"], "198.51.100.0/30")
        self.assertNotIn("secret", repr(snapshot).lower())

    def test_runtime_can_be_idle_and_filters_scopes_by_collector(self):
        local = ScopeSpec.from_mapping(scope())
        remote = ScopeSpec.from_mapping(scope(id=str(uuid4()), slug="remote", collector_id="agent-west"))
        runtime = RuntimeConfig(revision=7, scopes=(local, remote), global_workers=12, retention_seconds=900)
        self.assertEqual([item.id for item in runtime.scopes_for("local")], [local.id])
        self.assertEqual([item.id for item in runtime.scopes_for("agent-west")], [remote.id])
        self.assertEqual(runtime.scopes_for("unknown"), ())
        idle = RuntimeConfig(revision=8, scopes=(), global_workers=12, retention_seconds=900)
        self.assertEqual(idle.scopes_for("local"), ())
