"""Regression tests for scoped operational identity and migration."""

import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from backend.scopes import ScopeSpec
from backend.store import HostStore
from backend.config import RuntimeConfig
from backend.admin import AdminStore
from backend.runtime import RuntimeCoordinator


PROFILE = {
    "interval_seconds": 5,
    "timeout_seconds": 1,
    "retry_delays_seconds": [1, 2],
    "max_in_flight": 4,
    "discovery_rate_per_second": 10,
    "max_candidates": 16,
    "tcp_ports": [80, 443],
}


def scoped(mode, cidr, slug, **overrides):
    payload = {
        "id": str(uuid4()), "slug": slug, "name": slug,
        "cidr": cidr, "mode": mode, "collector_id": "local",
        "methods": ["icmp", "arp", "tcp"] if mode == "l2" else ["icmp", "tcp"],
        "interface": "eth0" if mode == "l2" else None,
        "enabled": True, "probe_profile": PROFILE,
    }
    payload.update(overrides)
    return ScopeSpec.from_mapping(payload)


class ScopedStoreTests(unittest.TestCase):
    """An IPv4 address is scoped evidence, never a global host identity."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "monitor.sqlite3"
        self.store = HostStore(self.path)
        self.l2 = scoped("l2", "192.0.2.0/28", "l2")
        self.l3 = scoped("l3", "198.51.100.0/28", "l3")
        self.store.migrate_scoped(self.l2, Path(self.tmp.name) / "before-scopes.sqlite3")
        self.store.apply_scopes((self.l2, self.l3), revision=2)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_provisional_l2_host_promotes_without_losing_description(self):
        host = self.store.record_observation(self.l2, "192.0.2.10", "icmp", True, now=100)
        self.store.set_scoped_description(host["host_id"], "Office lamp", now=101)
        promoted = self.store.record_observation(
            self.l2, "192.0.2.10", "arp", True, mac="aa:bb:cc:dd:ee:ff", now=102,
        )
        self.assertEqual(promoted["host_id"], host["host_id"])
        self.assertEqual(promoted["description"], "Office lamp")
        self.assertEqual(promoted["identity_kind"], "mac")

    def test_reused_ip_with_other_mac_does_not_inherit_metadata(self):
        old = self.store.record_observation(
            self.l2, "192.0.2.11", "arp", True, mac="aa:bb:cc:dd:ee:01", now=100,
        )
        self.store.set_scoped_description(old["host_id"], "Old device", now=101)
        new = self.store.record_observation(
            self.l2, "192.0.2.11", "arp", True, mac="aa:bb:cc:dd:ee:02", now=102,
        )
        self.assertNotEqual(new["host_id"], old["host_id"])
        self.assertIsNone(new["description"])
        self.assertEqual(len(self.store.events(self.l2.id)), 3)

    def test_same_ip_in_different_scopes_remains_isolated(self):
        first = self.store.record_observation(self.l2, "192.0.2.12", "icmp", True, now=100)
        second_scope = scoped("l3", "192.0.2.0/28", "other", collector_id="other")
        self.store.apply_scopes((self.l2, self.l3, second_scope), revision=3)
        second = self.store.record_observation(second_scope, "192.0.2.12", "icmp", True, now=101)
        self.assertNotEqual(first["host_id"], second["host_id"])
        self.assertEqual(self.store.active_hosts(self.l2.id)[0]["host_id"], first["host_id"])
        self.assertEqual(self.store.active_hosts(second_scope.id)[0]["host_id"], second["host_id"])

    def test_migration_backup_is_idempotent_and_disabled_scope_pauses_hosts(self):
        self.assertTrue((Path(self.tmp.name) / "before-scopes.sqlite3").exists())
        self.store.migrate_scoped(self.l2, Path(self.tmp.name) / "second.sqlite3")
        host = self.store.record_observation(self.l3, "198.51.100.2", "tcp", True, target="443", now=100)
        paused = scoped("l3", "198.51.100.0/28", "l3", id=self.l3.id, enabled=False)
        self.store.apply_scopes((self.l2, paused), revision=4)
        active = self.store.active_hosts(self.l3.id, now=9999)
        self.assertEqual(active[0]["host_id"], host["host_id"])
        self.assertEqual(active[0]["monitoring_state"], "PAUSED")

    def test_disabled_revision_pauses_hosts_and_discards_old_job_results(self):
        admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3")
        current = RuntimeConfig(2, (self.l2, self.l3), 8, 900)
        coordinator = RuntimeCoordinator(self.store, admin, current)
        host = self.store.record_observation(self.l3, "198.51.100.3", "tcp", True, target="443", now=100)
        paused_l3 = scoped("l3", "198.51.100.0/28", "l3", id=self.l3.id, enabled=False)
        desired = RuntimeConfig(3, (self.l2, paused_l3), 8, 900)
        revision = admin.request_runtime_config("operator", desired)
        result = coordinator.apply(revision, desired)
        self.assertTrue(result.applied)
        self.assertFalse(coordinator.accept_result(type("Job", (), {
            "scope_id": self.l3.id, "config_revision": 2,
            "assignment_version": host["assignment_version"],
        })()))
        self.assertEqual(self.store.active_hosts(self.l3.id)[0]["monitoring_state"], "PAUSED")
        admin.close()

    def test_marking_missing_revision_after_a_write_is_rejected(self):
        admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3")
        admin.request_runtime_config("operator", RuntimeConfig(2, (self.l2,), 8, 900))
        with self.assertRaises(ValueError):
            admin.mark_config_applied(999)
        admin.close()

