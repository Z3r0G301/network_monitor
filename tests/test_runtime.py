"""Regression tests for scoped operational identity and migration."""

import tempfile
import unittest
from unittest.mock import patch
import threading
import time
from pathlib import Path
from uuid import uuid4

from backend.scopes import ScopeSpec
from backend.store import HostStore
from backend.config import RuntimeConfig
from backend.admin import AdminStore
from backend.runtime import RuntimeCoordinator
from backend.scheduler import ScopedProbeJob
from backend.config import MonitorConfig
from backend.service import MonitorService
from backend.probes import ProbeResult, RouteInfo, route_for_destination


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
        "interface": "eth0" if mode == "l2" else overrides.get("interface", "eth0"),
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

    def test_configuration_transaction_serializes_concurrent_read_merge_apply_sections(self):
        admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3")
        runtime = RuntimeCoordinator(self.store, admin, RuntimeConfig(1, (self.l2, self.l3), 4, 900))
        first_entered = threading.Event()
        release_first = threading.Event()
        second_entered = threading.Event()
        def first():
            with runtime.configuration_transaction():
                first_entered.set()
                release_first.wait(2)
        def second():
            first_entered.wait(2)
            with runtime.configuration_transaction():
                second_entered.set()
        first_thread = threading.Thread(target=first)
        second_thread = threading.Thread(target=second)
        try:
            first_thread.start(); second_thread.start()
            self.assertTrue(first_entered.wait(1))
            time.sleep(0.05)
            self.assertFalse(second_entered.is_set())
            release_first.set()
            self.assertTrue(second_entered.wait(1))
        finally:
            release_first.set()
            first_thread.join(2); second_thread.join(2)
            admin.close()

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

    def test_scoped_activity_attributes_scope_agent_and_description_newest_first(self):
        local = self.store.record_observation(self.l2, "192.0.2.13", "icmp", True, now=100)
        self.store.set_scoped_description(local["host_id"], "Local lamp", now=101)
        remote_scope = scoped("l3", "192.0.2.0/28", "remote", collector_id="remote-1")
        self.store.apply_scopes((self.l2, self.l3, remote_scope), revision=3)
        remote = self.store.record_observation(remote_scope, "192.0.2.13", "tcp", True, target="443", now=102)

        all_activity = self.store.scoped_activity(limit=10)
        self.assertEqual([item["scope_id"] for item in all_activity[:2]], [remote_scope.id, self.l2.id])
        self.assertEqual(all_activity[0]["agent_id"], "remote-1")
        self.assertEqual(all_activity[1]["agent_id"], "local")
        self.assertEqual(all_activity[1]["description"], "Local lamp")
        self.assertEqual(self.store.scoped_activity(agent_id="local"), [item for item in all_activity if item["agent_id"] == "local"])
        self.assertEqual(self.store.scoped_activity(agent_id="remote-1", scope_id=self.l2.id), [])

    def test_migration_backup_is_idempotent_and_disabled_scope_pauses_hosts(self):
        self.assertTrue((Path(self.tmp.name) / "before-scopes.sqlite3").exists())
        self.store.migrate_scoped(self.l2, Path(self.tmp.name) / "second.sqlite3")
        host = self.store.record_observation(self.l3, "198.51.100.2", "tcp", True, target="443", now=100)
        paused = scoped("l3", "198.51.100.0/28", "l3", id=self.l3.id, enabled=False)
        self.store.apply_scopes((self.l2, paused), revision=4)
        active = self.store.active_hosts(self.l3.id, now=9999)
        self.assertEqual(active[0]["host_id"], host["host_id"])
        self.assertEqual(active[0]["monitoring_state"], "PAUSED")

    def test_apply_empty_scope_set_pauses_every_scope(self):
        self.store.record_observation(self.l2, "192.0.2.3", "icmp", True, now=100)
        self.store.apply_scopes((), revision=3)
        self.assertEqual(self.store.active_hosts(self.l2.id)[0]["monitoring_state"], "PAUSED")
        self.assertEqual(self.store.active_hosts(self.l3.id), [])

    def test_removing_last_scope_of_one_agent_preserves_other_agent_and_history(self):
        agent_a = scoped("l3", "203.0.113.0/28", "agent-a", collector_id="agent-a")
        agent_b = scoped("l3", "198.18.0.0/28", "agent-b", collector_id="agent-b")
        self.store.apply_scopes((self.l2, self.l3, agent_a, agent_b), revision=3)
        host_a = self.store.record_observation(agent_a, "203.0.113.2", "icmp", True, now=100)
        host_b = self.store.record_observation(agent_b, "198.18.0.2", "icmp", True, now=101)

        self.store.apply_scopes((self.l2, self.l3, agent_b), revision=4)

        self.assertEqual(self.store.active_hosts(agent_a.id)[0]["monitoring_state"], "PAUSED")
        self.assertEqual(self.store.active_hosts(agent_b.id)[0]["host_id"], host_b["host_id"])
        self.assertEqual(self.store.active_hosts(agent_b.id)[0]["monitoring_state"], "ACTIVE")
        self.assertEqual(self.store.scoped_activity(agent_id="agent-a")[0]["host_id"], host_a["host_id"])

    def test_scope_id_cannot_be_reassigned_to_another_agent(self):
        host = self.store.record_observation(self.l2, "192.0.2.8", "icmp", True, now=100)
        reassigned = scoped("l2", "192.0.2.0/28", "l2-new-owner", id=self.l2.id,
                            collector_id="agent-a")
        with self.assertRaises(ValueError):
            self.store.apply_scopes((reassigned, self.l3), revision=3)
        self.assertEqual(self.store.active_hosts(self.l2.id)[0]["host_id"], host["host_id"])
        self.assertEqual(self.store.scoped_activity(scope_id=self.l2.id)[0]["agent_id"], "local")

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

    def test_failed_admin_apply_keeps_the_previous_runtime_and_scope_state(self):
        admin = AdminStore(Path(self.tmp.name) / "admin-apply-fail.sqlite3")
        current = RuntimeConfig(2, (self.l2, self.l3), 8, 900)
        coordinator = RuntimeCoordinator(self.store, admin, current)
        host = self.store.record_observation(self.l3, "198.51.100.14", "tcp", True, target="443", now=99)
        desired = RuntimeConfig(3, (self.l2,), 8, 900)
        revision = admin.request_runtime_config("operator", desired)
        with patch.object(admin, "mark_config_applied", side_effect=OSError("disk")):
            result = coordinator.apply(revision, desired)
        self.assertFalse(result.applied)
        self.assertIs(coordinator.config(), current)
        self.assertEqual(self.store.active_hosts(self.l3.id)[0]["host_id"], host["host_id"])
        self.assertEqual(self.store.active_hosts(self.l3.id)[0]["monitoring_state"], "ACTIVE")
        admin.close()

    def test_runtime_accepts_empty_scope_sets_as_a_safe_idle_state(self):
        runtime = RuntimeConfig(3, (), 8, 900)
        self.assertEqual(runtime.scopes, ())
        self.assertEqual(runtime.scopes_for("local"), ())

    def test_l3_route_must_use_scope_collector_interface(self):
        service = MonitorService(self.store, MonitorConfig())
        admin = AdminStore(Path(self.tmp.name) / "l3-route-admin.sqlite3")
        coordinator = RuntimeCoordinator(self.store, admin, RuntimeConfig(2, (self.l2, self.l3), 8, 900))
        job = ScopedProbeJob(self.l3.id, "local", None, "198.51.100.7", "icmp", "198.51.100.7", "discovery", 2, None, 1)
        with patch("backend.service.route_for_destination", return_value=RouteInfo("eth9", "198.51.100.1")):
            result = service.execute_scoped(job, self.l3, coordinator)
        self.assertEqual(result.failure_kind, "collector_error")
        self.assertEqual(self.store.active_hosts(self.l3.id), [])
        admin.close()

    def test_l3_icmp_never_looks_up_or_persists_mac(self):
        service = MonitorService(self.store, MonitorConfig())
        admin = AdminStore(Path(self.tmp.name) / "l3-admin.sqlite3")
        coordinator = RuntimeCoordinator(self.store, admin, RuntimeConfig(2, (self.l2, self.l3), 8, 900))
        job = ScopedProbeJob(self.l3.id, "local", None, "198.51.100.4", "icmp", "198.51.100.4", "discovery", 2, None, 1)
        with (patch("backend.service.route_for_destination", return_value=RouteInfo("eth0", "198.51.100.1")),
              patch("backend.service.ping_host", return_value=(True, 1.5))):
            result = service.execute_scoped(job, self.l3, coordinator)
        self.assertEqual(result, ProbeResult(True, 1.5))
        self.assertIsNone(self.store.active_hosts(self.l3.id)[0]["mac"])
        admin.close()

    def test_l2_indirect_route_becomes_collector_error_without_host_observation(self):
        service = MonitorService(self.store, MonitorConfig())
        job = ScopedProbeJob(self.l2.id, "local", None, "192.0.2.4", "icmp", "192.0.2.4", "discovery", 2, None, 1)

        with patch("backend.service.route_for_destination", return_value=RouteInfo("eth0", "192.0.2.1")):
            result = service.execute_scoped(job, self.l2)

        self.assertEqual(result, ProbeResult(False, None, "collector_error"))
        self.assertEqual(self.store.active_hosts(self.l2.id), [])

    def test_l2_direct_arp_persists_the_single_response_mac(self):
        service = MonitorService(self.store, MonitorConfig())
        admin = AdminStore(Path(self.tmp.name) / "l2-admin.sqlite3")
        coordinator = RuntimeCoordinator(self.store, admin, RuntimeConfig(2, (self.l2, self.l3), 8, 900))
        job = ScopedProbeJob(self.l2.id, "local", None, "192.0.2.4", "arp", "192.0.2.4", "discovery", 2, None, 1)

        with (patch("backend.service.route_for_destination", return_value=RouteInfo("eth0", None)),
              patch("backend.service.arping_host", side_effect=[(True, 1.25, "aa:bb:cc:dd:ee:04")])):
            result = service.execute_scoped(job, self.l2, coordinator)

        self.assertEqual(result, ProbeResult(True, 1.25, mac="aa:bb:cc:dd:ee:04"))
        self.assertEqual(self.store.active_hosts(self.l2.id)[0]["mac"], "aa:bb:cc:dd:ee:04")
        admin.close()

    def test_scoped_success_without_coordinator_is_not_persisted(self):
        service = MonitorService(self.store, MonitorConfig())
        job = ScopedProbeJob(self.l3.id, "local", None, "198.51.100.9", "icmp", "198.51.100.9", "discovery", 2, None, 1)

        with (patch("backend.service.route_for_destination", return_value=RouteInfo("eth0", "198.51.100.1")),
              patch("backend.service.ping_host", return_value=(True, 1.5))):
            result = service.execute_scoped(job, self.l3)

        self.assertEqual(result, ProbeResult(True, 1.5, "unaccepted_result"))
        self.assertEqual(self.store.active_hosts(self.l3.id), [])

    def test_shared_l2_mac_stays_as_two_unmerged_hosts(self):
        first = self.store.record_observation(
            self.l2, "192.0.2.5", "arp", True, mac="aa:bb:cc:dd:ee:05", now=100,
        )
        second = self.store.record_observation(
            self.l2, "192.0.2.6", "arp", True, mac="aa:bb:cc:dd:ee:05", now=101,
        )

        self.assertNotEqual(first["host_id"], second["host_id"])
        self.assertIsNone(second["mac"])

    def test_scoped_known_method_confirms_down_after_retries(self):
        self.store.record_observation(self.l3, "198.51.100.6", "tcp", True, target="443", now=100)
        first = self.store.record_observation(self.l3, "198.51.100.6", "tcp", False, target="443", now=101)
        second = self.store.record_observation(self.l3, "198.51.100.6", "tcp", False, target="443", now=102)
        third = self.store.record_observation(self.l3, "198.51.100.6", "tcp", False, target="443", now=103)

        self.assertEqual((first["status"], second["status"], third["status"]), ("RETRYING", "RETRYING", "DOWN"))
        self.assertEqual(self.store.active_hosts(self.l3.id)[0]["last_activity"], 103)

    def test_scoped_scheduler_snapshot_includes_known_checks_and_retries(self):
        self.store.record_observation(self.l3, "198.51.100.6", "tcp", True, target="443", now=100)
        self.store.record_observation(self.l3, "198.51.100.6", "tcp", False, target="443", now=101)

        snapshot = self.store.scoped_scheduler_snapshot((self.l3,))

        self.assertEqual(snapshot[self.l3.id]["known_checks"][0]["target"], "443")
        self.assertEqual(snapshot[self.l3.id]["retries"][0]["method"], "tcp")

    def test_runtime_dispatch_uses_the_applied_scope_and_coordinator(self):
        admin = AdminStore(Path(self.tmp.name) / "dispatch-admin.sqlite3")
        runtime = RuntimeConfig(2, (self.l3,), 1, 900)
        coordinator = RuntimeCoordinator(self.store, admin, runtime)
        service = MonitorService(self.store, MonitorConfig(workers=1))
        service.apply_runtime(runtime)
        calls = []
        service.execute_scoped = lambda job, scope, accepted: calls.append((job.scope_id, scope.id, accepted))

        jobs = service.dispatch_runtime(coordinator, now=0)
        __import__("time").sleep(0.02)

        self.assertEqual(jobs[0].scope_id, self.l3.id)
        self.assertEqual(calls[0][0:2], (self.l3.id, self.l3.id))
        self.assertIs(calls[0][2], coordinator)
        service.stop(); admin.close()

    def test_server_dispatch_never_schedules_remote_collector_scopes(self):
        admin = AdminStore(Path(self.tmp.name) / "agent-filter-admin.sqlite3")
        remote = scoped("l3", "203.0.113.0/28", "remote", collector_id="agent-west")
        runtime = RuntimeConfig(2, (self.l3, remote), 8, 900)
        coordinator = RuntimeCoordinator(self.store, admin, runtime)
        service = MonitorService(self.store, MonitorConfig(workers=8), agent_id="local")
        service.apply_runtime(runtime)
        captured = []
        service.execute_scoped = lambda job, scope, accepted: captured.append(job)

        jobs = service.dispatch_runtime(coordinator, now=0)
        __import__("time").sleep(0.02)

        self.assertTrue(jobs)
        self.assertEqual({job.collector_id for job in jobs}, {"local"})
        self.assertEqual({job.scope_id for job in captured}, {self.l3.id})
        service.stop(); admin.close()

    def test_reassigned_address_rejects_a_stale_scoped_job(self):
        admin = AdminStore(Path(self.tmp.name) / "assignment-admin.sqlite3")
        coordinator = RuntimeCoordinator(self.store, admin, RuntimeConfig(2, (self.l2, self.l3), 8, 900))
        host = self.store.record_observation(
            self.l2, "192.0.2.7", "arp", True, mac="aa:bb:cc:dd:ee:07", now=100,
        )
        stale_job = ScopedProbeJob(
            self.l2.id, "local", host["host_id"], "192.0.2.7", "icmp", "192.0.2.7",
            "steady", 2, host["assignment_version"], 1,
        )
        with self.store.lock:
            self.store.db.execute(
                "UPDATE scoped_addresses SET assignment_version=2 WHERE host_id=? AND unassigned_at IS NULL",
                (host["host_id"],),
            )
            self.store.db.commit()

        self.assertFalse(coordinator.accept_result(stale_job))
        admin.close()

    def test_scoped_probe_events_include_scope_and_version_provenance(self):
        service = MonitorService(self.store, MonitorConfig())
        admin = AdminStore(Path(self.tmp.name) / "events-admin.sqlite3")
        coordinator = RuntimeCoordinator(self.store, admin, RuntimeConfig(2, (self.l2, self.l3), 8, 900))
        job = ScopedProbeJob(self.l3.id, "local", None, "198.51.100.5", "icmp", "198.51.100.5", "discovery", 2, None, 11)

        with (patch("backend.service.route_for_destination", return_value=RouteInfo("eth0", "198.51.100.1")),
              patch("backend.service.ping_host", return_value=(True, 2.5))):
            service.execute_scoped(job, self.l3, coordinator)

        events = service.probe_events_since(0)
        self.assertEqual([event["type"] for event in events], ["probe_started", "probe_finished"])
        for event in events:
            self.assertEqual(event["scope_id"], self.l3.id)
            self.assertEqual(event["collector_id"], "local")
            self.assertEqual(event["config_revision"], 2)
            self.assertIsNone(event["assignment_version"])
            self.assertIsNone(event["host_id"])
            self.assertTrue(event["boot_id"])
        admin.close()

    def test_route_lookup_exposes_device_and_directness_for_l2_validation(self):
        response = __import__("subprocess").CompletedProcess(
            ["ip"], 0, '[{"dst":"192.0.2.10","dev":"eth0","gateway":"192.0.2.1"}]', "",
        )
        with patch("backend.probes.subprocess.run", return_value=response):
            route = route_for_destination("192.0.2.10")
        self.assertEqual(route.device, "eth0")
        self.assertFalse(route.direct)
