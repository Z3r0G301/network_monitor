"""Durable, ordered and idempotent remote observation ingestion."""
import tempfile
import unittest
from pathlib import Path

from backend.scopes import ScopeSpec
from backend.store import HostStore


PROFILE = {"interval_seconds": 5, "timeout_seconds": 1, "retry_delays_seconds": [1, 2],
           "max_in_flight": 4, "discovery_rate_per_second": 10,
           "max_candidates": 16, "tcp_ports": [80, 443]}


class AgentIngestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = HostStore(Path(self.tmp.name) / "hosts.sqlite3")
        self.scope = ScopeSpec.from_mapping({"id": "64a4dd50-f914-45a2-94e5-9d236534371d",
            "slug": "remote-net", "name": "Remote", "cidr": "198.51.100.0/29",
            "mode": "l3", "collector_id": "agent-test", "interface": "eth0",
            "methods": ["icmp", "tcp"], "enabled": True, "probe_profile": PROFILE})
        self.store.apply_scopes((self.scope,), 1)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def observation(self, sequence, ip="198.51.100.2", up=True):
        return {"sequence": sequence, "scope_id": self.scope.id, "revision": 1,
                "ip": ip, "method": "icmp", "target": ip, "is_up": up,
                "latency_ms": 12.5, "observed_at": 100 + sequence}

    def test_first_observation_is_applied_once_and_identical_retry_is_deduped(self):
        result = self.store.ingest_agent_observations("agent-test", "boot-aaaa", [self.observation(1)], 1, now=110)
        repeated = self.store.ingest_agent_observations("agent-test", "boot-aaaa", [self.observation(1)], 1, now=111)
        self.assertEqual(result["results"][0]["status"], "applied")
        self.assertEqual(repeated["results"][0]["status"], "duplicate")
        self.assertEqual(len(self.store.events(self.scope.id, 100)), 1)

    def test_gap_does_not_advance_sequence_and_conflicting_replay_is_reported(self):
        gap = self.store.ingest_agent_observations("agent-test", "boot-aaaa", [self.observation(2)], 1, now=110)
        self.assertEqual(gap["expected_sequence"], 1)
        self.store.ingest_agent_observations("agent-test", "boot-aaaa", [self.observation(1)], 1, now=110)
        conflict = self.store.ingest_agent_observations("agent-test", "boot-aaaa", [self.observation(1, up=False)], 1, now=110)
        self.assertEqual(conflict["results"][0]["status"], "conflict")

    def test_permanent_rejection_is_receipted_and_following_sequence_advances(self):
        rejected = self.observation(1, ip="203.0.113.9")
        accepted = self.observation(2, ip="198.51.100.3")
        result = self.store.ingest_agent_observations("agent-test", "boot-aaaa", [rejected, accepted], 1, now=110)
        self.assertEqual([item["status"] for item in result["results"]], ["rejected", "applied"])
        self.assertEqual(result["expected_sequence"], 3)
        self.assertEqual(len(self.store.active_hosts(self.scope.id)), 1)

    def test_probe_lifecycle_telemetry_has_server_cursor_and_deduplicates(self):
        started={"client_event_id":"boot-aaaa:probe-1:probe_started","probe_id":"probe-1",
            "scope_id":self.scope.id,"config_revision":2,"type":"probe_started","ip":"198.51.100.2",
            "method":"icmp","target":"198.51.100.2","started_at":110.0}
        finished={**started,"client_event_id":"boot-aaaa:probe-1:probe_finished","type":"probe_finished",
            "finished_at":110.1,"success":True,"latency_ms":2.0}
        first=self.store.ingest_agent_telemetry("agent-test","boot-aaaa",[started],2,now=110)
        retry=self.store.ingest_agent_telemetry("agent-test","boot-aaaa",[started],2,now=111)
        self.assertEqual(first["results"][0]["status"],"applied")
        self.assertEqual(retry["results"][0]["status"],"duplicate")
        live=self.store.recent_agent_probes("agent-test",self.scope.id,now=111)
        self.assertEqual([event["probe_id"] for event in live],["probe-1"])
        second=self.store.ingest_agent_telemetry("agent-test","boot-aaaa",[finished],2,now=112)
        self.assertEqual(second["results"][0]["status"],"applied")
        self.assertEqual(self.store.recent_agent_probes("agent-test",self.scope.id,now=112),[])
        events=self.store.agent_probe_events_since(0,"agent-test",self.scope.id)
        self.assertEqual([event["event_id"] for event in events],[1,2])


if __name__ == "__main__":
    unittest.main()
