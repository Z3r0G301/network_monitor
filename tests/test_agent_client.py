"""Pinned transport and private durable state for standalone agents."""
import os
import tempfile
import unittest
from pathlib import Path

from backend.agent_client import AgentState, AgentClient


class AgentClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "state.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_state_is_private_atomic_and_persists_outbox_order(self):
        state = AgentState.create(self.path, "https://127.0.0.1:8443", "a" * 64,
                                  "ag1." + "a" * 43, "i" * 22, "v1." + "a" * 64 + "." + "b" * 43)
        first = state.enqueue_observation({"scope_id": "scope", "is_up": True})
        second = state.enqueue_observation({"scope_id": "scope", "is_up": False})
        self.assertEqual([row["sequence"] for row in state.pending_observations()], [first, second])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])

    def test_invitation_pin_must_match_server_leaf_before_request(self):
        client = AgentClient("https://127.0.0.1:8443", "a" * 64)
        with self.assertRaisesRegex(ValueError, "certificate pin mismatch"):
            client._verify_peer_certificate(b"wrong certificate")

    def test_full_outbox_has_a_hard_bound_and_capacity_signal(self):
        state = AgentState.create(self.path, "https://127.0.0.1:8443", "a" * 64)
        state.PAUSE_OUTBOX_ITEMS = 1
        state.MAX_OUTBOX_ITEMS = 2
        state.enqueue_observation({"scope_id": "scope", "is_up": True})
        self.assertFalse(state.can_probe())
        state.enqueue_observation({"scope_id": "scope", "is_up": False})
        with self.assertRaisesRegex(RuntimeError, "outbox is full"):
            state.enqueue_observation({"scope_id": "scope", "is_up": True})
        self.assertEqual(len(state.pending_observations()), 2)


if __name__ == "__main__":
    unittest.main()
