"""Invitation token primitives and remote credential lifecycle."""
from concurrent.futures import ThreadPoolExecutor
import tempfile
import unittest
from pathlib import Path

from backend.admin import AdminStore
from backend.agent_protocol import (
    create_invitation_token,
    credential_digest,
    generate_agent_credential,
    invitation_digest,
    parse_invitation_token,
)


FINGERPRINT = "a" * 64
IDEMPOTENCY_KEY = "i" * 22


class AgentProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.admin = AdminStore(Path(self.tmp.name) / "admin.sqlite3")

    def tearDown(self):
        self.admin.close()
        self.tmp.cleanup()

    def invitation(self, now=1000):
        created = self.admin.create_invitation("operator", FINGERPRINT, now=now)
        return created

    def test_token_contains_fingerprint_and_at_least_256_bits_random_secret(self):
        first = create_invitation_token(FINGERPRINT)
        second = create_invitation_token(FINGERPRINT)
        self.assertNotEqual(first, second)
        parsed = parse_invitation_token(first)
        self.assertEqual(parsed["cert_fingerprint"], FINGERPRINT)
        self.assertGreaterEqual(len(parsed["secret"]) * 6, 256)
        self.assertEqual(len(invitation_digest(first)), 64)

    def test_parser_rejects_malformed_or_non_hex_fingerprint(self):
        for token in ("", "v1.x.secret", "v2." + FINGERPRINT + ".secret", "v1." + "z" * 64 + ".secret"):
            with self.subTest(token=token[:12]):
                with self.assertRaises(ValueError):
                    parse_invitation_token(token)

    def test_invitation_expires_after_900_seconds_and_token_is_not_in_database(self):
        invite = self.invitation(now=1000)
        self.assertEqual(invite["expires_at"], 1900)
        rows = list(self.admin.db.execute("SELECT token_hash,expires_at FROM agent_invitations"))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["expires_at"], 1900)
        self.assertNotIn(invite["token"], " ".join(line for line in self.admin.db.iterdump()))
        self.assertIsNone(self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, credential_digest(generate_agent_credential()), "probe-1", now=1900))

    def test_consumption_is_one_use_but_same_idempotency_and_credential_can_retry(self):
        invite = self.invitation()
        credential = generate_agent_credential()
        digest = credential_digest(credential)
        first = self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, digest, "collector-a", now=1001)
        retry = self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, digest, "collector-a", now=1002)
        self.assertEqual(first["agent_id"], retry["agent_id"])
        self.assertEqual(first["cert_fingerprint"], FINGERPRINT)
        self.assertIsNone(self.admin.consume_invitation(invite["token"], "j" * 22, digest, "collector-a", now=1002))
        self.assertIsNone(self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, credential_digest(generate_agent_credential()), "collector-a", now=1002))
        self.assertEqual(len([agent for agent in self.admin.list_agents() if agent["kind"] == "remote"]), 1)

    def test_concurrent_same_enrollment_replay_creates_exactly_one_agent(self):
        invite = self.invitation()
        credential = generate_agent_credential()
        digest = credential_digest(credential)
        second_connection = AdminStore(self.admin.db_path)
        try:
            def consume(admin):
                return admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, digest, "collector-a", now=1001)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(consume, (self.admin, second_connection)))
            self.assertEqual(results[0]["agent_id"], results[1]["agent_id"])
            self.assertEqual(len([agent for agent in self.admin.list_agents() if agent["kind"] == "remote"]), 1)
        finally:
            second_connection.close()

    def test_server_persists_only_hash_and_revocation_invalidates_bearer(self):
        invite = self.invitation()
        secret = generate_agent_credential()
        enrolled = self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, credential_digest(secret), "collector-a", now=1001)
        dumped = "\n".join(self.admin.db.iterdump())
        self.assertNotIn(secret, dumped)
        self.assertIsNone(self.admin.authenticate_agent("wrong"))
        self.assertEqual(self.admin.authenticate_agent(secret)["agent_id"], enrolled["agent_id"])
        self.assertTrue(self.admin.revoke_agent(enrolled["agent_id"], "operator"))
        self.assertIsNone(self.admin.authenticate_agent(secret))
        self.assertFalse(self.admin.get_agent(enrolled["agent_id"])["enabled"])

    def test_invitation_creation_requires_valid_fingerprint_and_actor(self):
        for actor, fingerprint in (("", FINGERPRINT), ("operator", "short"), ("operator", "g" * 64)):
            with self.subTest(actor=actor, fingerprint=fingerprint[:8]):
                with self.assertRaises(ValueError):
                    self.admin.create_invitation(actor, fingerprint, now=1000)

    def test_invitation_can_be_revoked_before_consumption(self):
        invite = self.invitation()
        self.assertTrue(self.admin.revoke_invitation(invite["invitation_id"], "operator", now=1001))
        self.assertFalse(self.admin.revoke_invitation(invite["invitation_id"], "operator", now=1002))
        self.assertIsNone(self.admin.consume_invitation(invite["token"], IDEMPOTENCY_KEY, credential_digest(generate_agent_credential()), "probe-1", now=1002))


if __name__ == "__main__":
    unittest.main()
