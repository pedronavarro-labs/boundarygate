"""Tests for out-of-band HMAC-signed one-time action-bound approvals."""

from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boundarygate.approvals import ApprovalStore, generate_key_hex, load_key, write_key_file


class ApprovalStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "approvals.db"
        self.key = bytes.fromhex(generate_key_hex(32))
        self.store = ApprovalStore(self.db_path, key=self.key)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_issue_and_single_use_consume_blocks_replay(self) -> None:
        args = {"repo": "demo/support", "title": "Fix bug", "body": "Body"}
        rec = self.store.issue(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            reviewer="alice@example",
            reason="Verified",
            ttl_seconds=300,
        )
        first = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments={"body": "Body", "title": "Fix bug", "repo": "demo/support"},  # key order independent
            policy_digest="pol-1",
        )
        self.assertTrue(first.approved)
        self.assertEqual(first.jti, rec.jti)
        self.assertEqual(first.reviewer, "alice@example")

        # Second consumption attempt (replay) must fail closed
        replay = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
        )
        self.assertFalse(replay.approved)
        self.assertEqual(replay.reason, "approval_required")

    def test_binding_rejects_mismatched_args_fingerprint_policy_or_subject(self) -> None:
        args = {"repo": "demo/support", "title": "Fix bug"}
        self.store.issue(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            reviewer="alice@example",
        )
        # Different argument value
        r1 = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments={"repo": "demo/support", "title": "Different"},
            policy_digest="pol-1",
        )
        self.assertFalse(r1.approved)

        # Different tool fingerprint (rug pull)
        r2 = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-mutated",
            arguments=args,
            policy_digest="pol-1",
        )
        self.assertFalse(r2.approved)

        # Different policy digest
        r3 = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-changed",
        )
        self.assertFalse(r3.approved)

    def test_expired_and_revoked_approvals_are_rejected(self) -> None:
        t0 = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
        args = {"path": "docs/a.md"}
        self.store.issue(
            subject="workload://demo/agent",
            tool="write_file",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            reviewer="alice",
            ttl_seconds=60,
            now=t0,
        )
        expired = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="write_file",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            now=t0 + timedelta(seconds=61),
        )
        self.assertFalse(expired.approved)
        self.assertEqual(expired.reason, "approval_expired")

        args_rev = {"path": "docs/b.md"}
        rec2 = self.store.issue(
            subject="workload://demo/agent",
            tool="write_file",
            tool_fingerprint="fp-1",
            arguments=args_rev,
            policy_digest="pol-1",
            reviewer="alice",
            ttl_seconds=300,
            now=t0,
        )
        self.assertTrue(self.store.revoke(rec2.jti, now=t0 + timedelta(seconds=5)))
        self.assertFalse(self.store.revoke(rec2.jti))
        revoked = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="write_file",
            tool_fingerprint="fp-1",
            arguments=args_rev,
            policy_digest="pol-1",
            now=t0 + timedelta(seconds=10),
        )
        self.assertFalse(revoked.approved)

    def test_sqlite_tampering_breaks_hmac_verification(self) -> None:
        args = {"repo": "demo/support"}
        rec = self.store.issue(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            reviewer="alice",
        )
        # Attacker directly edits SQLite to extend expiry
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE approvals SET expires_at = '2099-01-01T00:00:00.000000Z' WHERE jti = ?", (rec.jti,))
        conn.commit()
        conn.close()

        result = self.store.consume_matching(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
        )
        self.assertFalse(result.approved)
        self.assertEqual(result.reason, "approval_signature_invalid")

    def test_concurrent_consumption_allows_exactly_one(self) -> None:
        args = {"repo": "demo/support", "title": "Race test"}
        self.store.issue(
            subject="workload://demo/agent",
            tool="create_issue",
            tool_fingerprint="fp-1",
            arguments=args,
            policy_digest="pol-1",
            reviewer="alice",
        )
        results: list[bool] = []
        lock = threading.Lock()
        barrier = threading.Barrier(6)

        def worker() -> None:
            barrier.wait()
            with ApprovalStore(self.db_path, key=self.key) as local_store:
                res = local_store.consume_matching(
                    subject="workload://demo/agent",
                    tool="create_issue",
                    tool_fingerprint="fp-1",
                    arguments=args,
                    policy_digest="pol-1",
                )
            with lock:
                results.append(res.approved)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 5)

    def test_key_file_round_trip(self) -> None:
        key_path = Path(self.tmp.name) / "approval.key"
        write_key_file(key_path)
        loaded = load_key(key_file=key_path)
        self.assertEqual(len(loaded), 32)


if __name__ == "__main__":
    unittest.main()
