"""Tests for the tamper-evident hash-chained evidence ledger."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from boundarygate.approvals import generate_key_hex
from boundarygate.ledger import EvidenceLedger, LedgerError, verify_ledger


class EvidenceLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "ledger.jsonl"
        self.mac_key = bytes.fromhex(generate_key_hex(32))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_hash_chain_and_mac_verify_and_resume(self) -> None:
        ledger1 = EvidenceLedger(self.ledger_path, subject="workload://a", mac_key=self.mac_key)
        ledger1.append("session_init", {"protocol_version": "2025-11-25"})
        ledger1.append("tool_call", {"tool": "read_file", "decision": "allow"})

        # Re-open and continue appending
        ledger2 = EvidenceLedger(self.ledger_path, subject="workload://a", mac_key=self.mac_key)
        ledger2.append("tool_call", {"tool": "create_issue", "decision": "deny"})

        res = verify_ledger(self.ledger_path, mac_key=self.mac_key, require_mac=True)
        self.assertTrue(res.valid)
        self.assertTrue(res.mac_verified)
        self.assertEqual(res.entries, 3)

        # Wrong MAC key must fail
        wrong = verify_ledger(self.ledger_path, mac_key=bytes.fromhex(generate_key_hex(32)), require_mac=True)
        self.assertFalse(wrong.valid)
        self.assertFalse(wrong.mac_verified)

    def test_tampering_modification_deletion_and_reordering_detected(self) -> None:
        ledger = EvidenceLedger(self.ledger_path, subject="workload://a")
        ledger.append("session_init", {"ok": True})
        ledger.append("tool_call", {"tool": "read_file", "decision": "deny"})
        ledger.append("tool_call", {"tool": "create_issue", "decision": "deny"})

        original_lines = self.ledger_path.read_text(encoding="utf-8").splitlines()

        # 1. Modify a field in line 2
        tampered = list(original_lines)
        obj = json.loads(tampered[1])
        obj["data"]["decision"] = "allow"
        tampered[1] = json.dumps(obj)
        self.ledger_path.write_text("\n".join(tampered) + "\n", encoding="utf-8")
        res_mod = verify_ledger(self.ledger_path)
        self.assertFalse(res_mod.valid)
        self.assertTrue(any("entry_hash mismatch" in e for e in res_mod.errors))

        # Refuses to append to corrupted ledger
        with self.assertRaises(LedgerError):
            EvidenceLedger(self.ledger_path, subject="workload://a")

        # 2. Delete middle line
        deleted = [original_lines[0], original_lines[2]]
        self.ledger_path.write_text("\n".join(deleted) + "\n", encoding="utf-8")
        res_del = verify_ledger(self.ledger_path)
        self.assertFalse(res_del.valid)
        self.assertTrue(any("expected seq 2" in e or "prev_hash mismatch" in e for e in res_del.errors))

        # 3. Reorder lines 2 and 3
        reordered = [original_lines[0], original_lines[2], original_lines[1]]
        self.ledger_path.write_text("\n".join(reordered) + "\n", encoding="utf-8")
        res_reord = verify_ledger(self.ledger_path)
        self.assertFalse(res_reord.valid)


if __name__ == "__main__":
    unittest.main()
