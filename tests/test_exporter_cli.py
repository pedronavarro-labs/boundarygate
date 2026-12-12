"""Tests for exporter compatibility, HTML escaping, and CLI commands."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from boundarygate.cli import main as cli_main
from boundarygate.exporter import render_html_report
from boundarygate.ledger import EvidenceLedger


class ExporterAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_html_report_escapes_untrusted_text(self) -> None:
        summary = {
            "subject": "<script>alert(1)</script>",
            "session_id": "s1",
            "ledger_valid": True,
            "ledger_entries": 1,
            "ledger_head_hash": "a" * 64,
            "mac_verified": False,
            "ledger_errors": [],
            "allow_count": 0,
            "deny_count": 1,
            "drift_count": 1,
            "list_changed_count": 0,
            "decisions": [
                {
                    "seq": 1,
                    "tool": "<img src=x onerror=alert(1)>",
                    "decision": "deny",
                    "reason": "unapproved_tool",
                    "arguments_digest": "b" * 64,
                    "reviewer": "",
                    "approval_jti": "",
                }
            ],
            "drift": [{"seq": 1, "type": "added", "name": "<b>bad</b>", "changedFields": ["description"]}],
        }
        rendered = render_html_report(summary)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)

    def test_cli_demo_and_exported_assurance_artifacts(self) -> None:
        out_dir = self.root / "demo_out"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["demo", "--output", str(out_dir)])
        self.assertEqual(code, 0)
        self.assertIn("Ledger verified: True", buf.getvalue())

        export_dir = out_dir / "export"
        observed = json.loads((export_dir / "observed.json").read_text(encoding="utf-8"))
        session = json.loads((export_dir / "session.json").read_text(encoding="utf-8"))
        replay_lines = [
            json.loads(line)
            for line in (export_dir / "agentreplay-session.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        summary = json.loads((export_dir / "summary.json").read_text(encoding="utf-8"))

        # Demo exercises both allows and denies plus rug-pull drift and listChanged
        self.assertTrue(summary["ledger_valid"])
        self.assertTrue(summary["mac_verified"])
        self.assertEqual(summary["allow_count"], 3)
        self.assertEqual(summary["deny_count"], 5)
        self.assertGreaterEqual(summary["list_changed_count"], 1)
        self.assertGreaterEqual(summary["drift_count"], 1)

        # Observed snapshot preserves mutated/added tools so agent-assurance-lab can audit drift
        obs_names = {t["name"] for t in observed["tools"]}
        self.assertIn("delete_file", obs_names)
        self.assertTrue(any(ev.get("type") == "listChanged" for ev in observed.get("events", [])))

        # Session and agentreplay-session.jsonl match agent-assurance-lab contract
        self.assertTrue(any(ev.get("type") == "toolCall" for ev in session["events"]))
        self.assertIn("tools", replay_lines[0])
        self.assertTrue(any(line.get("type") == "tool_call" for line in replay_lines[1:]))
        self.assertTrue((export_dir / "report.html").exists())

    def test_cli_snapshot_init_key_approve_revoke_verify_export(self) -> None:
        example_server = Path(__file__).resolve().parents[1] / "examples" / "demo_server.py"
        manifest_path = self.root / "captured.json"
        key_path = self.root / "approval.key"
        store_path = self.root / "approvals.db"
        ledger_path = self.root / "session.jsonl"
        export_dir = self.root / "exported"

        # 1. snapshot
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                cli_main(["snapshot", "--output", str(manifest_path), "--", sys.executable, str(example_server)]),
                0,
            )
        captured = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual([t["name"] for t in captured["tools"]], ["read_file", "create_issue"])

        # 2. init-key
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["init-key", "--output", str(key_path)]), 0)
        self.assertTrue(key_path.exists())

        # 3. approve + list + revoke
        app_out = io.StringIO()
        with redirect_stdout(app_out):
            self.assertEqual(
                cli_main(
                    [
                        "approve",
                        "--store",
                        str(store_path),
                        "--key-file",
                        str(key_path),
                        "--approved",
                        str(manifest_path),
                        "--tool",
                        "create_issue",
                        "--arguments",
                        '{"repo":"demo/support","title":"t","body":"b"}',
                        "--reviewer",
                        "pedro@local",
                    ]
                ),
                0,
            )
        record = json.loads(app_out.getvalue())
        jti = record["jti"]

        list_out = io.StringIO()
        with redirect_stdout(list_out):
            self.assertEqual(
                cli_main(["approvals", "--store", str(store_path), "--key-file", str(key_path), "--status", "active"]),
                0,
            )
        self.assertEqual(len(json.loads(list_out.getvalue())), 1)

        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                cli_main(["revoke", "--store", str(store_path), "--key-file", str(key_path), "--jti", jti]),
                0,
            )

        # 4. verify-log & export
        ledger = EvidenceLedger(ledger_path, subject="workload://cli-test")
        ledger.append("session_init", {"protocol_version": "2025-11-25"})
        ver_out = io.StringIO()
        with redirect_stdout(ver_out):
            self.assertEqual(cli_main(["verify-log", str(ledger_path), "--format", "json"]), 0)
        self.assertTrue(json.loads(ver_out.getvalue())["valid"])

        exp_out = io.StringIO()
        with redirect_stdout(exp_out):
            self.assertEqual(cli_main(["export", str(ledger_path), "--out-dir", str(export_dir)]), 0)
        self.assertTrue(json.loads(exp_out.getvalue())["ledger_valid"])

    def test_cli_proxy_subprocess_stdio_round_trip(self) -> None:
        import os
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")
        ledger_path = self.root / "proxy-ledger.jsonl"

        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "stdio-test"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "docs/guide.md"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "create_issue", "arguments": {"repo": "demo/support", "title": "hi", "body": "b"}},
            },
        ]
        stdin_payload = "".join(json.dumps(m) + "\n" for m in messages)

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "boundarygate",
                "proxy",
                "--approved",
                str(repo_root / "examples" / "approved.json"),
                "--policy",
                str(repo_root / "examples" / "policy.json"),
                "--ledger",
                str(ledger_path),
                "--",
                sys.executable,
                str(repo_root / "examples" / "demo_server.py"),
            ],
            input=stdin_payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(responses), 4)
        self.assertEqual([t["name"] for t in responses[1]["result"]["tools"]], ["read_file", "create_issue"])
        self.assertFalse(responses[2]["result"]["isError"])
        self.assertIn("BoundaryGate synthetic documentation", responses[2]["result"]["content"][0]["text"])
        self.assertTrue(responses[3]["result"]["isError"])
        self.assertIn("approval_required", responses[3]["result"]["content"][0]["text"])

        ver_out = io.StringIO()
        with redirect_stdout(ver_out):
            self.assertEqual(cli_main(["verify-log", str(ledger_path), "--format", "json"]), 0)
        self.assertTrue(json.loads(ver_out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
