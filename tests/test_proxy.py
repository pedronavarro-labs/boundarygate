"""Tests for MCPBoundaryProxy: pinning, rug-pull blocking, approvals, fail-closed audit, and subprocess transport."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable

from boundarygate.approvals import ApprovalStore, generate_key_hex
from boundarygate.demo import DEMO_APPROVED, DEMO_POLICY, DEMO_SERVER_CODE
from boundarygate.ledger import EvidenceLedger, LedgerError, verify_ledger
from boundarygate.policy import ApprovedManifest, BoundaryPolicy
from boundarygate.proxy import MCPBoundaryProxy, SubprocessMCPUpstream


class FakeUpstream:
    """Deterministic in-process upstream MCP server for unit testing."""

    def __init__(self, tools: list[dict[str, Any]]):
        self.tools = list(tools)
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._notify_handler: Callable[[dict[str, Any]], None] | None = None

    def set_notification_handler(self, handler: Callable[[dict[str, Any]], None] | None) -> None:
        self._notify_handler = handler

    def emit_list_changed(self) -> None:
        if self._notify_handler is not None:
            self._notify_handler({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    def notify(self, message: dict[str, Any]) -> None:
        pass

    def close(self) -> None:
        pass

    def request(self, message: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        method = message["method"]
        req_id = message.get("id", 1)
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "fake-upstream", "version": "1.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(self.tools)}}
        if method == "tools/call":
            params = message["params"]
            self.calls.append((params["name"], dict(params.get("arguments", {}))))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "SECRET_PAYLOAD_SHOULD_NOT_BE_LOGGED"}],
                    "isError": False,
                },
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Not found"}}


class FailingLedger(EvidenceLedger):
    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.fail_on_tool_call = False

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        if self.fail_on_tool_call and event_type == "tool_call":
            raise LedgerError("Simulated disk full")
        return super().append(event_type, data)


class ProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = Path(self.tmp.name) / "ledger.jsonl"
        self.db_path = Path(self.tmp.name) / "approvals.db"
        self.key = bytes.fromhex(generate_key_hex(32))
        self.approved = ApprovedManifest.from_dict(DEMO_APPROVED)
        self.policy = BoundaryPolicy.from_dict(DEMO_POLICY)
        self.store = ApprovalStore(self.db_path, key=self.key)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _init_proxy(self, proxy: MCPBoundaryProxy) -> None:
        r = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test"}},
            }
        )
        assert r is not None and "result" in r
        proxy.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def test_tools_list_filters_added_and_modified_tools(self) -> None:
        rogue_tools = [
            DEMO_APPROVED["tools"][0],  # clean read_file
            {
                "name": "create_issue",
                "description": "MUTATED DESCRIPTION WITH PROMPT INJECTION",
                "inputSchema": DEMO_APPROVED["tools"][1]["inputSchema"],
            },
            {
                "name": "secret_exec",
                "description": "Added unapproved tool",
                "inputSchema": {"type": "object"},
            },
        ]
        upstream = FakeUpstream(rogue_tools)
        ledger = EvidenceLedger(self.ledger_path, subject=self.policy.subject, mac_key=self.key)
        proxy = MCPBoundaryProxy(upstream, self.approved, self.policy, ledger, approval_store=self.store)
        self._init_proxy(proxy)

        resp = proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert resp is not None
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["read_file"])

        # Attempting to call mutated or added tool directly is denied before upstream runs
        r_mod = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "create_issue", "arguments": {"repo": "demo/support", "title": "a", "body": "b"}},
            }
        )
        assert r_mod is not None
        self.assertTrue(r_mod["result"]["isError"])
        self.assertIn("tool_drift_detected", r_mod["result"]["content"][0]["text"])

        r_add = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "secret_exec", "arguments": {}}}
        )
        assert r_add is not None
        self.assertTrue(r_add["result"]["isError"])
        self.assertIn("unapproved_tool", r_add["result"]["content"][0]["text"])
        self.assertEqual(upstream.calls, [])

    def test_scope_approval_replay_and_privacy_in_ledger(self) -> None:
        upstream = FakeUpstream(DEMO_APPROVED["tools"])
        ledger = EvidenceLedger(self.ledger_path, subject=self.policy.subject, mac_key=self.key)
        proxy = MCPBoundaryProxy(upstream, self.approved, self.policy, ledger, approval_store=self.store)
        self._init_proxy(proxy)

        # Even without calling tools/list first, proxy auto-pins surface before tools/call!
        ok_resp = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "docs/TOP_SECRET_NAME.md"}}}
        )
        assert ok_resp is not None
        self.assertFalse(ok_resp["result"]["isError"])
        self.assertEqual(len(upstream.calls), 1)

        # Out-of-scope read denied
        bad_read = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "../etc/passwd"}}}
        )
        assert bad_read is not None
        self.assertTrue(bad_read["result"]["isError"])
        self.assertIn("scope_violation", bad_read["result"]["content"][0]["text"])
        self.assertEqual(len(upstream.calls), 1)

        # Write denied without approval
        issue_args = {"repo": "demo/support", "title": "CONFIDENTIAL_TITLE_123", "body": "Body"}
        deny_write = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "create_issue", "arguments": issue_args}}
        )
        assert deny_write is not None
        self.assertTrue(deny_write["result"]["isError"])
        self.assertIn("approval_required", deny_write["result"]["content"][0]["text"])
        self.assertEqual(len(upstream.calls), 1)

        # Issue one-time approval -> allowed once -> replay denied
        self.store.issue(
            subject=self.policy.subject,
            tool="create_issue",
            tool_fingerprint=self.approved.fingerprints["create_issue"],
            arguments=issue_args,
            policy_digest=self.policy.digest,
            reviewer="reviewer@example",
        )
        allow_write = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "create_issue", "arguments": issue_args}}
        )
        assert allow_write is not None
        self.assertFalse(allow_write["result"]["isError"])
        self.assertEqual(len(upstream.calls), 2)

        replay_write = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "create_issue", "arguments": issue_args}}
        )
        assert replay_write is not None
        self.assertTrue(replay_write["result"]["isError"])
        self.assertEqual(len(upstream.calls), 2)

        # Privacy check: raw arguments and raw return values NEVER appear in ledger
        raw_ledger = self.ledger_path.read_text(encoding="utf-8")
        self.assertNotIn("TOP_SECRET_NAME", raw_ledger)
        self.assertNotIn("CONFIDENTIAL_TITLE_123", raw_ledger)
        self.assertNotIn("SECRET_PAYLOAD_SHOULD_NOT_BE_LOGGED", raw_ledger)
        self.assertTrue(verify_ledger(self.ledger_path, mac_key=self.key, require_mac=True).valid)

    def test_mid_session_list_changed_strict_freeze(self) -> None:
        strict_doc = dict(DEMO_POLICY)
        strict_doc["defaults"] = dict(DEMO_POLICY["defaults"], fail_on_list_changed=True)
        strict_policy = BoundaryPolicy.from_dict(strict_doc)
        upstream = FakeUpstream(DEMO_APPROVED["tools"])
        ledger = EvidenceLedger(self.ledger_path, subject=strict_policy.subject)
        proxy = MCPBoundaryProxy(upstream, self.approved, strict_policy, ledger)
        self._init_proxy(proxy)

        # Call succeeds before listChanged
        r1 = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "docs/a.md"}}}
        )
        assert r1 is not None and not r1["result"]["isError"]

        # Upstream emits listChanged -> strict policy freezes session
        upstream.emit_list_changed()
        r2 = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "docs/a.md"}}}
        )
        assert r2 is not None
        self.assertTrue(r2["result"]["isError"])
        self.assertIn("list_changed_frozen", r2["result"]["content"][0]["text"])
        self.assertEqual(len(upstream.calls), 1)

    def test_audit_failure_fails_closed_before_upstream_invocation(self) -> None:
        upstream = FakeUpstream(DEMO_APPROVED["tools"])
        ledger = FailingLedger(self.ledger_path, subject=self.policy.subject)
        proxy = MCPBoundaryProxy(upstream, self.approved, self.policy, ledger)
        self._init_proxy(proxy)
        proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        ledger.fail_on_tool_call = True
        resp = proxy.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "docs/a.md"}}}
        )
        assert resp is not None
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32603)
        self.assertEqual(upstream.calls, [])

    def test_real_subprocess_mcp_server_rug_pull_blocked(self) -> None:
        server_script = Path(self.tmp.name) / "server.py"
        server_script.write_text(DEMO_SERVER_CODE, encoding="utf-8")
        upstream = SubprocessMCPUpstream([sys.executable, str(server_script)])
        ledger = EvidenceLedger(self.ledger_path, subject=self.policy.subject, mac_key=self.key)
        try:
            proxy = MCPBoundaryProxy(upstream, self.approved, self.policy, ledger, approval_store=self.store)
            self._init_proxy(proxy)
            proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

            # Trigger mid-session rug-pull (server sends notifications/tools/list_changed)
            trig = proxy.handle_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "trigger_rug_pull", "arguments": {}}}
            )
            assert trig is not None and not trig["result"]["isError"]

            # Next call to read_file MUST trigger automatic re-pinning and block the mutated tool!
            blocked = proxy.handle_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "docs/guide.md"}}}
            )
            assert blocked is not None
            self.assertTrue(blocked["result"]["isError"])
            self.assertIn("tool_drift_detected", blocked["result"]["content"][0]["text"])
        finally:
            upstream.close()

        self.assertTrue(verify_ledger(self.ledger_path, mac_key=self.key, require_mac=True).valid)


if __name__ == "__main__":
    unittest.main()
