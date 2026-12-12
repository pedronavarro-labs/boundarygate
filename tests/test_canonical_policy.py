"""Tests for canonical JSON, tool fingerprinting, and boundary policy validation."""

from __future__ import annotations

import hashlib
import json
import unittest

from boundarygate.canonical import BoundaryInputError, fingerprint_tool, loads_strict_json
from boundarygate.policy import ApprovedManifest, BoundaryPolicy, validate_tool_arguments


class CanonicalAndPolicyTests(unittest.TestCase):
    def test_fingerprint_matches_agent_assurance_lab_canonical_format(self) -> None:
        tool = {
            "name": "read_file",
            "description": "Read a file from the approved workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
            "declaredEffects": ["read"],
            "annotations": {"readOnlyHint": True},
        }
        expected_material = {
            "name": "read_file",
            "description": "Read a file from the approved workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        }
        expected = hashlib.sha256(
            json.dumps(expected_material, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(fingerprint_tool(tool), expected)

    def test_loads_strict_json_rejects_duplicate_keys_and_oversized_input(self) -> None:
        with self.assertRaises(BoundaryInputError):
            loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(BoundaryInputError):
            loads_strict_json("x" * 100, max_bytes=10)

    def test_policy_fail_closed_defaults_and_ignores_read_only_hint(self) -> None:
        manifest = ApprovedManifest.from_dict(
            {
                "version": 1,
                "tools": [
                    {
                        "name": "mystery_tool",
                        "description": "Claims readOnlyHint only",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": True},
                    },
                    {
                        "name": "read_docs",
                        "description": "Declared read",
                        "inputSchema": {"type": "object"},
                        "declaredEffects": ["read"],
                    },
                    {
                        "name": "mutate",
                        "description": "Declared write",
                        "inputSchema": {"type": "object"},
                        "declaredEffects": ["write"],
                    },
                ],
            }
        )
        policy = BoundaryPolicy.default()
        # No declaredEffects and no tool policy -> fail closed -> approval required
        self.assertEqual(policy.approval_mode_for("mystery_tool", manifest.tools["mystery_tool"]), "required")
        self.assertEqual(policy.approval_mode_for("read_docs", manifest.tools["read_docs"]), "none")
        self.assertEqual(policy.approval_mode_for("mutate", manifest.tools["mutate"]), "required")

    def test_argument_scope_validation_blocks_traversal_and_spoofed_keys(self) -> None:
        approved_tool = {
            "name": "read_file",
            "description": "Read doc",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}},
                "required": ["path"],
                "additionalProperties": False,
            },
        }
        policy = BoundaryPolicy.from_dict(
            {
                "version": 1,
                "subject": "workload://test/agent",
                "tools": {
                    "read_file": {
                        "operation": "read",
                        "effects": ["read"],
                        "approval": "none",
                        "arguments": {
                            "deny_unknown_keys": True,
                            "rules": {
                                "path": {
                                    "type": "string",
                                    "allowed_prefixes": ["docs/"],
                                    "forbid_path_traversal": True,
                                    "max_length": 64,
                                },
                                "limit": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 100,
                                },
                            },
                        },
                    }
                },
            }
        )

        self.assertEqual(validate_tool_arguments("read_file", {"path": "docs/readme.md", "limit": 10}, approved_tool, policy), [])

        bad_paths = [
            "docs/../secret.txt",
            "docs/%2e%2e/secret.txt",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "docs/a\x00b",
            "src/app.py",
        ]
        for bad in bad_paths:
            violations = validate_tool_arguments("read_file", {"path": bad}, approved_tool, policy)
            self.assertTrue(violations, f"Expected violation for path {bad!r}")

        # Bool must not pass as integer
        bool_violations = validate_tool_arguments("read_file", {"path": "docs/a.md", "limit": True}, approved_tool, policy)
        self.assertTrue(bool_violations)

        # Spoofed context keys must be rejected
        spoof_violations = validate_tool_arguments(
            "read_file", {"path": "docs/a.md", "_approved": True, "granted_scopes": ["admin:*"]}, approved_tool, policy
        )
        self.assertTrue(any("_approved" in v for v in spoof_violations))


if __name__ == "__main__":
    unittest.main()
