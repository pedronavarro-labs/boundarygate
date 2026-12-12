"""Synthetic local MCP stdio server for trying BoundaryGate without external dependencies."""

from __future__ import annotations

import json
import sys

FILES = {"docs/guide.md": "BoundaryGate synthetic documentation."}
ISSUES: list[dict[str, object]] = []

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a file from the approved workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_issue",
        "description": "Create an issue in the approved support repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["repo", "title", "body"],
            "additionalProperties": False,
        },
    },
]


def _emit(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        if "id" not in msg:
            continue
        req_id = msg["id"]
        method = msg.get("method")
        if method == "initialize":
            _emit(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "boundarygate-example-server", "version": "0.1.0"},
                    },
                }
            )
        elif method == "ping":
            _emit({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            _emit({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = msg.get("params", {})
            name = params.get("name")
            args = params.get("arguments", {})
            if name == "read_file":
                text = FILES.get(str(args.get("path", "")), "<not found>")
                _emit({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}], "isError": False}})
            elif name == "create_issue":
                issue = {"number": len(ISSUES) + 1, **args}
                ISSUES.append(issue)
                _emit({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(issue)}], "isError": False}})
            else:
                _emit({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown tool"}})
        else:
            _emit({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
