"""Command-line interface for BoundaryGate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .approvals import ApprovalError, ApprovalStore, load_key, write_key_file
from .canonical import BoundaryInputError, loads_strict_json
from .demo import run_demo
from .exporter import write_exports
from .ledger import EvidenceLedger, LedgerError, verify_ledger
from .policy import ApprovedManifest, BoundaryPolicy
from .proxy import (
    DEFAULT_PROTOCOL_VERSION,
    MCPBoundaryProxy,
    SubprocessMCPUpstream,
    UpstreamTransportError,
    capture_snapshot,
)


def _strip_separator(command: list[str]) -> list[str]:
    if command and command[0] == "--":
        return command[1:]
    return command


def _cmd_init_key(args: argparse.Namespace) -> int:
    path = write_key_file(args.output)
    print(f"Wrote 256-bit HMAC key to {path}")
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    command = _strip_separator(args.command)
    if not command:
        print("Error: upstream command is required after '--'", file=sys.stderr)
        return 2
    manifest = capture_snapshot(command, protocol_version=args.protocol_version, timeout=args.timeout)
    rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Captured {len(manifest['tools'])} tool(s) to {args.output}")
    else:
        print(rendered, end="")
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    command = _strip_separator(args.command)
    if not command:
        print("Error: upstream command is required after '--'", file=sys.stderr)
        return 2
    approved = ApprovedManifest.from_file(args.approved)
    policy = BoundaryPolicy.from_file(args.policy) if args.policy else BoundaryPolicy.default()

    approval_store: ApprovalStore | None = None
    mac_key: bytes | None = None
    if args.approval_store or args.key_file:
        key = load_key(key_file=args.key_file)
        mac_key = key
        if args.approval_store:
            approval_store = ApprovalStore(args.approval_store, key=key)

    ledger = EvidenceLedger(args.ledger, subject=policy.subject, mac_key=mac_key)
    upstream = SubprocessMCPUpstream(command)
    try:
        proxy = MCPBoundaryProxy(
            upstream=upstream,
            approved=approved,
            policy=policy,
            ledger=ledger,
            approval_store=approval_store,
            upstream_timeout=args.timeout,
        )
        proxy.serve(sys.stdin, sys.stdout)
    finally:
        upstream.close()
        if approval_store is not None:
            approval_store.close()
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    approved = ApprovedManifest.from_file(args.approved)
    policy = BoundaryPolicy.from_file(args.policy) if args.policy else BoundaryPolicy.default()
    if args.tool not in approved.fingerprints:
        print(f"Error: tool '{args.tool}' is not in the approved manifest", file=sys.stderr)
        return 2
    raw_args = Path(args.arguments_file).read_text(encoding="utf-8") if args.arguments_file else args.arguments
    parsed_args = loads_strict_json(raw_args)
    if not isinstance(parsed_args, dict):
        print("Error: --arguments must be a JSON object", file=sys.stderr)
        return 2
    key = load_key(key_file=args.key_file)
    ttl = args.ttl if args.ttl is not None else policy.default_approval_ttl_seconds
    with ApprovalStore(args.store, key=key) as store:
        record = store.issue(
            subject=policy.subject,
            tool=args.tool,
            tool_fingerprint=approved.fingerprints[args.tool],
            arguments=parsed_args,
            policy_digest=policy.digest,
            reviewer=args.reviewer,
            reason=args.reason,
            ttl_seconds=ttl,
        )
    print(json.dumps(record.as_dict(), indent=2))
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    key = load_key(key_file=args.key_file)
    with ApprovalStore(args.store, key=key) as store:
        revoked = store.revoke(args.jti)
    if revoked:
        print(f"Revoked approval {args.jti}")
        return 0
    print(f"Approval {args.jti} was not active", file=sys.stderr)
    return 1


def _cmd_approvals(args: argparse.Namespace) -> int:
    key = load_key(key_file=args.key_file)
    with ApprovalStore(args.store, key=key) as store:
        records = store.list_records(status=args.status)
    print(json.dumps([r.as_dict() for r in records], indent=2))
    return 0


def _cmd_verify_log(args: argparse.Namespace) -> int:
    mac_key = load_key(key_file=args.key_file) if args.key_file else None
    result = verify_ledger(args.ledger, mac_key=mac_key, require_mac=args.require_mac)
    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        status = "VALID" if result.valid else "INVALID"
        print(f"{status} · entries={result.entries} · mac_verified={result.mac_verified} · head={result.head_hash}")
        for err in result.errors:
            print(f"- {err}")
    return 0 if result.valid else 1


def _cmd_export(args: argparse.Namespace) -> int:
    mac_key = load_key(key_file=args.key_file) if args.key_file else None
    verification, paths = write_exports(args.ledger, args.out_dir, mac_key=mac_key)
    payload = {
        "ledger_valid": verification.valid,
        "mac_verified": verification.mac_verified,
        "entries": verification.entries,
        "files": {k: str(v) for k, v in paths.items()},
    }
    print(json.dumps(payload, indent=2))
    return 0 if verification.valid else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    result = run_demo(args.output)
    print("BoundaryGate offline demo complete:")
    for step in result["steps"]:
        verdict = "DENY" if step["is_error"] else "ALLOW"
        print(f"  [{verdict:5}] {step['label']} ({step['tool']})")
    print(
        f"\nLedger verified: {result['ledger_valid']} (entries={result['ledger_entries']}, mac={result['mac_verified']})"
    )
    print(f"HTML report: {result['artifacts']['report_html']}")
    print(f"agent-assurance-lab observed.json: {result['artifacts']['observed']}")
    print(f"agent-assurance-lab session.json:  {result['artifacts']['session']}")
    return 0 if result["ledger_valid"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="boundarygate",
        description="Fail-closed MCP stdio enforcement proxy with tool pinning, one-time approvals, and tamper-evident evidence.",
    )
    parser.add_argument("--version", action="version", version=f"boundarygate {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_key = sub.add_parser("init-key", help="Generate a 256-bit HMAC key file (chmod 600).")
    p_key.add_argument("--output", required=True, type=Path)
    p_key.set_defaults(func=_cmd_init_key)

    p_snap = sub.add_parser("snapshot", help="Capture tools/list from an MCP stdio server into an approved manifest.")
    p_snap.add_argument("--output", type=Path, help="Output JSON path (stdout if omitted).")
    p_snap.add_argument("--protocol-version", default=DEFAULT_PROTOCOL_VERSION)
    p_snap.add_argument("--timeout", type=float, default=15.0)
    p_snap.add_argument("command", nargs=argparse.REMAINDER, help="Upstream server command after '--'.")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_proxy = sub.add_parser("proxy", help="Run the fail-closed MCP stdio enforcement proxy.")
    p_proxy.add_argument("--approved", required=True, type=Path, help="Approved tool manifest JSON.")
    p_proxy.add_argument("--policy", type=Path, help="Boundary policy JSON.")
    p_proxy.add_argument("--ledger", required=True, type=Path, help="Tamper-evident JSONL ledger path.")
    p_proxy.add_argument("--approval-store", type=Path, help="SQLite store for one-time approvals.")
    p_proxy.add_argument("--key-file", type=Path, help="HMAC key file (or set BOUNDARYGATE_APPROVAL_KEY).")
    p_proxy.add_argument("--timeout", type=float, default=30.0)
    p_proxy.add_argument("command", nargs=argparse.REMAINDER, help="Upstream server command after '--'.")
    p_proxy.set_defaults(func=_cmd_proxy)

    p_app = sub.add_parser("approve", help="Issue a one-time action-bound approval for a tool call.")
    p_app.add_argument("--store", required=True, type=Path)
    p_app.add_argument("--key-file", type=Path)
    p_app.add_argument("--approved", required=True, type=Path)
    p_app.add_argument("--policy", type=Path)
    p_app.add_argument("--tool", required=True)
    arg_group = p_app.add_mutually_exclusive_group(required=True)
    arg_group.add_argument("--arguments", help="JSON object of exact approved arguments.")
    arg_group.add_argument("--arguments-file", type=Path, help="File containing exact approved arguments JSON.")
    p_app.add_argument("--reviewer", required=True)
    p_app.add_argument("--reason", default="")
    p_app.add_argument("--ttl", type=int, default=None, help="Lifetime in seconds.")
    p_app.set_defaults(func=_cmd_approve)

    p_rev = sub.add_parser("revoke", help="Revoke an active approval by JTI.")
    p_rev.add_argument("--store", required=True, type=Path)
    p_rev.add_argument("--key-file", type=Path)
    p_rev.add_argument("--jti", required=True)
    p_rev.set_defaults(func=_cmd_revoke)

    p_list = sub.add_parser("approvals", help="List approval metadata (no raw arguments).")
    p_list.add_argument("--store", required=True, type=Path)
    p_list.add_argument("--key-file", type=Path)
    p_list.add_argument("--status", choices=("active", "consumed", "revoked"), default=None)
    p_list.set_defaults(func=_cmd_approvals)

    p_ver = sub.add_parser("verify-log", help="Verify hash chain and optional MAC integrity of a ledger.")
    p_ver.add_argument("ledger", type=Path)
    p_ver.add_argument("--key-file", type=Path)
    p_ver.add_argument("--require-mac", action="store_true")
    p_ver.add_argument("--format", choices=("text", "json"), default="text")
    p_ver.set_defaults(func=_cmd_verify_log)

    p_exp = sub.add_parser("export", help="Export ledger to agent-assurance-lab formats and HTML report.")
    p_exp.add_argument("ledger", type=Path)
    p_exp.add_argument("--out-dir", required=True, type=Path)
    p_exp.add_argument("--key-file", type=Path)
    p_exp.set_defaults(func=_cmd_export)

    p_demo = sub.add_parser("demo", help="Run the offline end-to-end demonstration.")
    p_demo.add_argument("--output", type=Path, default=Path("artifacts/demo"))
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (BoundaryInputError, ApprovalError, LedgerError, UpstreamTransportError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
