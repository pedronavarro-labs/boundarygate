# BoundaryGate

**Put a fail-closed enforcement boundary in front of any MCP stdio server.**

BoundaryGate is a local-first MCP stdio enforcement proxy that pins tool definitions by canonical SHA-256 fingerprint, blocks mid-session rug-pulls (`tools/list` drift and `notifications/tools/list_changed`), enforces argument scopes and out-of-band one-time approvals for state-changing tools, and records a tamper-evident hash-chained evidence ledger exportable directly to [Boundary Signal / `agent-assurance-lab`](https://github.com/pedronavarro-labs/agent-assurance-lab).

**Status: v0.1.0 alpha · Python 3.10+ · Zero runtime dependencies · Offline demo · MIT**

## Why BoundaryGate

Across the `pedronavarro-labs` suite, pre-flight review (`scopelens`, `agentproof`), fault-injection simulation (`agentreplay`), and post-hoc assurance (`agent-assurance-lab`) already exist—but live MCP stdio tool traffic still lacked a transparent runtime boundary:

- A server can change a tool's `description` or `inputSchema` mid-session (*rug-pull* / tool poisoning).
- `annotations.readOnlyHint` is untrusted server metadata, not authorization.
- State-changing tools need **one-time, action-bound approvals** that cannot be replayed, forged in tool arguments, or reused if arguments or tool definitions change.
- Runtime decisions should produce **tamper-evident evidence** without leaking raw tool arguments or outputs.

```
MCP Client / Agent ──stdio──▶ BoundaryGate ──stdio──▶ Any MCP stdio Server
                                │   │   │             (e.g. third-party or agentreplay)
             ┌──────────────────┘   │   └──────────────────┐
             ▼                      ▼                      ▼
     approved.json +         approvals.db           ledger.jsonl
       policy.json       (HMAC-SHA256 one-time   (SHA-256 hash chain +
   (tool pinning & scope)  action-bound store)     optional HMAC-SHA256)
                                                           │
                                                           ▼
                                            boundarygate export ──▶ observed.json
                                                                    session.json
                                                                    agentreplay-session.jsonl
                                                                    report.html
```

## Try the offline demo in 10 seconds

No API keys, no network calls, no third-party dependencies:

```bash
cd boundarygate
PYTHONPATH=src python3 -m boundarygate demo --output artifacts/demo
```

The demo launches a real synthetic MCP stdio server subprocess and exercises 8 boundary checks end-to-end:

1. **Allowed read** (`read_file` inside `docs/`) → `ALLOW`
2. **Path traversal attempt** (`docs/../../etc/passwd`) → `DENY (scope_violation)`
3. **Write without approval** (`create_issue`) → `DENY (approval_required)`
4. **Out-of-band reviewer issues one-time approval** → `ALLOW (approval_consumed)`
5. **Replay of the exact same write** → `DENY (approval_required)`
6. **Server triggers mid-session rug-pull** via `notifications/tools/list_changed`
7. **Mutated `read_file`** (poisoned description) → `DENY (tool_drift_detected)`
8. **Injected `delete_file`** → `DENY (blocked_by_policy)`

Then it verifies the SHA-256 + HMAC-SHA256 hash chain and writes:
- `artifacts/demo/export/report.html` (standalone offline report)
- `artifacts/demo/export/observed.json`, `session.json`, and `agentreplay-session.jsonl` (directly consumable by `agent-assurance-lab`)

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e .
boundarygate --help
```

Or run directly without installation:

```bash
PYTHONPATH=src python3 -m boundarygate --help
```

## Workflow & CLI reference

### 1. Capture and review the approved tool surface

```bash
boundarygate snapshot --output approved.json -- python3 examples/demo_server.py
```

`snapshot` starts the MCP stdio server, collects `tools/list`, and writes a manifest using the exact same `{"version": 1, "tools": [...]}` schema and canonical SHA-256 `fingerprint_tool` algorithm as `agent-assurance-lab` (so you can also sign `approved.json` with `agent-assurance-evidence`).

It works with any MCP stdio server, including `agentreplay`:

```bash
boundarygate snapshot --protocol-version 2025-06-18 --output agentreplay-approved.json -- \
  python3 -m agentreplay serve --scenario happy-path --output artifacts/ar
```

### 2. Create a local HMAC key (stored outside the repo)

```bash
boundarygate init-key --output /path/outside/repo/approval.key
```

Keys are 256-bit random hex strings written with `0600` permissions (or pass via `BOUNDARYGATE_APPROVAL_KEY`).

### 3. Wrap the upstream MCP server with `boundarygate proxy`

Point your MCP client at `boundarygate proxy` instead of the raw upstream server:

```bash
boundarygate proxy \
  --approved examples/approved.json \
  --policy examples/policy.json \
  --approval-store approvals.db \
  --key-file /path/outside/repo/approval.key \
  --ledger artifacts/ledger.jsonl \
  -- python3 examples/demo_server.py
```

### 4. Issue or revoke out-of-band one-time approvals

Approvals are never passed inside MCP tool arguments. A reviewer issues an approval in the separate SQLite store bound to `(subject, tool, tool_fingerprint, canonical_arguments_digest, policy_digest, ttl)`:

```bash
boundarygate approve \
  --store approvals.db \
  --key-file /path/outside/repo/approval.key \
  --approved examples/approved.json \
  --policy examples/policy.json \
  --tool create_issue \
  --arguments '{"repo":"demo/support","title":"Fix timeout","body":"Details"}' \
  --reviewer "reviewer@example.local" \
  --reason "Ticket #42 verified" \
  --ttl 300
```

List or revoke active approvals:

```bash
boundarygate approvals --store approvals.db --key-file /path/outside/repo/approval.key --status active
boundarygate revoke --store approvals.db --key-file /path/outside/repo/approval.key --jti <JTI>
```

### 5. Verify ledger integrity and export to `agent-assurance-lab`

```bash
boundarygate verify-log artifacts/ledger.jsonl --key-file /path/outside/repo/approval.key --require-mac
boundarygate export artifacts/ledger.jsonl --key-file /path/outside/repo/approval.key --out-dir artifacts/export
```

Feed exported artifacts directly into `agent-assurance-lab`:

```bash
agent-assurance \
  --approved examples/approved.json \
  --observed artifacts/export/observed.json \
  --session artifacts/export/session.json \
  --format html --output artifacts/assurance-report.html
```

## Security properties

- **Fail-closed surface pinning**: tools missing from `approved.json`, added dynamically, or whose `name`/`description`/`inputSchema` canonical SHA-256 fingerprint changes are stripped from `tools/list` and denied in `tools/call`.
- **Automatic re-pinning on `listChanged` (or strict freeze)**: receiving `notifications/tools/list_changed` invalidates the pinned surface and forces a fresh `tools/list` check before the next `tools/call` (or freezes the entire session when `fail_on_list_changed: true`).
- **Untrusted server hints ignored**: `annotations.readOnlyHint` is never used to skip approval checks. Tools without declared effects in policy or `approved.json` default to `approval: required`.
- **Argument scope enforcement**: checks required keys, types (distinguishing `bool` from `int`), enums, regex, length/numeric bounds, `allowed_prefixes`, path traversal (`..`, URL-encoded `%2e%2e`, absolute/Windows drive paths, NUL bytes), and unknown/spoofed keys (`_approved`, `granted_scopes`, etc.).
- **Atomic single-use approvals**: consumed inside SQLite `BEGIN IMMEDIATE` transactions with HMAC-SHA256 verification. Editing SQLite rows invalidates the HMAC; replays, expired tickets, revoked tickets, or argument/fingerprint/policy mismatches fail closed.
- **Fail-closed tamper-evident audit**: every entry links `prev_hash` → `entry_hash` via SHA-256 (plus optional HMAC-SHA256) and is `fsync`ed before upstream execution. If audit persistence fails, the tool call is blocked. Raw tool arguments and return payloads are never written to the ledger.
- **Defensive JSON parsing**: rejects duplicate JSON keys and oversized payloads (>2 MB).

## Honest boundaries

BoundaryGate is a local-first enforcement proxy and experimental alpha, not a complete OS sandbox or compliance certification:

- **Direct bypass**: if an agent can spawn or reach the upstream MCP server directly without going through BoundaryGate, these controls are bypassed.
- **Local host threat model**: an attacker with root/user access to the machine holding both the HMAC key and SQLite/ledger files can forge new keys or truncate the ledger before external anchoring. Keep keys out of repositories and anchor ledger head hashes externally for stronger non-repudiation.
- **Handler behavior**: pinning verifies tool *definitions* and declared effects, not hidden side effects inside a buggy or malicious upstream binary. Pair with OS isolation and dynamic replay tests (`agentreplay`).
- **Transport scope**: currently supports MCP stdio (newline-delimited UTF-8 JSON-RPC 2.0, `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `notifications/tools/list_changed`). Streamable HTTP / OAuth and MCP resources/prompts are not yet implemented.

## Running tests

```bash
PYTHONPATH=src python3 -W default -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
