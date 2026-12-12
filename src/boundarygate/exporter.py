"""Export verified BoundaryGate ledgers to agent-assurance-lab formats and HTML.

Generates:
- ``observed.json``: compatible with ``agent-assurance --observed``
- ``session.json``: compatible with ``agent-assurance --session``
- ``agentreplay-session.jsonl``: compatible with ``agent-assurance --session-format agentreplay-jsonl``
- ``report.html``: standalone offline human-readable report
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .canonical import canonical_json
from .ledger import LedgerVerification, read_ledger_entries, verify_ledger


def build_exports(
    ledger_path: str | Path,
    *,
    mac_key: bytes | None = None,
) -> tuple[LedgerVerification, dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """Build ``observed``, ``session``, ``agentreplay_lines``, and ``summary`` from a ledger."""
    verification = verify_ledger(ledger_path, mac_key=mac_key)
    entries = read_ledger_entries(ledger_path) if Path(ledger_path).exists() else []

    observed_tools: list[dict[str, Any]] = []
    observed_events: list[dict[str, Any]] = []
    session_events: list[dict[str, Any]] = []
    replay_lines: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    drift_events: list[dict[str, Any]] = []
    subject = ""
    session_id = ""
    allow_count = 0
    deny_count = 0
    list_changed_count = 0

    for entry in entries:
        subject = subject or str(entry.get("subject", ""))
        session_id = session_id or str(entry.get("session_id", ""))
        event_type = entry.get("event_type")
        timestamp = entry.get("timestamp", "")
        data = entry.get("data", {})
        if not isinstance(data, dict):
            continue

        if event_type == "tools_list":
            tools = data.get("observed_tools")
            if isinstance(tools, list):
                observed_tools = tools
            drift = data.get("drift")
            if isinstance(drift, list):
                for item in drift:
                    if isinstance(item, dict):
                        drift_events.append({"seq": entry.get("seq"), "timestamp": timestamp, **item})

        elif event_type == "list_changed":
            list_changed_count += 1
            ev = {"type": "listChanged", "timestamp": timestamp}
            observed_events.append(ev)
            session_events.append(ev)
            replay_lines.append(ev)

        elif event_type == "tool_call":
            decision = str(data.get("decision", "deny"))
            if decision == "allow":
                allow_count += 1
            else:
                deny_count += 1
            declared_effects = data.get("declared_effects", [])
            if not isinstance(declared_effects, list):
                declared_effects = []
            # Only allowed calls actually executed their effects; denied calls had no runtime effect.
            actual_effects = declared_effects if decision == "allow" else []

            session_ev: dict[str, Any] = {
                "type": "toolCall",
                "timestamp": timestamp,
                "tool": data.get("tool"),
                "status": decision,
                "reason": data.get("reason"),
                "actualEffects": actual_effects,
            }
            if "request_id" in data:
                session_ev["requestId"] = data["request_id"]
            if "approval_jti" in data:
                session_ev["approvalJti"] = data["approval_jti"]
            session_events.append(session_ev)

            replay_lines.append(
                {
                    "type": "tool_call",
                    "timestamp": timestamp,
                    "name": data.get("tool"),
                    "effects": actual_effects,
                    "status": decision,
                    "reason": data.get("reason"),
                }
            )
            decisions.append(
                {
                    "seq": entry.get("seq"),
                    "timestamp": timestamp,
                    "tool": data.get("tool"),
                    "decision": decision,
                    "reason": data.get("reason"),
                    "arguments_digest": data.get("arguments_digest", ""),
                    "approval_jti": data.get("approval_jti", ""),
                    "reviewer": data.get("reviewer", ""),
                    "violations": data.get("violations", []),
                }
            )

    observed_doc: dict[str, Any] = {"version": 1, "tools": observed_tools}
    if observed_events:
        observed_doc["events"] = observed_events

    session_doc: dict[str, Any] = {
        "version": 1,
        "tools": observed_tools,
        "events": session_events,
    }

    full_replay_lines: list[dict[str, Any]] = [{"tools": observed_tools}] + replay_lines

    summary = {
        "subject": subject,
        "session_id": session_id,
        "ledger_valid": verification.valid,
        "ledger_entries": verification.entries,
        "ledger_head_hash": verification.head_hash,
        "mac_verified": verification.mac_verified,
        "ledger_errors": list(verification.errors),
        "allow_count": allow_count,
        "deny_count": deny_count,
        "drift_count": len(drift_events),
        "list_changed_count": list_changed_count,
        "decisions": decisions,
        "drift": drift_events,
    }
    return verification, observed_doc, session_doc, full_replay_lines, summary


def render_html_report(summary: dict[str, Any]) -> str:
    """Render a standalone, strictly escaped offline HTML evidence report."""
    esc = html.escape
    ledger_ok = bool(summary.get("ledger_valid"))
    badge_color = "#14804a" if ledger_ok else "#b42318"
    badge_text = "CHAIN VERIFIED" if ledger_ok else "CHAIN INVALID"

    decision_rows = "".join(
        "<tr>"
        f"<td>{esc(str(item.get('seq', '')))}</td>"
        f"<td><code>{esc(str(item.get('tool', '')))}</code></td>"
        f"<td class=\"dec-{esc(str(item.get('decision', '')))}\">{esc(str(item.get('decision', '')).upper())}</td>"
        f"<td><code>{esc(str(item.get('reason', '')))}</code></td>"
        f"<td><code>{esc(str(item.get('arguments_digest', ''))[:16])}</code></td>"
        f"<td>{esc(str(item.get('reviewer') or item.get('approval_jti') or '—'))}</td>"
        "</tr>"
        for item in summary.get("decisions", [])
    )

    drift_rows = "".join(
        "<tr>"
        f"<td>{esc(str(item.get('seq', '')))}</td>"
        f"<td><code>{esc(str(item.get('type', '')))}</code></td>"
        f"<td><code>{esc(str(item.get('name', '')))}</code></td>"
        f"<td>{esc(', '.join(str(f) for f in item.get('changedFields', [])) or '—')}</td>"
        "</tr>"
        for item in summary.get("drift", [])
    )

    error_items = "".join(f"<li>{esc(str(err))}</li>" for err in summary.get("ledger_errors", []))
    errors_html = f"<section><h2>Ledger Integrity Errors</h2><ul>{error_items}</ul></section>" if error_items else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BoundaryGate Session Evidence Report</title>
<style>
  body {{ font: 15px/1.5 system-ui, -apple-system, sans-serif; max-width: 1040px; margin: 32px auto; padding: 0 20px; background: #f8fafc; color: #0f172a; }}
  header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; color: #fff; background: {badge_color}; }}
  section {{ background: #fff; border: 1px solid #dbe3ef; border-radius: 12px; padding: 18px 20px; margin: 16px 0; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
  .stat {{ background: #f1f5f9; border-radius: 8px; padding: 12px; }}
  .stat strong {{ display: block; font-size: 22px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
  th {{ background: #f8fafc; }}
  .dec-allow {{ color: #14804a; font-weight: 700; }}
  .dec-deny {{ color: #b42318; font-weight: 700; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
  footer {{ color: #475569; font-size: 13px; margin-top: 24px; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>BoundaryGate Session Evidence</h1>
    <p>Subject: <code>{esc(str(summary.get('subject', '') or 'unknown'))}</code> · Session: <code>{esc(str(summary.get('session_id', '') or 'unknown'))}</code></p>
  </div>
  <span class="badge">{badge_text}</span>
</header>
<section>
  <div class="stats">
    <div class="stat"><span>Allowed Calls</span><strong>{int(summary.get('allow_count', 0))}</strong></div>
    <div class="stat"><span>Denied Calls</span><strong>{int(summary.get('deny_count', 0))}</strong></div>
    <div class="stat"><span>Surface Drift Signals</span><strong>{int(summary.get('drift_count', 0))}</strong></div>
    <div class="stat"><span>listChanged Events</span><strong>{int(summary.get('list_changed_count', 0))}</strong></div>
    <div class="stat"><span>Ledger Entries</span><strong>{int(summary.get('ledger_entries', 0))}</strong></div>
  </div>
  <p>Head SHA-256: <code>{esc(str(summary.get('ledger_head_hash', '')))}</code> · MAC verified: <strong>{esc(str(summary.get('mac_verified', False)))}</strong></p>
</section>
{errors_html}
<section>
  <h2>Boundary Decisions</h2>
  <table>
    <thead><tr><th>#</th><th>Tool</th><th>Decision</th><th>Reason</th><th>Args SHA-256</th><th>Approval</th></tr></thead>
    <tbody>{decision_rows or '<tr><td colspan="6">No tool calls recorded.</td></tr>'}</tbody>
  </table>
</section>
<section>
  <h2>Tool Surface Drift</h2>
  <table>
    <thead><tr><th>#</th><th>Change</th><th>Tool</th><th>Changed Fields</th></tr></thead>
    <tbody>{drift_rows or '<tr><td colspan="4">No tool surface drift detected.</td></tr>'}</tbody>
  </table>
</section>
<footer>
  <p>Raw tool arguments and return payloads are omitted by design; only canonical SHA-256 digests and boundary metadata are recorded.</p>
</footer>
</body>
</html>
"""


def write_exports(
    ledger_path: str | Path,
    out_dir: str | Path,
    *,
    mac_key: bytes | None = None,
) -> tuple[LedgerVerification, dict[str, Path]]:
    """Export all assurance artifacts from *ledger_path* into *out_dir*."""
    verification, observed_doc, session_doc, replay_lines, summary = build_exports(
        ledger_path, mac_key=mac_key
    )
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)

    observed_path = target / "observed.json"
    session_path = target / "session.json"
    replay_path = target / "agentreplay-session.jsonl"
    report_path = target / "report.html"
    summary_path = target / "summary.json"

    observed_path.write_text(json.dumps(observed_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    session_path.write_text(json.dumps(session_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    replay_path.write_text(
        "".join(canonical_json(line) + "\n" for line in replay_lines),
        encoding="utf-8",
    )
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_path.write_text(render_html_report(summary), encoding="utf-8")

    return verification, {
        "observed": observed_path,
        "session": session_path,
        "agentreplay_jsonl": replay_path,
        "summary": summary_path,
        "report_html": report_path,
    }
