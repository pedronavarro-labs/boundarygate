"""Fail-closed MCP stdio enforcement proxy.

Wraps any upstream MCP stdio server (JSON-RPC 2.0, newline-delimited UTF-8),
pins its tool surface against an approved manifest, enforces argument scopes
and action-bound one-time approvals, and writes a tamper-evident ledger before
any tool invocation crosses the boundary.
"""

from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol, TextIO

from .approvals import ApprovalStore
from .canonical import (
    BoundaryInputError,
    fingerprint_tool,
    loads_strict_json,
    sha256_canonical,
)
from .ledger import EvidenceLedger, LedgerError
from .policy import ApprovedManifest, BoundaryPolicy, validate_tool_arguments

DEFAULT_PROTOCOL_VERSION = "2025-11-25"


class UpstreamTransportError(RuntimeError):
    """Raised when the upstream MCP server fails or disconnects unexpectedly."""


class UpstreamClient(Protocol):
    """Transport abstraction for talking to an upstream MCP stdio server."""

    def set_notification_handler(self, handler: Callable[[dict[str, Any]], None] | None) -> None: ...

    def request(self, message: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]: ...

    def notify(self, message: dict[str, Any]) -> None: ...

    def close(self) -> None: ...


class SubprocessMCPUpstream:
    """Line-delimited JSON-RPC 2.0 transport over a real MCP stdio subprocess."""

    def __init__(
        self,
        command: list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ):
        if not command:
            raise ValueError("Upstream command must not be empty")
        self.command = list(command)
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=cwd,
            env=env,
        )
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, queue.Queue[dict[str, Any] | Exception]] = {}
        self._next_id = 1
        self._closed = False
        self._notification_handler: Callable[[dict[str, Any]], None] | None = None
        self._reader = threading.Thread(target=self._read_loop, name="bg-upstream-reader", daemon=True)
        self._reader.start()

    def set_notification_handler(self, handler: Callable[[dict[str, Any]], None] | None) -> None:
        self._notification_handler = handler

    def _read_loop(self) -> None:
        assert self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    msg = loads_strict_json(stripped)
                except BoundaryInputError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if "id" in msg and "method" not in msg:
                    req_id = msg.get("id")
                    with self._pending_lock:
                        waiter = self._pending.pop(req_id, None) if isinstance(req_id, int) else None
                    if waiter is not None:
                        waiter.put(msg)
                elif "method" in msg and "id" not in msg:
                    handler = self._notification_handler
                    if handler is not None:
                        try:
                            handler(msg)
                        except Exception:
                            pass
        finally:
            err = UpstreamTransportError("Upstream MCP server closed stdout")
            with self._pending_lock:
                for waiter in self._pending.values():
                    waiter.put(err)
                self._pending.clear()

    def _send_line(self, payload: dict[str, Any]) -> None:
        if self._closed or self._proc.stdin is None:
            raise UpstreamTransportError("Upstream MCP transport is closed")
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._write_lock:
            try:
                self._proc.stdin.write(line)
                self._proc.stdin.flush()
            except OSError as exc:
                raise UpstreamTransportError(f"Failed writing to upstream MCP server: {exc}") from exc

    def request(self, message: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
        with self._pending_lock:
            wire_id = self._next_id
            self._next_id += 1
            waiter: queue.Queue[dict[str, Any] | Exception] = queue.Queue(maxsize=1)
            self._pending[wire_id] = waiter

        outbound = dict(message)
        outbound["jsonrpc"] = "2.0"
        outbound["id"] = wire_id
        try:
            self._send_line(outbound)
            response = waiter.get(timeout=timeout)
        except queue.Empty as exc:
            with self._pending_lock:
                self._pending.pop(wire_id, None)
            raise UpstreamTransportError(f"Upstream MCP server timed out after {timeout}s") from exc

        if isinstance(response, Exception):
            raise response
        return response

    def notify(self, message: dict[str, Any]) -> None:
        outbound = {k: v for k, v in message.items() if k != "id"}
        outbound["jsonrpc"] = "2.0"
        self._send_line(outbound)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._reader.join(timeout=1.0)
        try:
            if self._proc.stdout is not None:
                self._proc.stdout.close()
        except OSError:
            pass


@dataclass(frozen=True)
class SurfaceEvaluation:
    observed_tools: list[dict[str, Any]]
    exposed_tools: list[dict[str, Any]]
    pinned_fingerprints: dict[str, str]
    observed_fingerprints: dict[str, str]
    drift: list[dict[str, Any]]


def evaluate_tool_surface(
    observed_tools: list[dict[str, Any]],
    approved: ApprovedManifest,
    policy: BoundaryPolicy,
) -> SurfaceEvaluation:
    """Compare upstream ``tools/list`` definitions with the approved manifest."""
    exposed: list[dict[str, Any]] = []
    pinned: dict[str, str] = {}
    observed_fps: dict[str, str] = {}
    drift: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for tool in observed_tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            drift.append({"type": "malformed", "name": "<invalid>"})
            continue
        name = tool["name"]
        if name in seen_names:
            drift.append({"type": "duplicate", "name": name})
            continue
        seen_names.add(name)
        obs_fp = fingerprint_tool(tool)
        observed_fps[name] = obs_fp

        approved_tool = approved.tools.get(name)
        if approved_tool is None:
            drift.append({"type": "added", "name": name, "observedFingerprint": obs_fp})
            if not policy.block_added_tools:
                pinned[name] = obs_fp
                exposed.append(tool)
            continue

        expected_fp = approved.fingerprints[name]
        if obs_fp != expected_fp:
            changed_fields = [
                field for field in ("description", "inputSchema") if approved_tool.get(field) != tool.get(field)
            ]
            drift.append(
                {
                    "type": "modified",
                    "name": name,
                    "approvedFingerprint": expected_fp,
                    "observedFingerprint": obs_fp,
                    "changedFields": changed_fields,
                }
            )
            if not policy.block_modified_tools:
                pinned[name] = obs_fp
                exposed.append(tool)
            continue

        if policy.approval_mode_for(name, approved_tool) == "deny":
            drift.append({"type": "blocked", "name": name, "approvedFingerprint": expected_fp})
            continue

        pinned[name] = obs_fp
        exposed.append(tool)

    for missing in sorted(approved.tools.keys() - seen_names):
        drift.append(
            {
                "type": "removed",
                "name": missing,
                "approvedFingerprint": approved.fingerprints[missing],
            }
        )

    return SurfaceEvaluation(
        observed_tools=observed_tools,
        exposed_tools=exposed,
        pinned_fingerprints=pinned,
        observed_fingerprints=observed_fps,
        drift=drift,
    )


class MCPBoundaryProxy:
    """Stateful MCP JSON-RPC 2.0 enforcement boundary between client and upstream."""

    def __init__(
        self,
        upstream: UpstreamClient,
        approved: ApprovedManifest,
        policy: BoundaryPolicy,
        ledger: EvidenceLedger,
        *,
        approval_store: ApprovalStore | None = None,
        client_notify: Callable[[dict[str, Any]], None] | None = None,
        upstream_timeout: float = 30.0,
    ):
        self.upstream = upstream
        self.approved = approved
        self.policy = policy
        self.ledger = ledger
        self.approval_store = approval_store
        self._client_notify = client_notify
        self._upstream_timeout = upstream_timeout

        self._state_lock = threading.Lock()
        self.initialized = False
        self.ready = False
        self._surface_initialized = False
        self._surface_dirty = False
        self._surface_generation = 0
        self._frozen_by_list_changed = False
        self._call_count = 0
        self._latest_surface: SurfaceEvaluation | None = None

        self.upstream.set_notification_handler(self.on_upstream_notification)

    def on_upstream_notification(self, notification: dict[str, Any]) -> None:
        """Handle server-initiated JSON-RPC notifications (notably list_changed)."""
        method = notification.get("method")
        if method == "notifications/tools/list_changed":
            with self._state_lock:
                self._surface_generation += 1
                self._surface_dirty = True
                if self.policy.fail_on_list_changed:
                    self._frozen_by_list_changed = True
                frozen = self._frozen_by_list_changed
            try:
                self.ledger.append(
                    "list_changed",
                    {
                        "method": method,
                        "frozen": frozen,
                    },
                )
            except LedgerError:
                with self._state_lock:
                    self._frozen_by_list_changed = True
            if self._client_notify is not None:
                self._client_notify(notification)

    @staticmethod
    def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        safe_id = req_id if (not isinstance(req_id, bool) and isinstance(req_id, (str, int))) else None
        return {"jsonrpc": "2.0", "id": safe_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_denial(req_id: Any, tool: str, reason: str, detail: str | None = None) -> dict[str, Any]:
        text = f"BoundaryGate denied '{tool}': {reason}"
        if detail:
            text += f" ({detail})"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True},
        }

    def _refresh_surface(self) -> SurfaceEvaluation:
        """Query upstream ``tools/list`` without holding state lock and pin against approved fingerprints."""
        with self._state_lock:
            generation_before = self._surface_generation
        response = self.upstream.request(
            {"jsonrpc": "2.0", "method": "tools/list", "params": {}},
            timeout=self._upstream_timeout,
        )
        if "error" in response:
            raise UpstreamTransportError(
                f"Upstream tools/list failed: {response['error'].get('message', 'unknown error')}"
            )
        result = response.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise UpstreamTransportError("Upstream tools/list returned an invalid payload")

        evaluation = evaluate_tool_surface(result["tools"], self.approved, self.policy)
        self.ledger.append(
            "tools_list",
            {
                "observed_tools": evaluation.observed_tools,
                "observed_fingerprints": evaluation.observed_fingerprints,
                "pinned_tools": sorted(evaluation.pinned_fingerprints.keys()),
                "drift": evaluation.drift,
            },
        )
        with self._state_lock:
            self._latest_surface = evaluation
            self._surface_initialized = True
            self._surface_dirty = self._surface_generation != generation_before
        return evaluation

    def handle_message(self, request: Any) -> dict[str, Any] | None:
        """Process one client JSON-RPC 2.0 message and return a response (or None for notifications)."""
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid Request")
        method = request.get("method")
        has_id = "id" in request
        req_id = request.get("id")
        if not isinstance(method, str) or (
            has_id and (isinstance(req_id, bool) or not isinstance(req_id, (str, int)))
        ):
            return self._error(None, -32600, "Invalid Request")

        if not has_id:
            forward_ready = False
            with self._state_lock:
                if method == "notifications/initialized" and self.initialized:
                    self.ready = True
                    forward_ready = True
            if forward_ready:
                try:
                    self.upstream.notify(request)
                except UpstreamTransportError:
                    pass
            return None

        if method == "initialize":
            return self._handle_initialize(req_id, request)

        if method == "ping":
            try:
                up = self.upstream.request(request, timeout=self._upstream_timeout)
            except UpstreamTransportError:
                return self._error(req_id, -32603, "Upstream unavailable")
            if "error" in up:
                return self._error(req_id, up["error"].get("code", -32603), str(up["error"].get("message", "Error")))
            return self._result(req_id, up.get("result", {}))

        with self._state_lock:
            if not self.ready:
                return self._error(req_id, -32000, "Not initialized")

        if method == "tools/list":
            return self._handle_tools_list(req_id, request)
        if method == "tools/call":
            return self._handle_tools_call(req_id, request)

        return self._error(req_id, -32601, f"Method '{method}' is not permitted through BoundaryGate")

    def _handle_initialize(self, req_id: Any, request: dict[str, Any]) -> dict[str, Any]:
        with self._state_lock:
            if self.initialized or not isinstance(request.get("params"), dict):
                return self._error(req_id, -32602, "Invalid initialization")
        try:
            up = self.upstream.request(request, timeout=self._upstream_timeout)
        except UpstreamTransportError:
            return self._error(req_id, -32603, "Upstream unavailable during initialize")
        if "error" in up or not isinstance(up.get("result"), dict):
            err = up.get("error", {}) if isinstance(up, dict) else {}
            return self._error(req_id, err.get("code", -32603), str(err.get("message", "Initialize failed")))
        result = up["result"]
        try:
            self.ledger.append(
                "session_init",
                {
                    "protocol_version": result.get("protocolVersion"),
                    "server_info": result.get("serverInfo"),
                    "approved_manifest_digest": self.approved.digest,
                    "policy_digest": self.policy.digest,
                },
            )
        except LedgerError:
            return self._error(req_id, -32603, "Audit unavailable; initialization aborted")
        with self._state_lock:
            self.initialized = True
        return self._result(req_id, result)

    def _handle_tools_list(self, req_id: Any, request: dict[str, Any]) -> dict[str, Any]:
        params = request.get("params", {})
        if params not in ({}, None):
            return self._error(req_id, -32602, "Invalid params")
        try:
            evaluation = self._refresh_surface()
        except LedgerError:
            return self._error(req_id, -32603, "Audit unavailable; tools/list blocked")
        except UpstreamTransportError:
            return self._error(req_id, -32603, "Upstream tools/list failed")
        with self._state_lock:
            frozen = self._frozen_by_list_changed
        if frozen:
            return self._result(req_id, {"tools": []})
        return self._result(req_id, {"tools": evaluation.exposed_tools})

    def _record_denial(
        self,
        *,
        req_id: Any,
        tool: str,
        reason: str,
        arguments_digest: str,
        declared_effects: tuple[str, ...],
        tool_fingerprint: str | None = None,
        violations: list[str] | None = None,
    ) -> dict[str, Any]:
        data: dict[str, Any] = {
            "request_id": req_id,
            "tool": tool,
            "decision": "deny",
            "reason": reason,
            "arguments_digest": arguments_digest,
            "declared_effects": list(declared_effects),
        }
        if tool_fingerprint is not None:
            data["tool_fingerprint"] = tool_fingerprint
        if violations:
            data["violations"] = violations
        try:
            self.ledger.append("tool_call", data)
        except LedgerError:
            return self._error(req_id, -32603, "Audit unavailable; tool call denied")
        detail = "; ".join(violations) if violations else None
        return self._tool_denial(req_id, tool, reason, detail=detail)

    def _handle_tools_call(self, req_id: Any, request: dict[str, Any]) -> dict[str, Any]:
        params = request.get("params")
        if (
            not isinstance(params, dict)
            or not isinstance(params.get("name"), str)
            or not params["name"]
            or not isinstance(params.get("arguments", {}), dict)
        ):
            return self._error(req_id, -32602, "Invalid params")

        tool_name: str = params["name"]
        arguments: dict[str, Any] = params.get("arguments", {})
        arguments_digest = sha256_canonical(arguments)
        approved_tool = self.approved.tools.get(tool_name)
        declared_effects = self.policy.declared_effects_for(tool_name, approved_tool)

        with self._state_lock:
            if self._call_count >= self.policy.max_calls_per_session:
                budget_exceeded = True
            else:
                budget_exceeded = False
            frozen = self._frozen_by_list_changed
            needs_refresh = (not self._surface_initialized) or self._surface_dirty

        if budget_exceeded:
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="call_budget_exceeded",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
            )

        if frozen:
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="list_changed_frozen",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
            )

        if needs_refresh:
            try:
                self._refresh_surface()
            except LedgerError:
                return self._error(req_id, -32603, "Audit unavailable; tool call blocked")
            except UpstreamTransportError:
                return self._error(req_id, -32603, "Upstream tool surface verification failed")

        with self._state_lock:
            if self._frozen_by_list_changed:
                frozen = True
            surface = self._latest_surface
        if frozen:
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="list_changed_frozen",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
            )
        assert surface is not None

        approval_mode = self.policy.approval_mode_for(tool_name, approved_tool)
        if approval_mode == "deny":
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="blocked_by_policy",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
            )

        if approved_tool is None:
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="unapproved_tool",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
                tool_fingerprint=surface.observed_fingerprints.get(tool_name),
            )

        pinned_fp = surface.pinned_fingerprints.get(tool_name)
        observed_fp = surface.observed_fingerprints.get(tool_name)
        expected_fp = self.approved.fingerprints[tool_name]
        if pinned_fp is None:
            reason = "tool_drift_detected" if (observed_fp and observed_fp != expected_fp) else "tool_not_pinned"
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason=reason,
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
                tool_fingerprint=observed_fp,
            )

        violations = validate_tool_arguments(tool_name, arguments, approved_tool, self.policy)
        if violations:
            return self._record_denial(
                req_id=req_id,
                tool=tool_name,
                reason="scope_violation",
                arguments_digest=arguments_digest,
                declared_effects=declared_effects,
                tool_fingerprint=pinned_fp,
                violations=violations,
            )

        approval_jti: str | None = None
        reviewer: str | None = None
        allow_reason = "approved_read_in_scope"

        if approval_mode == "required":
            if self.approval_store is None:
                return self._record_denial(
                    req_id=req_id,
                    tool=tool_name,
                    reason="approval_required",
                    arguments_digest=arguments_digest,
                    declared_effects=declared_effects,
                    tool_fingerprint=pinned_fp,
                )
            consume = self.approval_store.consume_matching(
                subject=self.policy.subject,
                tool=tool_name,
                tool_fingerprint=pinned_fp,
                arguments=arguments,
                policy_digest=self.policy.digest,
            )
            if not consume.approved:
                return self._record_denial(
                    req_id=req_id,
                    tool=tool_name,
                    reason=consume.reason,
                    arguments_digest=arguments_digest,
                    declared_effects=declared_effects,
                    tool_fingerprint=pinned_fp,
                )
            approval_jti = consume.jti
            reviewer = consume.reviewer
            allow_reason = "approval_consumed"

        # Fail-closed durable audit MUST succeed BEFORE invoking upstream.
        allow_record: dict[str, Any] = {
            "request_id": req_id,
            "tool": tool_name,
            "decision": "allow",
            "reason": allow_reason,
            "tool_fingerprint": pinned_fp,
            "arguments_digest": arguments_digest,
            "declared_effects": list(declared_effects),
        }
        if approval_jti is not None:
            allow_record["approval_jti"] = approval_jti
        if reviewer is not None:
            allow_record["reviewer"] = reviewer

        try:
            self.ledger.append("tool_call", allow_record)
        except LedgerError:
            return self._error(req_id, -32603, "Audit unavailable; tool call blocked")

        with self._state_lock:
            self._call_count += 1

        try:
            upstream_response = self.upstream.request(
                {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                },
                timeout=self._upstream_timeout,
            )
        except UpstreamTransportError:
            try:
                self.ledger.append(
                    "tool_result",
                    {"request_id": req_id, "tool": tool_name, "status": "upstream_error"},
                )
            except LedgerError:
                pass
            return self._error(req_id, -32603, "Upstream tool invocation failed")

        is_error = bool(
            "error" in upstream_response
            or (isinstance(upstream_response.get("result"), dict) and upstream_response["result"].get("isError"))
        )
        try:
            self.ledger.append(
                "tool_result",
                {
                    "request_id": req_id,
                    "tool": tool_name,
                    "status": "error" if is_error else "ok",
                },
            )
        except LedgerError:
            return self._error(req_id, -32603, "Post-execution audit write failed")

        if "error" in upstream_response:
            err = upstream_response["error"]
            return self._error(req_id, err.get("code", -32603), str(err.get("message", "Upstream error")))
        return self._result(req_id, upstream_response.get("result", {}))

    def serve(self, source: TextIO = sys.stdin, target: TextIO = sys.stdout) -> None:
        """Serve newline-delimited JSON-RPC 2.0 on *source* and *target*."""
        write_lock = threading.Lock()

        def _write(obj: dict[str, Any]) -> None:
            with write_lock:
                target.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
                target.flush()

        self._client_notify = _write
        for line in source:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                request = loads_strict_json(stripped)
            except BoundaryInputError:
                _write(self._error(None, -32700, "Parse error"))
                continue
            response = self.handle_message(request)
            if response is not None:
                _write(response)


def capture_snapshot(
    command: list[str],
    *,
    protocol_version: str = DEFAULT_PROTOCOL_VERSION,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Start an upstream MCP stdio server, collect ``tools/list``, and build a manifest."""
    upstream = SubprocessMCPUpstream(command)
    try:
        init_resp = upstream.request(
            {
                "jsonrpc": "2.0",
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "capabilities": {},
                    "clientInfo": {"name": "boundarygate-snapshot", "version": "0.1.0"},
                },
            },
            timeout=timeout,
        )
        if "error" in init_resp:
            raise UpstreamTransportError(
                f"Initialize failed: {init_resp['error'].get('message', 'unknown error')}"
            )
        upstream.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        list_resp = upstream.request(
            {"jsonrpc": "2.0", "method": "tools/list", "params": {}},
            timeout=timeout,
        )
        if "error" in list_resp or not isinstance(list_resp.get("result"), dict):
            raise UpstreamTransportError("tools/list failed during snapshot")
        tools = list_resp["result"].get("tools")
        if not isinstance(tools, list):
            raise UpstreamTransportError("tools/list did not return a tools list")
        normalized_tools = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            entry: dict[str, Any] = {
                "name": tool["name"],
                "description": tool.get("description", ""),
                "inputSchema": tool.get("inputSchema", {"type": "object"}),
            }
            normalized_tools.append(entry)
        return {"version": 1, "tools": normalized_tools}
    finally:
        upstream.close()
