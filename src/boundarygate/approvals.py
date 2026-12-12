"""Out-of-band, HMAC-signed, one-time action-bound approvals backed by SQLite.

Approvals bind a reviewer decision to:
- subject (workload principal)
- tool name
- approved tool SHA-256 fingerprint
- canonical arguments SHA-256 digest (raw arguments are never persisted)
- active policy SHA-256 digest
- issued_at and expires_at (UTC)

Consumption happens atomically inside a SQLite ``BEGIN IMMEDIATE`` transaction
so an approval cannot be replayed, even under concurrent calls.
"""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .canonical import hmac_sha256_canonical, sha256_canonical

MIN_KEY_BYTES = 16


class ApprovalError(ValueError):
    """Raised when approval key material or parameters are invalid."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(text: str) -> datetime:
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ApprovalError(f"Timestamp must include timezone: {text!r}")
    return dt.astimezone(timezone.utc)


def generate_key_hex(num_bytes: int = 32) -> str:
    if num_bytes < MIN_KEY_BYTES:
        raise ApprovalError(f"Key must be at least {MIN_KEY_BYTES} bytes")
    return secrets.token_hex(num_bytes)


def write_key_file(path: str | Path, num_bytes: int = 32) -> Path:
    """Create a fresh hex-encoded HMAC key file with restricted permissions."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    key_hex = generate_key_hex(num_bytes)
    target.write_text(key_hex + "\n", encoding="utf-8")
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def load_key(*, key_file: str | Path | None = None, env_var: str = "BOUNDARYGATE_APPROVAL_KEY") -> bytes:
    """Load HMAC key bytes from *key_file* or *env_var*."""
    raw_text: str | None = None
    if key_file is not None:
        try:
            raw_text = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ApprovalError(f"Could not read key file {key_file}: {exc}") from exc
    else:
        raw_text = os.environ.get(env_var, "").strip()
    if not raw_text:
        raise ApprovalError(f"Approval key is required (pass --key-file or set {env_var})")
    try:
        key_bytes = bytes.fromhex(raw_text)
    except ValueError:
        key_bytes = raw_text.encode("utf-8")
    if len(key_bytes) < MIN_KEY_BYTES:
        raise ApprovalError(f"Approval key must be at least {MIN_KEY_BYTES} bytes")
    return key_bytes


@dataclass(frozen=True)
class ApprovalRecord:
    jti: str
    subject: str
    tool: str
    tool_fingerprint: str
    arguments_digest: str
    policy_digest: str
    reviewer: str
    reason: str
    issued_at: str
    expires_at: str
    status: str
    signature: str
    consumed_at: str | None = None
    revoked_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "jti": self.jti,
            "subject": self.subject,
            "tool": self.tool,
            "tool_fingerprint": self.tool_fingerprint,
            "arguments_digest": self.arguments_digest,
            "policy_digest": self.policy_digest,
            "reviewer": self.reviewer,
            "reason": self.reason,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "consumed_at": self.consumed_at,
            "revoked_at": self.revoked_at,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ApprovalConsumeResult:
    approved: bool
    reason: str
    jti: str | None = None
    reviewer: str | None = None


def _signed_payload(
    *,
    jti: str,
    subject: str,
    tool: str,
    tool_fingerprint: str,
    arguments_digest: str,
    policy_digest: str,
    reviewer: str,
    reason: str,
    issued_at: str,
    expires_at: str,
) -> dict[str, Any]:
    return {
        "version": 1,
        "jti": jti,
        "subject": subject,
        "tool": tool,
        "tool_fingerprint": tool_fingerprint,
        "arguments_digest": arguments_digest,
        "policy_digest": policy_digest,
        "reviewer": reviewer,
        "reason": reason,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }


class ApprovalStore:
    """SQLite-backed out-of-band store for one-time action-bound approvals."""

    def __init__(self, db_path: str | Path, key: bytes):
        if len(key) < MIN_KEY_BYTES:
            raise ApprovalError(f"Approval key must be at least {MIN_KEY_BYTES} bytes")
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._key = key
        # isolation_level=None gives explicit BEGIN IMMEDIATE transaction control.
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                jti TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                tool TEXT NOT NULL,
                tool_fingerprint TEXT NOT NULL,
                arguments_digest TEXT NOT NULL,
                policy_digest TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                reason TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'consumed', 'revoked')),
                consumed_at TEXT,
                revoked_at TEXT,
                signature TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_approvals_lookup
            ON approvals (status, subject, tool, tool_fingerprint, arguments_digest, policy_digest)
            """
        )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ApprovalStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def issue(
        self,
        *,
        subject: str,
        tool: str,
        tool_fingerprint: str,
        arguments: dict[str, Any],
        policy_digest: str,
        reviewer: str,
        reason: str = "",
        ttl_seconds: int = 300,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        if not subject or not tool or not tool_fingerprint or not policy_digest:
            raise ApprovalError("subject, tool, tool_fingerprint, and policy_digest are required")
        if not reviewer.strip():
            raise ApprovalError("reviewer must be non-empty")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1 or ttl_seconds > 86400:
            raise ApprovalError("ttl_seconds must be an integer between 1 and 86400")
        if not isinstance(arguments, dict):
            raise ApprovalError("arguments must be a JSON object")

        issued_dt = (now or utc_now()).astimezone(timezone.utc)
        expires_dt = issued_dt + timedelta(seconds=ttl_seconds)
        jti = secrets.token_hex(16)
        arguments_digest = sha256_canonical(arguments)
        issued_at = format_utc(issued_dt)
        expires_at = format_utc(expires_dt)

        payload = _signed_payload(
            jti=jti,
            subject=subject,
            tool=tool,
            tool_fingerprint=tool_fingerprint,
            arguments_digest=arguments_digest,
            policy_digest=policy_digest,
            reviewer=reviewer,
            reason=reason,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        signature = hmac_sha256_canonical(self._key, payload)

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    jti, subject, tool, tool_fingerprint, arguments_digest, policy_digest,
                    reviewer, reason, issued_at, expires_at, status, signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
                """,
                (
                    jti,
                    subject,
                    tool,
                    tool_fingerprint,
                    arguments_digest,
                    policy_digest,
                    reviewer,
                    reason,
                    issued_at,
                    expires_at,
                    signature,
                ),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

        return ApprovalRecord(
            jti=jti,
            subject=subject,
            tool=tool,
            tool_fingerprint=tool_fingerprint,
            arguments_digest=arguments_digest,
            policy_digest=policy_digest,
            reviewer=reviewer,
            reason=reason,
            issued_at=issued_at,
            expires_at=expires_at,
            status="active",
            signature=signature,
        )

    def _verify_row_signature(self, row: sqlite3.Row) -> bool:
        payload = _signed_payload(
            jti=row["jti"],
            subject=row["subject"],
            tool=row["tool"],
            tool_fingerprint=row["tool_fingerprint"],
            arguments_digest=row["arguments_digest"],
            policy_digest=row["policy_digest"],
            reviewer=row["reviewer"],
            reason=row["reason"],
            issued_at=row["issued_at"],
            expires_at=row["expires_at"],
        )
        expected = hmac_sha256_canonical(self._key, payload)
        return hmac.compare_digest(expected, str(row["signature"]))

    def consume_matching(
        self,
        *,
        subject: str,
        tool: str,
        tool_fingerprint: str,
        arguments: dict[str, Any],
        policy_digest: str,
        now: datetime | None = None,
    ) -> ApprovalConsumeResult:
        """Atomically verify and consume one matching approval for this exact action."""
        current = (now or utc_now()).astimezone(timezone.utc)
        arguments_digest = sha256_canonical(arguments)

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            rows = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE status = 'active'
                  AND subject = ?
                  AND tool = ?
                  AND tool_fingerprint = ?
                  AND arguments_digest = ?
                  AND policy_digest = ?
                ORDER BY issued_at ASC, jti ASC
                """,
                (subject, tool, tool_fingerprint, arguments_digest, policy_digest),
            ).fetchall()

            saw_tampered = False
            saw_expired = False

            for row in rows:
                if not self._verify_row_signature(row):
                    saw_tampered = True
                    continue
                try:
                    issued_dt = parse_utc(row["issued_at"])
                    expires_dt = parse_utc(row["expires_at"])
                except (ApprovalError, ValueError):
                    saw_tampered = True
                    continue
                if current < issued_dt or current >= expires_dt:
                    saw_expired = True
                    continue

                consumed_at = format_utc(current)
                cursor = self._conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'consumed', consumed_at = ?
                    WHERE jti = ? AND status = 'active'
                    """,
                    (consumed_at, row["jti"]),
                )
                if cursor.rowcount == 1:
                    self._conn.execute("COMMIT")
                    return ApprovalConsumeResult(
                        approved=True,
                        reason="approval_consumed",
                        jti=row["jti"],
                        reviewer=row["reviewer"],
                    )

            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

        if saw_tampered:
            return ApprovalConsumeResult(approved=False, reason="approval_signature_invalid")
        if saw_expired:
            return ApprovalConsumeResult(approved=False, reason="approval_expired")
        return ApprovalConsumeResult(approved=False, reason="approval_required")

    def revoke(self, jti: str, now: datetime | None = None) -> bool:
        """Revoke an active approval by its JTI. Returns True if revoked."""
        revoked_at = format_utc(now or utc_now())
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cursor = self._conn.execute(
                """
                UPDATE approvals
                SET status = 'revoked', revoked_at = ?
                WHERE jti = ? AND status = 'active'
                """,
                (revoked_at, jti),
            )
            self._conn.execute("COMMIT")
            return cursor.rowcount == 1
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def list_records(self, status: str | None = None) -> list[ApprovalRecord]:
        if status is not None:
            rows = self._conn.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY issued_at DESC",
                (status,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM approvals ORDER BY issued_at DESC"
            ).fetchall()
        return [
            ApprovalRecord(
                jti=r["jti"],
                subject=r["subject"],
                tool=r["tool"],
                tool_fingerprint=r["tool_fingerprint"],
                arguments_digest=r["arguments_digest"],
                policy_digest=r["policy_digest"],
                reviewer=r["reviewer"],
                reason=r["reason"],
                issued_at=r["issued_at"],
                expires_at=r["expires_at"],
                status=r["status"],
                signature=r["signature"],
                consumed_at=r["consumed_at"],
                revoked_at=r["revoked_at"],
            )
            for r in rows
        ]
