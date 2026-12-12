"""Tamper-evident append-only hash-chained JSONL evidence ledger.

Every event is linked to the previous entry via SHA-256 (``prev_hash`` ->
``entry_hash``) and optionally authenticated with HMAC-SHA256. Writing fails
closed: if an entry cannot be flushed and fsynced, ``LedgerError`` is raised so
the proxy never dispatches an unaudited tool call.
"""

from __future__ import annotations

import hmac
import os
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import (
    BoundaryInputError,
    canonical_json,
    hmac_sha256_canonical,
    loads_strict_json,
    sha256_canonical,
)

GENESIS_HASH = "0" * 64


class LedgerError(RuntimeError):
    """Raised when the tamper-evident ledger cannot be written or initialized safely."""


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _compute_entry_hash(entry_without_hashes: dict[str, Any]) -> str:
    return sha256_canonical(entry_without_hashes)


def _compute_entry_mac(mac_key: bytes, entry_hash: str) -> str:
    return hmac_sha256_canonical(mac_key, {"entry_hash": entry_hash})


@dataclass(frozen=True)
class LedgerVerification:
    valid: bool
    entries: int
    head_hash: str
    mac_verified: bool
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries": self.entries,
            "head_hash": self.head_hash,
            "mac_verified": self.mac_verified,
            "errors": list(self.errors),
        }


class EvidenceLedger:
    """Append-only hash-chained JSONL ledger for boundary decisions."""

    def __init__(
        self,
        path: str | Path,
        *,
        subject: str,
        session_id: str | None = None,
        mac_key: bytes | None = None,
    ):
        self.path = Path(path)
        self.subject = subject
        self.session_id = session_id or secrets.token_hex(12)
        self._mac_key = mac_key
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise LedgerError(f"Could not create ledger directory: {exc}") from exc

        if self.path.exists() and self.path.stat().st_size > 0:
            verification = verify_ledger(self.path, mac_key=mac_key)
            if not verification.valid:
                raise LedgerError(
                    f"Refusing to append to corrupted ledger {self.path}: {'; '.join(verification.errors)}"
                )
            self._seq = verification.entries
            self._prev_hash = verification.head_hash

    @property
    def sequence(self) -> int:
        return self._seq

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Append a single tamper-evident record and fsync to disk."""
        with self._lock:
            next_seq = self._seq + 1
            body = {
                "version": 1,
                "seq": next_seq,
                "timestamp": _utc_timestamp(),
                "session_id": self.session_id,
                "subject": self.subject,
                "event_type": event_type,
                "data": data,
                "prev_hash": self._prev_hash,
            }
            entry_hash = _compute_entry_hash(body)
            record = dict(body)
            record["entry_hash"] = entry_hash
            if self._mac_key is not None:
                record["mac"] = _compute_entry_mac(self._mac_key, entry_hash)

            line = canonical_json(record) + "\n"
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise LedgerError(f"Failed to persist audit record: {exc}") from exc

            self._seq = next_seq
            self._prev_hash = entry_hash
            return record


def read_ledger_entries(path: str | Path) -> list[dict[str, Any]]:
    """Read all JSONL entries from *path* strictly (rejecting duplicate keys)."""
    file_path = Path(path)
    entries: list[dict[str, Any]] = []
    with file_path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = loads_strict_json(stripped)
            except BoundaryInputError as exc:
                raise BoundaryInputError(f"{file_path}:{line_no}: {exc}") from exc
            if not isinstance(record, dict):
                raise BoundaryInputError(f"{file_path}:{line_no}: ledger entry must be a JSON object")
            entries.append(record)
    return entries


def verify_ledger(
    path: str | Path,
    *,
    mac_key: bytes | None = None,
    require_mac: bool = False,
) -> LedgerVerification:
    """Verify sequential integrity, SHA-256 hash chain, and optional HMACs."""
    file_path = Path(path)
    errors: list[str] = []
    if not file_path.exists():
        return LedgerVerification(False, 0, GENESIS_HASH, False, (f"Ledger file not found: {file_path}",))

    expected_prev = GENESIS_HASH
    count = 0
    mac_checked_all = True
    saw_any_mac = False

    try:
        raw_lines = file_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return LedgerVerification(False, 0, GENESIS_HASH, False, (f"Could not read ledger: {exc}",))

    for line_no, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        count += 1
        try:
            record = loads_strict_json(line)
        except BoundaryInputError as exc:
            errors.append(f"line {line_no}: {exc}")
            continue
        if not isinstance(record, dict):
            errors.append(f"line {line_no}: entry must be a JSON object")
            continue

        seq = record.get("seq")
        if isinstance(seq, bool) or seq != count:
            errors.append(f"line {line_no}: expected seq {count}, got {seq!r}")

        prev_hash = record.get("prev_hash")
        if not isinstance(prev_hash, str) or not hmac.compare_digest(prev_hash, expected_prev):
            errors.append(f"line {line_no}: prev_hash mismatch (broken chain)")

        entry_hash = record.get("entry_hash")
        if not isinstance(entry_hash, str):
            errors.append(f"line {line_no}: missing entry_hash")
            continue

        body = {k: v for k, v in record.items() if k not in ("entry_hash", "mac")}
        recomputed = _compute_entry_hash(body)
        if not hmac.compare_digest(recomputed, entry_hash):
            errors.append(f"line {line_no}: entry_hash mismatch (entry tampered)")

        entry_mac = record.get("mac")
        if entry_mac is not None:
            saw_any_mac = True
            if mac_key is None:
                mac_checked_all = False
                if require_mac:
                    errors.append(f"line {line_no}: entry has MAC but no verification key was provided")
            elif not isinstance(entry_mac, str) or not hmac.compare_digest(
                _compute_entry_mac(mac_key, entry_hash), entry_mac
            ):
                mac_checked_all = False
                errors.append(f"line {line_no}: MAC verification failed")
        else:
            mac_checked_all = False
            if require_mac:
                errors.append(f"line {line_no}: missing required MAC")

        expected_prev = entry_hash

    if count == 0:
        mac_checked_all = False

    return LedgerVerification(
        valid=len(errors) == 0,
        entries=count,
        head_hash=expected_prev,
        mac_verified=(len(errors) == 0 and saw_any_mac and mac_checked_all and mac_key is not None),
        errors=tuple(errors),
    )
