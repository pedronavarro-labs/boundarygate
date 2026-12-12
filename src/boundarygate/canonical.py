"""Canonical JSON serialization, SHA-256 digests, and defensive JSON loading.

Tool fingerprinting is byte-for-byte compatible with agent-assurance-lab's
``fingerprint_tool`` so manifests and snapshots interoperate directly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

MAX_JSON_BYTES = 2_000_000


class BoundaryInputError(ValueError):
    """Raised when an input document violates structural or safety limits."""


def canonical_json(value: Any) -> str:
    """Serialize *value* deterministically using canonical JSON."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_bytes(value: Any) -> bytes:
    """Serialize *value* deterministically as UTF-8 bytes."""
    return canonical_json(value).encode("utf-8")


def sha256_canonical(value: Any) -> str:
    """Return the lowercase hex SHA-256 digest of *value*'s canonical JSON."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def hmac_sha256_canonical(key: bytes, value: Any) -> str:
    """Return the lowercase hex HMAC-SHA256 of *value*'s canonical JSON."""
    if not key:
        raise ValueError("HMAC key must be non-empty")
    return hmac.new(key, canonical_bytes(value), hashlib.sha256).hexdigest()


def fingerprint_tool(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 fingerprint for an MCP tool definition.

    Matches ``agent_assurance.compare.fingerprint_tool``: hashes ``name``,
    ``description``, and ``inputSchema``.
    """
    material = {
        "name": tool.get("name"),
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
    }
    return sha256_canonical(material)


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BoundaryInputError(f"Duplicate JSON key is not allowed: {key!r}")
        result[key] = value
    return result


def loads_strict_json(raw: str | bytes, *, max_bytes: int = MAX_JSON_BYTES) -> Any:
    """Parse JSON while rejecting duplicate keys and oversized payloads."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(raw_bytes) > max_bytes:
        raise BoundaryInputError(f"JSON input exceeds {max_bytes} bytes")
    try:
        return json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_unique_object_pairs)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise BoundaryInputError("Invalid JSON document") from exc


def load_json_object(path: str | Path, *, max_bytes: int = MAX_JSON_BYTES) -> dict[str, Any]:
    """Load a JSON object file defensively."""
    file_path = Path(path)
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise BoundaryInputError(f"Could not read {file_path}: {exc}") from exc
    data = loads_strict_json(raw, max_bytes=max_bytes)
    if not isinstance(data, dict):
        raise BoundaryInputError(f"{file_path} must contain a JSON object")
    return data
