"""Approved tool manifests, boundary policies, and argument scope validation."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .canonical import (
    BoundaryInputError,
    fingerprint_tool,
    load_json_object,
    sha256_canonical,
)

DEFAULT_APPROVAL_EFFECTS = ("write", "delete", "execute", "admin", "network")
VALID_APPROVAL_MODES = {"none", "required", "deny"}
VALID_ARG_TYPES = {"string", "integer", "number", "boolean", "array", "object"}
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class ApprovedManifest:
    """Immutable view of an approved MCP tool manifest."""

    version: int
    raw: dict[str, Any]
    tools: dict[str, dict[str, Any]]
    fingerprints: dict[str, str]
    digest: str

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> ApprovedManifest:
        if not isinstance(document, dict):
            raise BoundaryInputError("Approved manifest must be a JSON object")
        version = document.get("version", 1)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise BoundaryInputError("Approved manifest 'version' must be a positive integer")
        raw_tools = document.get("tools")
        if not isinstance(raw_tools, list):
            raise BoundaryInputError("Approved manifest must contain a 'tools' list")
        tools: dict[str, dict[str, Any]] = {}
        fingerprints: dict[str, str] = {}
        for item in raw_tools:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                raise BoundaryInputError("Every approved tool must be an object with a non-empty string 'name'")
            name = item["name"]
            if name in tools:
                raise BoundaryInputError(f"Duplicate approved tool name: {name}")
            if "inputSchema" in item and not isinstance(item["inputSchema"], dict):
                raise BoundaryInputError(f"Tool '{name}' inputSchema must be an object")
            tools[name] = item
            fingerprints[name] = fingerprint_tool(item)
        return cls(
            version=version,
            raw=document,
            tools=tools,
            fingerprints=fingerprints,
            digest=sha256_canonical(document),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> ApprovedManifest:
        return cls.from_dict(load_json_object(path))


@dataclass(frozen=True)
class ArgumentRule:
    """Scope constraint for a single tool argument."""

    expected_type: str | None = None
    enum: tuple[Any, ...] | None = None
    allowed_prefixes: tuple[str, ...] = ()
    forbid_path_traversal: bool = False
    regex: str | None = None
    min_length: int | None = None
    max_length: int | None = None
    minimum: int | float | None = None
    maximum: int | float | None = None

    @classmethod
    def from_dict(cls, name: str, raw: dict[str, Any]) -> ArgumentRule:
        if not isinstance(raw, dict):
            raise BoundaryInputError(f"Argument rule for '{name}' must be an object")
        expected_type = raw.get("type")
        if expected_type is not None and expected_type not in VALID_ARG_TYPES:
            raise BoundaryInputError(f"Argument '{name}' has unsupported type {expected_type!r}")
        enum_raw = raw.get("enum")
        if enum_raw is not None and not isinstance(enum_raw, list):
            raise BoundaryInputError(f"Argument '{name}' enum must be a list")
        prefixes_raw = raw.get("allowed_prefixes", [])
        if not isinstance(prefixes_raw, list) or not all(isinstance(p, str) for p in prefixes_raw):
            raise BoundaryInputError(f"Argument '{name}' allowed_prefixes must be a list of strings")
        forbid_traversal = raw.get("forbid_path_traversal", False)
        if not isinstance(forbid_traversal, bool):
            raise BoundaryInputError(f"Argument '{name}' forbid_path_traversal must be boolean")
        regex = raw.get("regex")
        if regex is not None:
            if not isinstance(regex, str):
                raise BoundaryInputError(f"Argument '{name}' regex must be a string")
            try:
                re.compile(regex)
            except re.error as exc:
                raise BoundaryInputError(f"Argument '{name}' invalid regex: {exc}") from exc
        for bound_name in ("min_length", "max_length"):
            val = raw.get(bound_name)
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 0):
                raise BoundaryInputError(f"Argument '{name}' {bound_name} must be a non-negative integer")
        for bound_name in ("minimum", "maximum"):
            val = raw.get(bound_name)
            if val is not None and (isinstance(val, bool) or not isinstance(val, (int, float))):
                raise BoundaryInputError(f"Argument '{name}' {bound_name} must be a number")
        return cls(
            expected_type=expected_type,
            enum=tuple(enum_raw) if enum_raw is not None else None,
            allowed_prefixes=tuple(prefixes_raw),
            forbid_path_traversal=forbid_traversal,
            regex=regex,
            min_length=raw.get("min_length"),
            max_length=raw.get("max_length"),
            minimum=raw.get("minimum"),
            maximum=raw.get("maximum"),
        )


@dataclass(frozen=True)
class ToolPolicy:
    """Per-tool boundary policy configuration."""

    operation: str | None = None
    effects: tuple[str, ...] | None = None
    approval: str | None = None
    deny_unknown_keys: bool = True
    argument_rules: dict[str, ArgumentRule] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, tool_name: str, raw: dict[str, Any]) -> ToolPolicy:
        if not isinstance(raw, dict):
            raise BoundaryInputError(f"Policy for tool '{tool_name}' must be an object")
        operation = raw.get("operation")
        if operation is not None and not isinstance(operation, str):
            raise BoundaryInputError(f"Tool '{tool_name}' operation must be a string")
        effects_raw = raw.get("effects")
        effects: tuple[str, ...] | None = None
        if effects_raw is not None:
            if not isinstance(effects_raw, list) or not all(isinstance(e, str) for e in effects_raw):
                raise BoundaryInputError(f"Tool '{tool_name}' effects must be a list of strings")
            effects = tuple(effects_raw)
        approval = raw.get("approval")
        if approval is not None and approval not in VALID_APPROVAL_MODES:
            raise BoundaryInputError(f"Tool '{tool_name}' approval must be one of {sorted(VALID_APPROVAL_MODES)}")
        args_cfg = raw.get("arguments", {})
        if not isinstance(args_cfg, dict):
            raise BoundaryInputError(f"Tool '{tool_name}' arguments must be an object")
        deny_unknown = args_cfg.get("deny_unknown_keys", True)
        if not isinstance(deny_unknown, bool):
            raise BoundaryInputError(f"Tool '{tool_name}' deny_unknown_keys must be boolean")
        raw_rules = args_cfg.get("rules", {})
        if not isinstance(raw_rules, dict):
            raise BoundaryInputError(f"Tool '{tool_name}' arguments.rules must be an object")
        parsed_rules = {
            arg_name: ArgumentRule.from_dict(arg_name, rule_doc)
            for arg_name, rule_doc in raw_rules.items()
        }
        return cls(
            operation=operation,
            effects=effects,
            approval=approval,
            deny_unknown_keys=deny_unknown,
            argument_rules=parsed_rules,
        )


@dataclass(frozen=True)
class BoundaryPolicy:
    """Complete fail-closed runtime policy for BoundaryGate."""

    version: int
    subject: str
    fail_on_list_changed: bool
    block_added_tools: bool
    block_modified_tools: bool
    require_approval_for_effects: frozenset[str]
    default_approval_ttl_seconds: int
    max_calls_per_session: int
    blocked_tools: frozenset[str]
    tools: dict[str, ToolPolicy]
    raw: dict[str, Any]
    digest: str

    @classmethod
    def default(cls, subject: str = "workload://local/agent") -> BoundaryPolicy:
        doc: dict[str, Any] = {
            "version": 1,
            "subject": subject,
            "defaults": {
                "fail_on_list_changed": False,
                "block_added_tools": True,
                "block_modified_tools": True,
                "require_approval_for_effects": list(DEFAULT_APPROVAL_EFFECTS),
                "default_approval_ttl_seconds": 300,
                "max_calls_per_session": 100,
            },
            "blocked_tools": [],
            "tools": {},
        }
        return cls.from_dict(doc)

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> BoundaryPolicy:
        if not isinstance(document, dict):
            raise BoundaryInputError("Policy must be a JSON object")
        version = document.get("version", 1)
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise BoundaryInputError("Policy 'version' must be a positive integer")
        subject = document.get("subject", "workload://local/agent")
        if not isinstance(subject, str) or not subject.strip():
            raise BoundaryInputError("Policy 'subject' must be a non-empty string")
        defaults = document.get("defaults", {})
        if not isinstance(defaults, dict):
            raise BoundaryInputError("Policy 'defaults' must be an object")

        def _bool(key: str, fallback: bool) -> bool:
            val = defaults.get(key, fallback)
            if not isinstance(val, bool):
                raise BoundaryInputError(f"Policy defaults.{key} must be boolean")
            return val

        def _pos_int(key: str, fallback: int) -> int:
            val = defaults.get(key, fallback)
            if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                raise BoundaryInputError(f"Policy defaults.{key} must be a positive integer")
            return val

        req_effects_raw = defaults.get("require_approval_for_effects", list(DEFAULT_APPROVAL_EFFECTS))
        if not isinstance(req_effects_raw, list) or not all(isinstance(e, str) for e in req_effects_raw):
            raise BoundaryInputError("Policy defaults.require_approval_for_effects must be a list of strings")

        blocked_raw = document.get("blocked_tools", [])
        if not isinstance(blocked_raw, list) or not all(isinstance(t, str) for t in blocked_raw):
            raise BoundaryInputError("Policy 'blocked_tools' must be a list of strings")

        tools_raw = document.get("tools", {})
        if not isinstance(tools_raw, dict):
            raise BoundaryInputError("Policy 'tools' must be an object")
        parsed_tools = {
            name: ToolPolicy.from_dict(name, cfg) for name, cfg in tools_raw.items()
        }

        return cls(
            version=version,
            subject=subject,
            fail_on_list_changed=_bool("fail_on_list_changed", False),
            block_added_tools=_bool("block_added_tools", True),
            block_modified_tools=_bool("block_modified_tools", True),
            require_approval_for_effects=frozenset(req_effects_raw),
            default_approval_ttl_seconds=_pos_int("default_approval_ttl_seconds", 300),
            max_calls_per_session=_pos_int("max_calls_per_session", 100),
            blocked_tools=frozenset(blocked_raw),
            tools=parsed_tools,
            raw=document,
            digest=sha256_canonical(document),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> BoundaryPolicy:
        return cls.from_dict(load_json_object(path))

    def declared_effects_for(self, tool_name: str, approved_tool: dict[str, Any] | None) -> tuple[str, ...]:
        """Determine effective declared effects using operator policy first, then approved manifest.

        Upstream MCP ``annotations.readOnlyHint`` is intentionally ignored.
        """
        tool_policy = self.tools.get(tool_name)
        if tool_policy is not None and tool_policy.effects is not None:
            return tool_policy.effects
        if approved_tool is not None and isinstance(approved_tool.get("declaredEffects"), list):
            effects = approved_tool["declaredEffects"]
            if all(isinstance(e, str) for e in effects):
                return tuple(effects)
        return ()

    def approval_mode_for(self, tool_name: str, approved_tool: dict[str, Any] | None) -> str:
        """Return ``'deny'``, ``'required'``, or ``'none'`` (fail-closed by default)."""
        if tool_name in self.blocked_tools:
            return "deny"
        tool_policy = self.tools.get(tool_name)
        if tool_policy is not None and tool_policy.approval is not None:
            return tool_policy.approval
        effects = self.declared_effects_for(tool_name, approved_tool)
        if not effects:
            # Fail closed when neither policy nor approved manifest declares effects.
            return "required"
        if any(effect in self.require_approval_for_effects for effect in effects):
            return "required"
        return "none"


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _exact_in_enum(value: Any, enum_values: tuple[Any, ...]) -> bool:
    for candidate in enum_values:
        if type(value) is type(candidate) and value == candidate:
            return True
    return False


def _has_path_traversal(raw_path: str) -> bool:
    if "\x00" in raw_path:
        return True
    decoded = unquote(raw_path)
    for candidate in (raw_path, decoded):
        if "\x00" in candidate:
            return True
        if candidate.startswith(("/", "\\")) or DRIVE_PREFIX_RE.match(candidate):
            return True
        normalized = candidate.replace("\\", "/")
        segments = normalized.split("/")
        if any(seg == ".." for seg in segments):
            return True
        collapsed = posixpath.normpath(normalized)
        if collapsed == ".." or collapsed.startswith("../") or collapsed.startswith("/"):
            return True
    return False


def validate_tool_arguments(
    tool_name: str,
    arguments: dict[str, Any],
    approved_tool: dict[str, Any],
    policy: BoundaryPolicy,
) -> list[str]:
    """Validate *arguments* against approved inputSchema and operator scope rules.

    Returns a list of human-readable violation strings (empty when valid).
    """
    violations: list[str] = []
    if not isinstance(arguments, dict):
        return ["Arguments must be a JSON object"]

    schema = approved_tool.get("inputSchema")
    schema_props: dict[str, Any] = {}
    required_keys: list[str] = []
    schema_additional = True
    if isinstance(schema, dict):
        if isinstance(schema.get("properties"), dict):
            schema_props = schema["properties"]
        if isinstance(schema.get("required"), list):
            required_keys = [k for k in schema["required"] if isinstance(k, str)]
        if isinstance(schema.get("additionalProperties"), bool):
            schema_additional = schema["additionalProperties"]

    tool_policy = policy.tools.get(tool_name)
    deny_unknown = tool_policy.deny_unknown_keys if tool_policy is not None else (not schema_additional)
    allowed_keys = set(schema_props.keys())
    if tool_policy is not None:
        allowed_keys |= set(tool_policy.argument_rules.keys())

    for req_key in required_keys:
        if req_key not in arguments:
            violations.append(f"Missing required argument '{req_key}'")

    if deny_unknown and allowed_keys:
        for key in sorted(arguments.keys()):
            if key not in allowed_keys:
                violations.append(f"Unexpected argument '{key}' is not allowed")
    elif not schema_additional and not allowed_keys and arguments:
        violations.append("Tool accepts no arguments")

    for key, prop_schema in schema_props.items():
        if key not in arguments or not isinstance(prop_schema, dict):
            continue
        prop_type = prop_schema.get("type")
        if isinstance(prop_type, str) and prop_type in VALID_ARG_TYPES:
            if not _matches_type(arguments[key], prop_type):
                violations.append(f"Argument '{key}' must match schema type '{prop_type}'")
        prop_enum = prop_schema.get("enum")
        if isinstance(prop_enum, list) and not _exact_in_enum(arguments[key], tuple(prop_enum)):
            violations.append(f"Argument '{key}' is not in schema enum")

    if tool_policy is None:
        return violations

    for key, rule in tool_policy.argument_rules.items():
        if key not in arguments:
            continue
        value = arguments[key]
        if rule.expected_type is not None and not _matches_type(value, rule.expected_type):
            violations.append(f"Argument '{key}' must have type '{rule.expected_type}'")
            continue
        if rule.enum is not None and not _exact_in_enum(value, rule.enum):
            violations.append(f"Argument '{key}' is outside allowed enum values")
        if isinstance(value, str):
            if rule.forbid_path_traversal and _has_path_traversal(value):
                violations.append(f"Argument '{key}' contains forbidden path traversal or absolute path")
            if rule.allowed_prefixes:
                normalized = value.replace("\\", "/")
                if not any(normalized.startswith(prefix) for prefix in rule.allowed_prefixes):
                    violations.append(f"Argument '{key}' is outside allowed prefixes")
            if rule.regex is not None and re.fullmatch(rule.regex, value) is None:
                violations.append(f"Argument '{key}' does not match allowed pattern")
            if rule.min_length is not None and len(value) < rule.min_length:
                violations.append(f"Argument '{key}' is shorter than minimum length {rule.min_length}")
            if rule.max_length is not None and len(value) > rule.max_length:
                violations.append(f"Argument '{key}' exceeds maximum length {rule.max_length}")
        elif isinstance(value, list):
            if rule.min_length is not None and len(value) < rule.min_length:
                violations.append(f"Argument '{key}' has fewer than {rule.min_length} items")
            if rule.max_length is not None and len(value) > rule.max_length:
                violations.append(f"Argument '{key}' exceeds maximum {rule.max_length} items")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if rule.minimum is not None and value < rule.minimum:
                violations.append(f"Argument '{key}' is below minimum {rule.minimum}")
            if rule.maximum is not None and value > rule.maximum:
                violations.append(f"Argument '{key}' exceeds maximum {rule.maximum}")

    return violations
