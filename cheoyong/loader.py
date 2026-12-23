"""Strict YAML/JSON policy loading."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any

import yaml

from .audit import AuditLog
from .policies import (
    FileWindowStore,
    arg_rules,
    rate_limit,
    sensitive,
    when_tainted,
    tool_allowlist,
    tool_denylist,
)
from .types import Effect, Policy, PolicyError, match_arg_key, normalize_name


_TOP_KEYS = {"version", "default", "audit", "tools", "cases", "taint"}
_TOOL_KEYS = {"allow", "args", "rate_limit", "sensitive", "when_tainted"}
_ARG_KEYS = {
    "required",
    "type",
    "max_len",
    "enum",
    "matches",
    "denies",
    "allow_hosts",
    "schemes",
    "on_violation",
    "within",
    "outside",
}
_RATE_KEYS = {"max", "per_seconds", "key"}
_AUDIT_KEYS = {"path", "redact"}
_TYPES = {"str", "int", "float", "bool", "list", "dict"}


def _error(path: str, message: str) -> PolicyError:
    return PolicyError(f"{path}: {message}")


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _error(path, "must be a mapping")
    return value


def _reject_unknown(value: dict[str, Any], allowed: set[str], path: str) -> None:
    for key in value:
        if not isinstance(key, str) or key not in allowed:
            child = f"{path}.{key}" if path else str(key)
            raise _error(child, "unknown key")


def _validate_constraint(value: Any, path: str) -> dict[str, Any]:
    constraint = _mapping(value, path)
    _reject_unknown(constraint, _ARG_KEYS, path)
    if "type" in constraint and (
        not isinstance(constraint["type"], str) or constraint["type"] not in _TYPES
    ):
        raise _error(f"{path}.type", f"unsupported type {constraint['type']!r}")
    for key in ("matches", "denies"):
        if key in constraint:
            pattern = constraint[key]
            if not isinstance(pattern, str):
                raise _error(f"{path}.{key}", "must be a string")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise _error(f"{path}.{key}", f"invalid regex: {exc}") from exc
    if "allow_hosts" in constraint and (
        not isinstance(constraint["allow_hosts"], list)
        or any(
            not isinstance(host, str) or not host
            for host in constraint["allow_hosts"]
        )
    ):
        raise _error(f"{path}.allow_hosts", "must be a list of non-empty strings")
    if "schemes" in constraint and (
        "allow_hosts" not in constraint
        or not isinstance(constraint["schemes"], list)
        or not constraint["schemes"]
        or any(
            not isinstance(scheme, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*", scheme)
            for scheme in constraint["schemes"]
        )
    ):
        raise _error(f"{path}.schemes", "requires allow_hosts and a non-empty list of URL schemes")
    for key in ("within", "outside"):
        if key in constraint and (
            not isinstance(constraint[key], list)
            or not constraint[key]
            or any(
                not isinstance(root, str)
                or not (
                    os.path.isabs(os.path.expanduser(root))
                    or root == "$cwd"
                    or root.startswith("$cwd/")
                )
                for root in constraint[key]
            )
        ):
            raise _error(f"{path}.{key}", "must be a non-empty list of absolute paths or $cwd roots")
    if "enum" in constraint and not isinstance(constraint["enum"], list):
        raise _error(f"{path}.enum", "must be a list")
    if "required" in constraint and not isinstance(constraint["required"], bool):
        raise _error(f"{path}.required", "must be a boolean")
    if "max_len" in constraint and (
        type(constraint["max_len"]) is not int or constraint["max_len"] < 0
    ):
        raise _error(f"{path}.max_len", "must be a non-negative integer")
    if constraint.get("on_violation") not in (None, "deny", "redact"):
        raise _error(f"{path}.on_violation", "must be 'deny' or 'redact'")
    return constraint


def _validate_args(value: Any, path: str) -> dict[str, dict[str, Any]]:
    args = _mapping(value, path)
    validated = {}
    normalized = set()
    for name, constraint in args.items():
        if not isinstance(name, str):
            raise _error(f"{path}.{name}", "argument name must be a string")
        key = match_arg_key(name)
        if key in normalized or (key == "*" and name != "*"):
            raise _error(f"{path}.{name}", "ambiguous argument name")
        normalized.add(key)
        validated[name] = _validate_constraint(constraint, f"{path}.{name}")
    return validated


def _validate_rate(value: Any, path: str) -> dict[str, Any]:
    rate = _mapping(value, path)
    _reject_unknown(rate, _RATE_KEYS, path)
    if type(rate.get("max")) is not int or rate["max"] <= 0:
        raise _error(f"{path}.max", "must be a positive integer")
    per_seconds = rate.get("per_seconds")
    if (
        isinstance(per_seconds, bool)
        or not isinstance(per_seconds, (int, float))
        or per_seconds <= 0
        or (isinstance(per_seconds, float) and not math.isfinite(per_seconds))
    ):
        raise _error(f"{path}.per_seconds", "must be a positive number")
    key = rate.get("key", [])
    if not isinstance(key, list) or any(not isinstance(item, str) for item in key):
        raise _error(f"{path}.key", "must be a list of strings")
    return rate


def _validate_taint(data: dict[str, Any]) -> list[str]:
    if "taint" not in data:
        return []
    block = _mapping(data["taint"], "taint")
    _reject_unknown(block, {"sources"}, "taint")
    sources = block.get("sources")
    if not isinstance(sources, list) or not sources or any(
        not isinstance(name, str) or not name.strip() or normalize_name(name) == "*" for name in sources
    ):
        raise _error("taint.sources", "must be a non-empty list of tool names or patterns excluding bare *")
    return sources


def taint_sources(path: str | Path) -> frozenset[str]:
    """Normalized tool names and patterns whose use taints the session."""
    return frozenset(normalize_name(name) for name in _validate_taint(_load(Path(path))))


def _validate_audit(value: Any) -> dict[str, Any]:
    audit = _mapping(value, "audit")
    _reject_unknown(audit, _AUDIT_KEYS, "audit")
    if "path" in audit and not isinstance(audit["path"], str):
        raise _error("audit.path", "must be a string")
    redact = audit.get("redact", [])
    if not isinstance(redact, list) or any(not isinstance(item, str) for item in redact):
        raise _error("audit.redact", "must be a list of strings")
    return audit


def load_cases(path: str | Path) -> list[dict[str, Any]]:
    """Return the validated policy cases."""
    raw = _load(Path(path)).get("cases", [])
    if not isinstance(raw, list):
        raise _error("cases", "must be a list")
    cases = []
    for i, case in enumerate(raw):
        where = f"cases[{i}]"
        case = _mapping(case, where)
        _reject_unknown(case, {"tool", "args", "expect", "context"}, where)
        if not isinstance(case.get("tool"), str):
            raise _error(f"{where}.tool", "must be a string")
        if not isinstance(case.get("args", {}), dict):
            raise _error(f"{where}.args", "must be a mapping")
        if case.get("expect") not in {"allow", "deny", "escalate"}:
            raise _error(f"{where}.expect", "must be allow, deny or escalate")
        context = _mapping(case.get("context", {}), f"{where}.context")
        _reject_unknown(context, {"tainted", "session_id"}, f"{where}.context")
        if "tainted" in context and not isinstance(context["tainted"], bool):
            raise _error(f"{where}.context.tainted", "must be a boolean")
        if "session_id" in context and (
            not isinstance(context["session_id"], str) or not context["session_id"].strip()
        ):
            raise _error(f"{where}.context.session_id", "must be a non-empty string")
        cases.append({
            "tool": case["tool"], "args": case.get("args", {}),
            "expect": case["expect"], "context": context,
        })
    return cases


def _unique_pairs(pairs: list[tuple[Any, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if not isinstance(key, str):
            raise _error("$", "mapping keys must be strings")
        if key in result:
            raise _error("$", f"duplicate mapping key {key!r}")
        result[key] = value
    return result


class _UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        return _unique_pairs(self.construct_pairs(node, deep=deep))


def _load(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            data = (
                json.load(file, object_pairs_hook=_unique_pairs)
                if path.suffix.casefold() == ".json"
                else yaml.load(file, Loader=_UniqueLoader)
            )
    except (OSError, UnicodeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise _error("$", f"cannot load policy: {exc}") from exc
    return _mapping(data, "$")


def _named(policy: Policy, name: str) -> Policy:
    setattr(policy, "_cheoyong_name", name)
    return policy


def load_policy_file(
    path: str | Path, state_dir: str | Path | None = None,
    *, audit_fallback: str | Path | None = None, audit_enabled: bool = True,
    clock: Callable[[], float] | None = None,
) -> tuple[list[Policy], Effect, AuditLog | None]:
    """Load and fully validate a policy file before returning any policies.

    With `state_dir`, rate-limit windows persist in a file there and are shared
    by processes using the same policy path and rate settings.
    """
    policies, default, audit, _ = _load_policy(
        path, state_dir, audit_fallback=audit_fallback, audit_enabled=audit_enabled, clock=clock
    )
    return policies, default, audit


def _load_policy(
    path: str | Path, state_dir: str | Path | None = None,
    *, audit_fallback: str | Path | None = None, audit_enabled: bool = True,
    clock: Callable[[], float] | None = None,
) -> tuple[list[Policy], Effect, AuditLog | None, frozenset[str]]:
    data = _load(Path(path))
    _reject_unknown(data, _TOP_KEYS, "")
    if data.get("version") != 1 or type(data.get("version")) is not int:
        raise _error("version", "must be 1")
    if "default" not in data:
        raise _error("default", "is required")
    if not isinstance(data["default"], str) or data["default"] not in {
        "allow",
        "deny",
    }:
        raise _error("default", "must be 'deny' or 'allow'")

    tools = _mapping(data.get("tools", {}), "tools")
    validated: dict[str, dict[str, Any]] = {}
    normalized = set()
    for name, raw_block in tools.items():
        if not isinstance(name, str):
            raise _error(f"tools.{name}", "tool name must be a string")
        key = normalize_name(name)
        if key in normalized or (key == "*" and name != "*"):
            raise _error(f"tools.{name}", "ambiguous tool name")
        normalized.add(key)
        block = _mapping(raw_block, f"tools.{name}")
        if name == "*":
            _reject_unknown(block, {"args"}, "tools.*")
        _reject_unknown(block, _TOOL_KEYS, f"tools.{name}")
        if "allow" in block and not isinstance(block["allow"], bool):
            raise _error(f"tools.{name}.allow", "must be a boolean")
        if "sensitive" in block and not isinstance(block["sensitive"], bool):
            raise _error(f"tools.{name}.sensitive", "must be a boolean")
        if "when_tainted" in block:
            if block["when_tainted"] not in ("deny", "ask"):
                raise _error(f"tools.{name}.when_tainted", "must be 'deny' or 'ask'")
            if not key.strip():
                raise _error(f"tools.{name}", "taint tool name must be non-empty")
            if any(char in key for char in "*?["):
                _reject_unknown(block, {"when_tainted"}, f"tools.{name}")
        item = dict(block)
        if "args" in block:
            item["args"] = _validate_args(block["args"], f"tools.{name}.args")
        if "rate_limit" in block:
            item["rate_limit"] = _validate_rate(
                block["rate_limit"], f"tools.{name}.rate_limit"
            )
        validated[name] = item

    taint = _validate_taint(data)
    if not taint and any("when_tainted" in block for block in validated.values()):
        raise _error("taint.sources", "required when a tool sets when_tainted")
    audit_config = _validate_audit(data["audit"]) if "audit" in data else None
    policies: list[Policy] = []
    all_args = {name: block["args"] for name, block in validated.items() if "args" in block}
    global_args = validated.get("*", {}).get("args")
    if global_args:
        policies.append(_named(arg_rules({"*": global_args}, path_rules=all_args), "arg_rules:*"))

    allowed = [
        name
        for name, block in validated.items()
        if name != "*" and block.get("allow") is True
    ]
    denied = [
        name
        for name, block in validated.items()
        if name != "*" and block.get("allow") is False
    ]
    if allowed:
        policies.append(
            _named(tool_allowlist(allowed), f"tool_allowlist:{','.join(allowed)}")
        )
    if denied:
        policies.append(
            _named(tool_denylist(denied), f"tool_denylist:{','.join(denied)}")
        )

    specific_args = {
        name: block["args"]
        for name, block in validated.items()
        if name != "*" and "args" in block
    }
    if specific_args:
        policies.append(
            _named(arg_rules(specific_args, path_rules=all_args), f"arg_rules:{','.join(specific_args)}")
        )

    store = FileWindowStore(state_dir) if state_dir is not None else None
    for name, block in validated.items():
        if name == "*" or "rate_limit" not in block:
            continue
        rate = block["rate_limit"]
        policies.append(
            _named(
                rate_limit(
                    name,
                    rate["max"],
                    rate["per_seconds"],
                    rate.get("key", []),
                    store=store,
                    clock=clock,
                    namespace=str(Path(path).resolve()),
                ),
                f"rate_limit:{name}",
            )
        )
    sensitive_tools = [
        name
        for name, block in validated.items()
        if name != "*" and block.get("sensitive") is True
    ]
    if sensitive_tools:
        policies.append(
            _named(sensitive(sensitive_tools), f"sensitive:{','.join(sensitive_tools)}")
        )

    for name, block in validated.items():
        if "when_tainted" in block:
            policies.append(
                _named(when_tainted(name, Effect.DENY if block["when_tainted"] == "deny" else Effect.ESCALATE),
                       f"when_tainted:{name}")
            )

    if audit_config is not None and "path" in audit_config:
        audit_config = {**audit_config, "path": Path(path).absolute().parent / audit_config["path"]}
    if audit_fallback is not None and "path" not in (audit_config or {}):
        audit_config = {**(audit_config or {}), "path": audit_fallback}
    try:
        audit = AuditLog(**audit_config) if audit_enabled and audit_config is not None else None
    except OSError as exc:
        raise _error("audit.path", f"cannot open audit log: {exc}") from exc
    return policies, Effect(data["default"]), audit, frozenset(map(normalize_name, taint))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate", metavar="PATH", required=True)
    args = parser.parse_args(argv)
    try:
        policies, _, _ = load_policy_file(args.validate)
    except PolicyError as exc:
        print(exc, file=sys.stderr)
        return 1
    for policy in policies:
        print(getattr(policy, "_cheoyong_name"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
