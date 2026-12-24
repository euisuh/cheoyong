from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from fnmatch import fnmatchcase
import json
import math
import os
from pathlib import Path
import re
import tempfile
from threading import Lock
import time
from typing import IO, Any
import unicodedata
from urllib.parse import urlsplit

import idna

from .types import Decision, Effect, Policy, ToolCall, match_arg_key, normalize_name


def tool_allowlist(names: Iterable[str]) -> Policy:
    allowed = frozenset(names)
    normalized = frozenset(map(normalize_name, allowed))

    def policy(call: ToolCall) -> Decision | None:
        if "*" in allowed or call.tool in allowed:
            return Decision(
                Effect.ALLOW,
                f"tool {call.tool!r} is allowlisted",
                "tool_allowlist",
                call.args,
            )
        if call.norm_tool in normalized:
            # Reject aliases before a later sensitivity rule can authorize them.
            return Decision(Effect.DENY, "tool name must match the allowlist exactly", "tool_allowlist", call.args)
        return None

    return policy


def tool_denylist(names: Iterable[str]) -> Policy:
    denied = frozenset(normalize_name(name) if name != "*" else name for name in names)

    def policy(call: ToolCall) -> Decision | None:
        if "*" in denied or call.norm_tool in denied:
            return Decision(
                Effect.DENY,
                f"tool {call.tool!r} is denylisted",
                "tool_denylist",
                call.args,
            )
        return None

    return policy


def sensitive(tools: Iterable[str]) -> Policy:
    sensitive_tools = frozenset(map(normalize_name, tools))

    def policy(call: ToolCall) -> Decision | None:
        if "*" in sensitive_tools or call.norm_tool in sensitive_tools:
            return Decision(
                Effect.ESCALATE,
                f"tool {call.tool!r} requires approval",
                f"sensitive:{call.norm_tool}",
                call.args,
            )
        return None

    return policy


def is_taint_source(tool: str, sources: Iterable[str]) -> bool:
    name = normalize_name(tool)
    return any(fnmatchcase(name, pattern) for pattern in sources)


def when_tainted(tool: str, effect: Effect) -> Policy:
    """Deny or escalate `tool` once the call context says the session is tainted."""
    norm_tool = normalize_name(tool)

    def policy(call: ToolCall) -> Decision | None:
        if fnmatchcase(call.norm_tool, norm_tool) and call.context.get("tainted") is True:
            return Decision(
                effect,
                f"tool {call.tool!r} not allowed after untrusted content was read",
                f"when_tainted:{norm_tool}",
                call.args,
            )
        return None

    return policy


class TaintStore:
    """Per-session taint flags in `taint.json`, shared across hook processes."""

    def __init__(
        self, directory: str | Path, *, ttl: float = 30 * 86400, clock: Callable[[], float] = time.time
    ) -> None:
        self.path = Path(directory) / "taint.json"
        self.ttl = ttl  # entries older than this are pruned when a session is marked
        self.clock = clock

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        # Values are first-marked timestamps; legacy files hold `true`.
        if not isinstance(data, dict) or any(
            type(flag) not in (bool, int, float) or (type(flag) is not bool and not math.isfinite(flag))
            for flag in data.values()
        ):
            raise ValueError(f"{self.path}: malformed taint state")
        return data

    def _live(self, data: dict[str, Any], now: float) -> dict[str, Any]:
        # Legacy `true` entries carry no age: restamp them so they expire too.
        live = {k: (now if v is True else v) for k, v in data.items() if v is not False}
        return {k: v for k, v in live.items() if now - v <= self.ttl}

    def is_tainted(self, session: str) -> bool:
        stamp = self._read().get(session, False)  # reads never see partial writes: writes rename
        if stamp is False:
            return False
        # Prune by last-seen: an active or resumed session keeps its taint alive.
        if stamp is not True and self.clock() - stamp > self.ttl / 2:
            try:
                self.mark(session, refresh=True)
            except OSError:
                pass  # still tainted; a failed refresh must not clear it
        return True

    def mark(self, session: str, *, refresh: bool = False) -> None:
        try:
            import fcntl
        except ImportError as exc:
            raise OSError("session taint requires POSIX flock") from exc

        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(self.path.with_suffix(".lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._read()
            now = self.clock()
            live = self._live(data, now)
            if live == data and session in live and not refresh:
                return
            if refresh or session not in live:
                live[session] = now
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".taint-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    json.dump(live, file)
                os.replace(tmp, self.path)
            finally:
                Path(tmp).unlink(missing_ok=True)


def _has_dotdot(item: str) -> bool:
    # Only a whole `..` path segment traverses; `v1..v2.diff` is a plain name.
    return ".." in item.replace("\\", "/").split("/")


def _reject_constant(name: str) -> float:
    raise ValueError(f"non-finite number {name} in rate-limit state")


class FileWindowStore:
    """Rate-limit windows shared across processes through a flock'd JSON file.

    Used as the engine's commit lock: entering takes an exclusive flock on
    `rate_limit.lock` and loads `rate_limit.json`; a clean exit writes a temp
    file and renames it over the JSON, so a failed write keeps the old state.
    Lock, read, parse, or write errors raise, and the engine turns them into a
    DENY.
    """

    def __init__(self, directory: str | Path) -> None:
        self.path = Path(directory) / "rate_limit.json"
        self.data: dict[str, dict[str, list[float]]] = {}
        self._lock = Lock()
        self._lock_file: IO[str] | None = None

    def __enter__(self) -> "FileWindowStore":
        try:
            import fcntl
        except ImportError as exc:
            raise OSError("persistent rate limits require POSIX flock") from exc
        self._lock.acquire()
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._lock_file = open(self.path.with_suffix(".lock"), "a")  # noqa: SIM115
            fcntl.flock(self._lock_file, fcntl.LOCK_EX)
            try:
                text = self.path.read_text(encoding="utf-8")
            except FileNotFoundError:
                text = "{}"
            data = json.loads(text, parse_constant=_reject_constant)
            if not isinstance(data, dict) or any(
                not isinstance(table, dict)
                or any(
                    not isinstance(window, list)
                    or any(type(ts) not in (int, float) or not math.isfinite(ts) for ts in window)
                    for window in table.values()
                )
                for table in data.values()
            ):
                raise ValueError(f"{self.path}: malformed rate-limit state")
            self.data = data
        except BaseException:
            self._close()
            raise
        return self

    def __exit__(self, exc_type, *_: object) -> None:
        try:
            if exc_type is None:
                fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".rate_limit-")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as file:
                        json.dump(self.data, file)
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(tmp, self.path)
                finally:
                    Path(tmp).unlink(missing_ok=True)
        finally:
            self._close()

    def _close(self) -> None:
        if self._lock_file is not None:
            self._lock_file.close()  # also releases the flock
            self._lock_file = None
        self._lock.release()


def rate_limit(
    tool: str,
    max_calls: int,
    per_seconds: float,
    key: Sequence[str] = (),
    clock: Callable[[], float] | None = None,
    store: FileWindowStore | None = None,
    *,
    namespace: str | None = None,
) -> Policy:
    """Limit allowed calls per sliding window, optionally keyed by context.

    Windows live in process memory, or in `store` so separate processes (one
    hook process per call) share them. A store uses wall-clock time, since
    monotonic time is not comparable across reboots.
    """
    norm_tool = normalize_name(tool)
    if clock is None:
        clock = time.monotonic if store is None else time.time
    key = tuple(key)
    table_key = "rate_limit:v2:" + json.dumps((namespace, norm_tool, max_calls, per_seconds, key))
    memory: dict[Any, list[float]] = {}
    lock = Lock()

    def windows() -> dict[Any, list[float]]:
        if store is None:
            return memory
        return store.data.setdefault(table_key, {})

    def window_key(call: ToolCall) -> Any:
        parts = (call.norm_tool, *(call.context.get(name) for name in key))
        return parts if store is None else json.dumps(parts, default=str)

    def current(call: ToolCall, now: float) -> list[float]:
        # ponytail: evicts every key of this tool per call; O(keys), fine to ~10^4.
        table = windows()
        for name in list(table):
            table[name] = [ts for ts in table[name] if now - ts <= per_seconds]
            if not table[name]:
                del table[name]
        return table.setdefault(window_key(call), [])

    def policy(call: ToolCall) -> Decision | None:
        if call.norm_tool != norm_tool:
            return None
        with lock:
            if len(current(call, clock())) >= max_calls:
                return Decision(
                    Effect.DENY,
                    f"rate limit {max_calls} calls per {per_seconds} seconds exceeded",
                    f"rate_limit:{norm_tool}",
                    call.args,
                )
        return None

    def commit(call: ToolCall) -> None:
        if call.norm_tool != norm_tool:
            return
        with lock:
            now = clock()
            current(call, now).append(now)

    policy.recheck = policy  # type: ignore[attr-defined]
    policy.commit = commit  # type: ignore[attr-defined]
    policy.store = store  # type: ignore[attr-defined]
    return policy


_TYPES = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "list": list,
    "dict": dict,
}


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)


def _keys(value: Any):
    """Every nested dict key, raw and NFKC, so `denies` sees smuggled keys."""
    if isinstance(value, list):
        for item in value:
            yield from _keys(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield unicodedata.normalize("NFKC", key)
            yield from _keys(item)


def _redact(value: Any, pattern: re.Pattern[str]) -> Any:
    if isinstance(value, str):
        return pattern.sub("[REDACTED]", unicodedata.normalize("NFKC", value))
    if isinstance(value, list):
        return [_redact(item, pattern) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item, pattern) for key, item in value.items()}
    return value


def _enum_equal(value: Any, expected: Any) -> bool:
    if type(value) is not type(expected):
        return False
    if isinstance(value, list):
        return len(value) == len(expected) and all(
            _enum_equal(item, choice) for item, choice in zip(value, expected)
        )
    if isinstance(value, dict):
        return value.keys() == expected.keys() and all(
            _enum_equal(item, expected[key]) for key, item in value.items()
        )
    return bool(value == expected)


# LDH labels only. Anything else (backslash, ';', '@', IPv6 brackets) is a
# parser-differential risk between urlsplit and the tool's HTTP/SMTP client.
_HOSTNAME = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")


_HTTP_SCHEMES = ("http", "https")
MAILBOX_ARGS = frozenset({"to", "cc", "bcc", "recipient", "recipients"})
_MAILBOX_ATOM = r"[a-zA-Z0-9!#$%&'*+=?^_`{|}~-]+"
_MAILBOX_LOCAL = re.compile(rf"{_MAILBOX_ATOM}(\.{_MAILBOX_ATOM})*")


def _hostname(value: str) -> str | None:
    try:
        host = idna.encode(value, uts46=True, std3_rules=True).decode("ascii")
        return host if _HOSTNAME.fullmatch(host) else None
    except (UnicodeError, ValueError):
        return None


def _url_host(value: str, schemes: Sequence[str] = _HTTP_SCHEMES) -> str | None:
    if "\\" in value or any(char.isspace() or unicodedata.category(char) == "Cc" for char in value):
        return None
    try:
        url = urlsplit(value)
        authority_host = url.netloc.rsplit("@", 1)[-1]
        if (
            url.scheme in schemes and authority_host and url.netloc.count("@") <= 1
            and "[" not in authority_host and "]" not in authority_host
        ):
            _ = url.port  # Validate a supplied port.
            return _hostname(url.hostname or "")
    except ValueError:
        pass
    return None


def _email_host(value: str) -> str | None:
    local, _, domain = value.partition("@")
    if _MAILBOX_LOCAL.fullmatch(local):
        return _hostname(domain)
    return None


def _host_allowed(host: str, entries: tuple[str, ...]) -> bool:
    for entry in entries:
        suffix = entry.startswith(".")
        candidate = _hostname(entry[1:] if suffix else entry)
        if candidate and (host.endswith(f".{candidate}") if suffix else host == candidate):
            return True
    return False


_MAX_PATH_DEPTH = 256


def _resolved_path(value: Any) -> str | None:
    """Resolve a possibly missing path, rejecting unresolved symlinks."""
    if not isinstance(value, str) or not os.path.isabs(value) or "\x00" in value:
        return None
    try:
        if len(Path(value).parts) > _MAX_PATH_DEPTH + 1:
            return None
        resolved = os.path.realpath(value)
        if len(Path(resolved).parts) > _MAX_PATH_DEPTH + 1:
            return None
        part = resolved
        while part != os.path.dirname(part):
            if os.path.islink(part):
                return None
            part = os.path.dirname(part)
        return os.path.normcase(resolved)
    except (OSError, ValueError):
        return None


def _root(value: str, context: dict[str, Any]) -> str | None:
    if value == "$cwd" or value.startswith("$cwd/"):
        cwd = _resolved_path(context.get("cwd"))
        if cwd is None:
            return None
        value = cwd + value[4:]
    return _resolved_path(os.path.expanduser(value))


def _contains(root: str, path: str) -> bool:
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:  # Different Windows drives.
        return False


def _outside_root_contains(root: str, path: str) -> bool:
    # Case-insensitive file systems (macOS, Windows) keep the caller's case, so
    # compare casefolded on every platform: over-denying is safe for `outside`.
    if _contains(root, path) or _contains(root.casefold(), path.casefold()):
        return True
    try:
        identity = os.stat(root)
    except (FileNotFoundError, NotADirectoryError):
        return False
    while True:
        try:
            if os.path.samestat(identity, os.stat(path)):
                return True
        except (FileNotFoundError, NotADirectoryError):
            pass
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def arg_rules(rules: dict, *, path_rules: dict | None = None) -> Policy:
    """Validate normalized args; global rules run before tool-specific rules."""
    prepared: dict[str, dict[str, dict[str, Any]]] = {}
    names: dict[str, set[str]] = {}
    for raw_tool, arg_map in rules.items():
        tool = raw_tool if raw_tool == "*" else normalize_name(raw_tool)
        prepared[tool] = {}
        names[tool] = set(arg_map)
        for raw_arg, constraint in arg_map.items():
            arg = raw_arg if raw_arg == "*" else match_arg_key(raw_arg)
            item = dict(constraint)
            item["raw_arg"] = raw_arg
            if "schemes" in item:
                item["schemes"] = tuple(scheme.lower() for scheme in item["schemes"])
            if "matches" in item and "$cwd" not in item["matches"]:
                item["matches"] = re.compile(item["matches"])
            if "denies" in item:
                item["denies"] = re.compile(item["denies"])
            if "allow_hosts" in item:
                item["allow_hosts"] = tuple(item["allow_hosts"])
            for key in ("within", "outside"):
                if key in item:
                    item[key] = tuple(item[key])
            prepared[tool][arg] = item

    path_args = {
        normalize_name(tool): {
            match_arg_key(arg) for arg, rule in args.items() if "within" in rule or "outside" in rule
        }
        for tool, args in (rules if path_rules is None else path_rules).items()
    }

    def resolves_path(tool: str, arg: str) -> bool:
        return any(
            arg in keys or "*" in keys
            for keys in (path_args.get("*", set()), path_args.get(tool, set()))
        )

    def violation(call: ToolCall, arg: str, name: str) -> Decision:
        return Decision(
            Effect.DENY,
            f"{name} violation for argument value",
            f"arg_rules:{call.norm_tool}.{arg}",
            call.args,
        )

    def check_constraint(
        call: ToolCall,
        arg: str,
        raw_arg: str,
        value: Any,
        constraint: dict[str, Any],
        replacements: dict[str, Any],
        *,
        final: bool,
    ) -> Decision | None:
        raw_value: Any = call.args.get(raw_arg)
        if value is None and constraint.get("required"):
            return violation(call, arg, "required")
        if raw_arg not in call.args:
            return None
        type_name = constraint.get("type")
        if type_name:
            expected = _TYPES[type_name]
            valid = type(value) is expected or (expected is float and type(value) is int)
            if not valid:
                return violation(call, arg, "type")
        if any(
            key in constraint for key in ("matches", "enum", "allow_hosts", "within", "outside")
        ) and (
            value != raw_value
        ):
            # The rule saw the NFKC form but the tool would get the raw form
            # (e.g. fullwidth "／workspace/" is a relative path). Refuse.
            return violation(call, arg, "normalization")
        if "max_len" in constraint:
            try:
                too_long = max(len(value), len(raw_value)) > constraint["max_len"]
            except TypeError:
                too_long = True
            if too_long:
                return violation(call, arg, "max_len")
        if "enum" in constraint and not any(_enum_equal(value, choice) for choice in constraint["enum"]):
            return violation(call, arg, "enum")
        if "matches" in constraint:
            pattern = constraint["matches"]
            if isinstance(pattern, str):
                cwd = _root("$cwd", call.context)
                if cwd is None:
                    return violation(call, arg, "matches")
                pattern = re.compile(pattern.replace("$cwd", re.escape(cwd)))
            raw = tuple(_strings(value))
            strings = raw
            if isinstance(constraint["matches"], str):
                # cwd is resolved; match the resolved path too so symlinked cwds work.
                strings = tuple(s if pattern.search(s) else (_resolved_path(s) or s) for s in raw)
            if any(_has_dotdot(item) for item in raw) or not strings or any(
                pattern.search(item) is None for item in strings
            ):
                return violation(call, arg, "matches")
        if "denies" in constraint and resolves_path(call.norm_tool, arg):
            resolved = _resolved_path(value)
            if resolved is not None and constraint["denies"].search(resolved):
                return violation(call, arg, "denies")
        if "denies" in constraint:
            pattern = constraint["denies"]
            if any(pattern.search(key) for key in (*_keys(value), *_keys(raw_value))):
                # A key match always denies: redacting keys could merge them.
                return violation(call, arg, "denies")
            if any(
                pattern.search(item)
                for item in (*_strings(value), *_strings(raw_value))
            ):
                if not final and constraint.get("on_violation") == "redact":
                    value = _redact(value, pattern)
                    replacements[raw_arg] = value
                else:
                    return violation(call, arg, "denies")
        if "allow_hosts" in constraint:
            values = value if type_name == "list" else [value]
            if not values or any(not isinstance(item, str) for item in values):
                return violation(call, arg, "allow_hosts")
            for item in values:
                if "," in item:
                    return violation(call, arg, "allow_hosts")
                if arg in MAILBOX_ARGS:
                    host = _email_host(item)
                elif "schemes" in constraint or arg in {"url", "urls"} or "://" in item:
                    host = _url_host(item, constraint.get("schemes", _HTTP_SCHEMES))
                elif "@" in item:
                    host = _email_host(item)
                else:
                    host = _hostname(item)
                if host is None or not _host_allowed(host, constraint["allow_hosts"]):
                    return violation(call, arg, "allow_hosts")
        for key in ("within", "outside"):
            if key in constraint:
                if key == "within" and isinstance(value, str) and not os.path.isabs(value):
                    return replace(
                        violation(call, arg, key), reason="within: value must be an absolute path"
                    )
                resolved = _resolved_path(value)
                roots = [_root(root, call.context) for root in constraint[key]]
                if resolved is None or any(root is None for root in roots):
                    return violation(call, arg, key)
                if key == "within" and any(raw.startswith("$cwd/") for raw in constraint[key]):
                    cwd = _root("$cwd", call.context)
                    roots = [
                        root for raw, root in zip(constraint[key], roots)
                        if not raw.startswith("$cwd/") or (cwd is not None and _contains(cwd, resolved))
                    ]
                contains = _contains if key == "within" else _outside_root_contains
                inside = any(contains(root, resolved) for root in roots if root is not None)
                if inside != (key == "within"):
                    return violation(call, arg, key)
        return None

    def policy(call: ToolCall, *, final: bool = False) -> Decision | None:
        raw_by_norm = {match_arg_key(key): key for key in call.args}
        values_by_norm = {match_arg_key(key): value for key, value in call.norm_args.items()}
        redaction = None
        tools = ("*",) if call.norm_tool == "*" else ("*", call.norm_tool)
        for tool in tools:
            tool_rules = prepared.get(tool, {})
            ordered_args = (["*"] if "*" in tool_rules else []) + [
                arg for arg in tool_rules if arg != "*"
            ]
            for arg in ordered_args:
                constraint = tool_rules[arg]
                if arg == "*" and "denies" in constraint:
                    for target in values_by_norm:
                        raw_key = raw_by_norm.get(target, target)
                        if constraint["denies"].search(raw_key) or constraint[
                            "denies"
                        ].search(unicodedata.normalize("NFKC", raw_key)):
                            return violation(call, "*", "denies")
                if arg == "*":
                    targets = tuple(values_by_norm.items())
                else:
                    targets = ((arg, values_by_norm.get(arg)),)
                replacements: dict[str, Any] = {}
                for target, value in targets:
                    raw_arg = raw_by_norm.get(target, constraint["raw_arg"])
                    if arg != "*" and raw_arg != constraint["raw_arg"]:
                        return violation(call, target, "unexpected argument")
                    result = check_constraint(
                        call, target, raw_arg, value, constraint, replacements, final=final
                    )
                    if result is not None:
                        return replace(result, args=call.args | replacements)
                if replacements:
                    call = replace(call, args=call.args | replacements)
                    values_by_norm = {match_arg_key(key): value for key, value in call.norm_args.items()}
                    redaction = Decision(
                        Effect.ALLOW,
                        "denies violation redacted input",
                        f"arg_rules:{call.norm_tool}.{match_arg_key(next(reversed(replacements)))}",
                        call.args,
                        rewrite_only=True,
                    )
            if tool != "*" and tool in prepared and "*" not in tool_rules:
                # Fail closed on argument smuggling: a tool with argument rules
                # accepts only the exact argument names it lists.
                # Add "*": {} to opt out.
                for raw_key in call.args:
                    if raw_key not in names[tool]:
                        return violation(
                            call, match_arg_key(raw_key), "unexpected argument"
                        )
        return redaction

    def validate_final(call: ToolCall) -> Decision | None:
        return policy(call, final=True)

    def redact_audit(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        rulesets = (prepared.get("*", {}), prepared.get(normalize_name(tool), {}))

        def matches(text: str, patterns: list[re.Pattern[str]]) -> bool:
            normalized = unicodedata.normalize("NFKC", text)
            return any(pattern.search(text) or pattern.search(normalized) for pattern in patterns)

        def redact_value(value: Any, patterns: list[re.Pattern[str]]) -> Any:
            if isinstance(value, str):
                return "[REDACTED]" if matches(value, patterns) else value
            if isinstance(value, list):
                return [redact_value(item, patterns) for item in value]
            if isinstance(value, dict):
                return {
                    key: redact_value(item, patterns)
                    for key, item in value.items() if not matches(key, patterns)
                }
            return value

        result = {}
        for key, value in args.items():
            constraints = [
                rules[arg]
                for rules in rulesets for arg in ("*", match_arg_key(key))
                if arg in rules and "denies" in rules[arg]
            ]
            patterns = [rule["denies"] for rule in constraints]
            if matches(key, patterns):
                continue
            if patterns and resolves_path(normalize_name(tool), match_arg_key(key)):
                resolved = _resolved_path(value)
                if resolved is not None and matches(resolved, patterns):
                    result[key] = "[REDACTED]"
                    continue
            result[key] = redact_value(value, patterns) if patterns else value
        return result

    policy.redact_audit = redact_audit  # type: ignore[attr-defined]
    policy.validate_final = validate_final  # type: ignore[attr-defined]
    return policy
