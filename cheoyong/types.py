from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypeAlias
import math
import unicodedata


MAX_TOOL_NAME_LENGTH = 1024
MAX_VALUE_DEPTH = 20
MAX_SCANNED_STRINGS = 10_000


class NormalizationError(ValueError):
    pass


def normalize_name(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def normalize_arg_key(value: str) -> str:
    return normalize_name(value)


def match_arg_key(value: str) -> str:
    # NFKC does not fold Cyrillic о; §8 requires it to match Latin o.
    return normalize_arg_key(value).translate({ord("о"): "o"})


def _normalize_value(value: Any, depth: int, scanned: list[int]) -> Any:
    if depth > MAX_VALUE_DEPTH:
        raise NormalizationError(f"argument value depth exceeds {MAX_VALUE_DEPTH}")
    if type(value) is str:
        scanned[0] += 1
        if scanned[0] > MAX_SCANNED_STRINGS:
            raise NormalizationError(
                f"argument value string count exceeds {MAX_SCANNED_STRINGS}"
            )
        return unicodedata.normalize("NFKC", value)
    if type(value) is list:
        return [_normalize_value(item, depth + 1, scanned) for item in value]
    if type(value) is dict:
        for key in value:
            if not isinstance(key, str):
                raise NormalizationError(f"nested argument key must be str: {key!r}")
        return {
            key: _normalize_value(item, depth + 1, scanned)
            for key, item in value.items()
        }
    if value is None or type(value) in (bool, int, float):
        return value
    # Fail closed: tuples, sets, bytes, and objects would not be scanned by rules.
    raise NormalizationError(
        f"argument value must be JSON-shaped, got {type(value).__name__}"
    )


def bound_args(args: Any) -> None:
    if type(args) is not dict:
        raise NormalizationError("arguments must be a dict")
    nodes = 0
    size = 0

    def visit(value: Any, depth: int) -> None:
        nonlocal nodes, size
        if depth > MAX_VALUE_DEPTH:
            raise NormalizationError(f"argument value depth exceeds {MAX_VALUE_DEPTH}")
        nodes += 1
        if nodes > 50_000:
            raise NormalizationError("argument node count exceeds 50000")
        if type(value) is str:
            if len(value) > 4_194_304 - size:
                raise NormalizationError("argument bytes exceed 4 MiB")
            size += len(value.encode("utf-8", errors="surrogatepass"))
            if size > 4_194_304:
                raise NormalizationError("argument bytes exceed 4 MiB")
        elif type(value) is dict:
            if len(value) > 10_000:
                raise NormalizationError("argument key count exceeds 10000")
            for key, item in value.items():
                if type(key) is not str:
                    raise NormalizationError("argument key must be str")
                visit(key, depth)
                visit(item, depth + 1)
        elif type(value) is list:
            for item in value:
                visit(item, depth + 1)
        elif isinstance(value, (dict, list, tuple)):
            raise NormalizationError("argument containers must be built-in dicts or lists")
        elif type(value) is int and value.bit_length() > 4096:
            raise NormalizationError("argument integer exceeds 4096 bits")
        elif type(value) is float and not math.isfinite(value):
            raise NormalizationError("argument number must be finite")

    visit(args, -1)


def normalize_args(args: dict[str, Any]) -> dict[str, Any]:
    bound_args(args)
    normalized: dict[str, Any] = {}
    raw_keys: dict[str, str] = {}
    match_keys: dict[str, str] = {}
    scanned = [0]
    for raw_key, value in args.items():
        if not isinstance(raw_key, str):
            raise NormalizationError(f"argument key must be str: {raw_key!r}")
        key = normalize_arg_key(raw_key)
        if key in raw_keys and raw_keys[key] != raw_key:
            raise NormalizationError(
                f"ambiguous argument keys: {raw_keys[key]!r}, {raw_key!r}"
            )
        match_key = match_arg_key(key)
        if match_key in match_keys and match_keys[match_key] != raw_key:
            raise NormalizationError(
                f"ambiguous argument keys: {match_keys[match_key]!r}, {raw_key!r}"
            )
        raw_keys[key] = raw_key
        match_keys[match_key] = raw_key
        normalized[key] = _normalize_value(value, 0, scanned)
    return normalized


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any]
    context: dict[str, Any]
    norm_tool: str = field(init=False)
    norm_args: dict[str, Any] = field(init=False)

    def __post_init__(self) -> None:
        if type(self.tool) is not str or len(self.tool) > MAX_TOOL_NAME_LENGTH:
            raise NormalizationError(f"tool name must be a string of at most {MAX_TOOL_NAME_LENGTH} characters")
        object.__setattr__(self, "norm_tool", normalize_name(self.tool))
        object.__setattr__(self, "norm_args", normalize_args(self.args))


@dataclass(frozen=True)
class Decision:
    effect: Effect
    reason: str
    policy: str
    args: dict[str, Any]
    rewrite_only: bool = False  # args changed, but not a verdict: default/allowlist still decides


Policy: TypeAlias = Callable[[ToolCall], Decision | None]


class ToolCallBlocked(Exception):
    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(decision.reason)


class PolicyError(Exception):
    pass
