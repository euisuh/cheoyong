"""Configure the hook, evaluate policy cases, or summarize audit decisions."""

import argparse
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile
from typing import Any
import unicodedata

import yaml

from . import __version__
from .engine import Cheoyong
from .loader import _load, _validate_audit, load_cases, load_policy_file
from .policies import _host
from .types import Effect, PolicyError, normalize_arg_key, normalize_name


def _expand_cwd(value: Any, cwd: Path) -> Any:
    if isinstance(value, str) and (value == "$cwd" or value.startswith("$cwd/")):
        return str(cwd) + value[4:]
    if isinstance(value, dict):
        return {key: _expand_cwd(item, cwd) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_cwd(item, cwd) for item in value]
    return value


def _run_cases(policy: Path, cwd: Path) -> int:
    try:
        cases = load_cases(policy)
        policies, default, _ = load_policy_file(policy, audit_enabled=False)
    except (ValueError, PolicyError, RecursionError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if not cases:
        print("No policy cases found", file=sys.stderr)
        return 2
    cwd = cwd.absolute()
    wall = Cheoyong(policies, default=default)
    failed = 0
    for case in cases:
        tool_args = _expand_cwd(case["args"], cwd)
        got = wall.check(
            case["tool"], tool_args, {"cwd": str(cwd)}, defer_escalation=True
        ).effect.value
        if got != case["expect"]:
            failed += 1
            print(f"FAIL {case['tool']} {json.dumps(case['args'])}: expected {case['expect']}, got {got}")
    print(f"{len(cases) - failed}/{len(cases)} cases passed")
    return 2 if failed else 0


def _write_settings(path: Path, entry: dict) -> None:
    if path.is_symlink():
        raise ValueError("settings.json must be a regular file")
    try:
        original = path.read_bytes()
    except FileNotFoundError:
        original = None
    settings = json.loads(original) if original is not None else {}
    if not isinstance(settings, dict):
        raise ValueError("settings.json must contain a JSON object")
    pre_tool = settings.setdefault("hooks", {}).setdefault("PreToolUse", [])
    if not isinstance(pre_tool, list):
        raise ValueError("PreToolUse must be a list")
    for group in pre_tool:
        for hook in group.get("hooks", []):
            command = hook.get("command")
            if hook.get("type") == "command" and isinstance(command, str):
                words = shlex.split(command)
                if any(Path(word).name == "cheoyong-hook" for word in words):
                    return
    pre_tool.append(entry)

    if original is not None:
        backup = path.with_suffix(".json.bak")
        try:
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise ValueError(f"backup already exists at {backup}") from exc
        with os.fdopen(fd, "wb") as file:
            file.write(original)
            file.flush()
            os.fsync(file.fileno())

    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(settings, file, indent=2)
            file.write("\n")
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _template(mode: str) -> Path:
    bundled = Path(__file__).with_name(f"claude_code_{mode}.yaml")
    if bundled.is_file():
        return bundled
    return Path(__file__).resolve().parents[1] / f"examples/claude-code/{mode}.yaml"


def _init(*, write: bool, observe: bool) -> int:
    hook = shutil.which("cheoyong-hook")
    if hook is None:
        print("cheoyong-hook executable was not found on PATH", file=sys.stderr)
        return 1
    directory = Path.home() / ".claude"
    mode = "observe" if observe else "policy"
    policy = directory / f"cheoyong-{mode}.yaml"
    try:
        content = _template(mode).read_bytes()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(policy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            print(f"Using existing policy at {policy}", file=sys.stderr)
        else:
            with os.fdopen(fd, "wb") as file:
                file.write(content)
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1

    command = shlex.join([
        str(Path(hook).absolute()), "--policy", str(policy),
        "--audit", str(directory / "cheoyong-audit.jsonl"), "--rewrite-input",
    ])
    entry = {"matcher": "*", "hooks": [
        {"type": "command", "command": command, "onFailure": "block"}
    ]}
    settings = directory / "settings.json"
    if write:
        try:
            load_policy_file(policy, audit_enabled=False)
            _write_settings(settings, entry)
        except (OSError, ValueError, PolicyError, TypeError, AttributeError, RecursionError) as exc:
            print(f"Cannot update {settings}: {exc}", file=sys.stderr)
            return 1
    else:
        print(f"Merge this hook into {settings}", file=sys.stderr)
        print(json.dumps({"hooks": {"PreToolUse": [entry]}}, indent=2))
    return 0


def _doctor(cwd: Path) -> int:
    settings = Path.home() / ".claude" / "settings.json"
    try:
        config = json.loads(settings.read_text(encoding="utf-8"))
        commands = []
        for group in config.get("hooks", {}).get("PreToolUse", []):
            for hook in group.get("hooks", []):
                if hook.get("type") == "command":
                    words = shlex.split(hook["command"])
                    if words and Path(words[0]).name == "cheoyong-hook":
                        commands.append(words)
        if len(commands) != 1:
            raise ValueError("expected one cheoyong-hook command in PreToolUse")
        executable, *flags = commands[0]
        if shutil.which(executable) is None:
            raise ValueError(f"hook executable unavailable: {executable}")
        resolved = Path(flags[flags.index("--policy") + 1])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        print(f"Cannot check {settings}: {exc}", file=sys.stderr)
        return 1
    return _run_cases(resolved, cwd)


def _audit(path: Path) -> int:
    sessions: dict[str | None, tuple[Counter[str], Counter[str], Counter[str]]] = {}
    try:
        with path.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                try:
                    record = json.loads(line)
                    session = record["context"].get("session_id")
                    tool, effect, policy = record["tool"], record["effect"], record["policy"]
                    if (
                        (session is not None and not isinstance(session, str))
                        or (tool is not None and not isinstance(tool, str))
                        or effect not in ("allow", "deny", "escalate")
                        or not isinstance(policy, str)
                    ):
                        raise ValueError("invalid record")
                except (ValueError, TypeError, KeyError, AttributeError):
                    print(f"{path}:{number}: invalid audit record", file=sys.stderr)
                    return 1
                tools, effects, denies = sessions.setdefault(session, (Counter(), Counter(), Counter()))
                tools[tool or "(unknown)"] += 1
                effects[effect] += 1
                if effect == "deny":
                    denies[policy] += 1
                if record.get("escalated") is True or effect == "escalate":
                    effects["escalated"] += 1
    except (OSError, UnicodeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(json.dumps([
        {"session_id": session, "tools": tools, "effects": effects, "denies_by_policy": denies}
        for session, (tools, effects, denies) in sessions.items()
    ], indent=2))
    return 0


def _masked_keys(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if item == "<redacted>":
                yield normalize_arg_key(key)
            else:
                yield from _masked_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from _masked_keys(item)


def _suggest(path: Path, source: Path | None) -> int:
    """Draft a deny-by-default policy from the allowed calls in an audit log."""
    seen: dict[str, list[dict]] = {}
    try:
        redact = {
            normalize_arg_key(key)
            for key in _validate_audit(_load(source or _template("observe")).get("audit", {})).get("redact", [])
        }
        with path.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                try:
                    record = json.loads(line)
                    tool, effect, args = record["tool"], record["effect"], record["args"]
                    if not isinstance(args, dict) or (tool is not None and not isinstance(tool, str)):
                        raise ValueError("invalid record")
                except (ValueError, KeyError, TypeError):
                    print(f"{path}:{number}: invalid audit record", file=sys.stderr)
                    return 1
                redact.update(_masked_keys(args))
                if effect == "allow" and tool:
                    seen.setdefault(tool, []).append(args)
    except (OSError, ValueError, PolicyError, RecursionError) as exc:
        print(exc, file=sys.stderr)
        return 1
    tools: dict[str, dict] = {}
    cases: list[dict] = []
    for tool, calls in sorted(seen.items()):
        rules: dict[str, dict] = {}
        fixture: dict[str, str] = {}
        for key in sorted({k for call in calls for k in call}):
            if normalize_arg_key(key) in redact:
                continue
            values = [call[key] for call in calls if key in call]
            # Redacted values carry no information; leave that key unconstrained.
            if not all(isinstance(v, str) and "<redacted>" not in v and "[REDACTED]" not in v for v in values):
                continue
            if all(os.path.isabs(v) for v in values):
                try:
                    root = os.path.commonpath([os.path.dirname(v) for v in values])
                except ValueError:
                    continue
                if (
                    os.path.dirname(root) != root
                    and "\x00" not in root
                    and root == unicodedata.normalize("NFKC", root)
                ):
                    rules[key] = {"type": "str", "within": [root]}
                    fixture[key] = root
            elif all(v.startswith(("http://", "https://")) for v in values):
                hosts = sorted({_host(v) or "" for v in values})
                if all(hosts):
                    rules[key] = {"type": "str", "allow_hosts": hosts}
                    fixture[key] = f"https://{hosts[0]}/"
        tools[tool] = {"allow": True, **({"args": {**rules, "*": {}}} if rules else {})}
        cases.append({"tool": tool, "args": fixture, "expect": "allow"})
    names = {normalize_name(tool) for tool in tools}
    unseen = "unseen_tool"
    while unseen in names:
        unseen += "_"
    cases.append({"tool": unseen, "args": {}, "expect": "deny"})
    sys.stdout.write("# Drafted from audit traffic. Review before enforcing.\n")
    sys.stdout.write(yaml.safe_dump(
        {"version": 1, "default": "deny", "audit": {"redact": sorted(redact)}, "tools": tools, "cases": cases},
        sort_keys=False,
    ))
    return 0


def _replay(policy: Path, audit: Path, baseline: Path | None, new_allows: bool) -> int:
    now = float("-inf")
    changes: Counter[tuple[str, str, str, str]] = Counter()
    checked = skipped = 0
    number = 0
    try:
        policies, default, _ = load_policy_file(policy, audit_enabled=False, clock=lambda: now)
        wall = Cheoyong(policies, default=default)
        original_wall = None
        if baseline is not None:
            policies, default, _ = load_policy_file(baseline, audit_enabled=False, clock=lambda: now)
            original_wall = Cheoyong(policies, default=default)
        with audit.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                record = json.loads(line)
                tool, args, context = record["tool"], record["args"], record["context"]
                original = Effect(record["effect"]).value
                if tool is None or record.get("rewritten") or record.get("args_redacted") or any(
                    marker in json.dumps(args) for marker in ("<redacted>", "[REDACTED]")
                ):
                    skipped += 1
                    continue
                if not isinstance(tool, str) or not isinstance(args, dict) or not isinstance(context, dict):
                    raise ValueError("invalid audit record")
                timestamp = datetime.fromisoformat(record["ts"].replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError("audit timestamp must include a timezone")
                now = max(now, timestamp.timestamp())
                if original_wall is not None:
                    original = original_wall.check(tool, args, context, defer_escalation=True).effect.value
                result = wall.check(tool, args, context, defer_escalation=True)
                checked += 1
                if result.effect.value != original and (not new_allows or result.effect is Effect.ALLOW):
                    changes[tool, result.policy, original, result.effect.value] += 1
    except (OSError, PolicyError, RecursionError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        print(f"Cannot replay {policy} against {audit} (audit line {number})", file=sys.stderr)
        return 1
    print(json.dumps({
        "checked": checked,
        "skipped": skipped,
        "changes": [
            {"tool": tool, "policy": rule, "from": before, "to": after, "count": count}
            for (tool, rule, before, after), count in sorted(changes.items())
        ],
    }, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cheoyong")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="evaluate one tool call",
                                description="Example: cheoyong check policy.yaml Read '{}'")
    check.add_argument("path", type=Path, metavar="POLICY")
    check.add_argument("tool")
    check.add_argument("args", help="tool arguments as JSON")
    test = commands.add_parser("test", help="run policy cases")
    test.add_argument("path", type=Path, metavar="POLICY")
    doctor = commands.add_parser("doctor", help="check the installed Claude Code hook and run its policy cases")
    for command in (check, test, doctor):
        command.add_argument("--cwd", type=Path, default=Path.cwd(), help="project directory for path rules")
    init = commands.add_parser("init", help="configure the Claude Code hook")
    init.add_argument("--write", action="store_true", help="install the hook in settings.json")
    init.add_argument("--observe", action="store_true", help="install the allow-by-default observation policy")
    audit = commands.add_parser("audit", help="summarize audit decisions")
    audit.add_argument("path", type=Path, metavar="AUDIT")
    suggest = commands.add_parser("suggest", help="draft a policy from allowed calls")
    suggest.add_argument("path", type=Path, metavar="AUDIT")
    suggest.add_argument("--from-policy", type=Path, help="observation policy whose audit redactions to preserve")
    replay = commands.add_parser("replay", help="compare decisions on recorded calls")
    replay.add_argument("path", type=Path, metavar="POLICY")
    replay.add_argument("audit", type=Path, metavar="AUDIT")
    replay.add_argument("--baseline", type=Path, help="compare against this policy instead of logged decisions")
    replay.add_argument("--new-allows", action="store_true", help="show only calls that become allowed")
    args = parser.parse_args(argv)
    if args.command == "init":
        return _init(write=args.write, observe=args.observe)
    if args.command == "doctor":
        return _doctor(args.cwd)
    if args.command == "replay":
        return _replay(args.path, args.audit, args.baseline, args.new_allows)
    if args.command == "audit":
        return _audit(args.path)
    if args.command == "suggest":
        return _suggest(args.path, args.from_policy)
    if args.command == "test":
        return _run_cases(args.path, args.cwd)
    try:
        tool_args = json.loads(args.args)
        policies, default, _ = load_policy_file(args.path, audit_enabled=False)
    except (ValueError, PolicyError, RecursionError) as exc:
        print(exc, file=sys.stderr)
        return 1
    decision = Cheoyong(policies, default=default).check(
        args.tool, tool_args, {"cwd": str(args.cwd.absolute())}, defer_escalation=True
    )
    print(json.dumps({
        "effect": decision.effect.value, "policy": decision.policy, "reason": decision.reason
    }))
    return 0 if decision.effect is Effect.ALLOW else 2


if __name__ == "__main__":
    raise SystemExit(main())
