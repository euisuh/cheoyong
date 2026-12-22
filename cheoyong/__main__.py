"""Configure the hook, evaluate policy cases, or summarize audit decisions."""

import argparse
from collections import Counter
import json
import os
from urllib.parse import urlsplit
from pathlib import Path
import shlex
import shutil
import sys

import yaml

from . import __version__
from .engine import Cheoyong
from .loader import load_cases, load_policy_file
from .types import Effect, PolicyError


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
        tool_args = {
            key: str(cwd) + value[4:]
            if isinstance(value, str) and (value == "$cwd" or value.startswith("$cwd/"))
            else value
            for key, value in case["args"].items()
        }
        got = wall.check(
            case["tool"], tool_args, {"cwd": str(cwd)}, defer_escalation=True
        ).effect.value
        if got != case["expect"]:
            failed += 1
            print(f"FAIL {case['tool']} {json.dumps(case['args'])}: expected {case['expect']}, got {got}")
    print(f"{len(cases) - failed}/{len(cases)} cases passed")
    return 2 if failed else 0


def _init() -> int:
    hook = shutil.which("cheoyong-hook")
    if hook is None:
        print("cheoyong-hook executable was not found on PATH", file=sys.stderr)
        return 1
    directory = Path.home() / ".claude"
    policy = directory / "cheoyong-policy.yaml"
    template = Path(__file__).with_name("claude_code_policy.yaml")
    if not template.is_file():
        template = Path(__file__).resolve().parents[1] / "examples/claude-code/policy.yaml"
    try:
        content = template.read_bytes()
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
    print(f"Merge this hook into {directory / 'settings.json'}", file=sys.stderr)
    print(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": command, "onFailure": "block"}
    ]}]}}, indent=2))
    return 0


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


def _suggest(path: Path) -> int:
    """Draft a deny-by-default policy from the allowed calls in an audit log."""
    seen: dict[str, list[dict]] = {}
    try:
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
                if effect == "allow" and tool:
                    seen.setdefault(tool, []).append(args)
    except (OSError, UnicodeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    tools: dict[str, dict] = {}
    cases: list[dict] = []
    for tool, calls in sorted(seen.items()):
        rules: dict[str, dict] = {}
        for key in sorted({k for call in calls for k in call}):
            values = [call[key] for call in calls if key in call]
            # Redacted values carry no information; leave that key unconstrained.
            if not all(isinstance(v, str) and v != "<redacted>" for v in values):
                continue
            if all(os.path.isabs(v) for v in values):
                root = os.path.commonpath([os.path.dirname(v) for v in values])
                if root != os.path.sep:
                    rules[key] = {"type": "str", "within": [root]}
            elif all(v.startswith(("http://", "https://")) for v in values):
                hosts = sorted({urlsplit(v).hostname or "" for v in values})
                if all(hosts):
                    rules[key] = {"type": "str", "allow_hosts": hosts}
        tools[tool] = {"allow": True, **({"args": {**rules, "*": {}}} if rules else {})}
        cases.append({"tool": tool, "args": calls[0], "expect": "allow"})
    cases.append({"tool": "unseen_tool", "args": {}, "expect": "deny"})
    sys.stdout.write("# Drafted from audit traffic. Review before enforcing.\n")
    sys.stdout.write(yaml.safe_dump(
        {"version": 1, "default": "deny", "tools": tools, "cases": cases}, sort_keys=False
    ))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cheoyong")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("command", choices=["check", "test", "init", "audit", "suggest"])
    parser.add_argument("path", nargs="?", type=Path, help="policy or audit log path")
    parser.add_argument("tool", nargs="?")
    parser.add_argument("args", nargs="?", help="tool arguments as JSON")
    parser.add_argument("--cwd", type=Path, default=Path.cwd(), help="project directory for path rules")
    args = parser.parse_args(argv)
    if args.command == "init":
        if args.path is not None:
            parser.error("init takes no positional arguments")
        return _init()
    if args.path is None:
        parser.error(f"{args.command} needs a path")
    if args.command == "audit":
        return _audit(args.path)
    if args.command == "suggest":
        return _suggest(args.path)
    if args.command == "test":
        return _run_cases(args.path, args.cwd)
    if args.tool is None or args.args is None:
        parser.error("check needs TOOL and ARGS")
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
