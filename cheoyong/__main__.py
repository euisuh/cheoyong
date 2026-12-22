"""Evaluate a sample tool call without running the tool or writing an audit log."""

import argparse
import json
from pathlib import Path
import sys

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
    wall = Cheoyong(policies, default=default)
    failed = 0
    for case in cases:
        got = wall.check(
            case["tool"], case["args"], {"cwd": str(cwd.absolute())}, defer_escalation=True
        ).effect.value
        if got != case["expect"]:
            failed += 1
            print(f"FAIL {case['tool']} {json.dumps(case['args'])}: expected {case['expect']}, got {got}")
    print(f"{len(cases) - failed}/{len(cases)} cases passed")
    return 2 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cheoyong")
    parser.add_argument("command", choices=["check", "test"])
    parser.add_argument("policy", type=Path)
    parser.add_argument("tool", nargs="?")
    parser.add_argument("args", nargs="?", help="tool arguments as JSON")
    parser.add_argument("--cwd", type=Path, default=Path.cwd(), help="project directory for path rules")
    args = parser.parse_args(argv)
    if args.command == "test":
        return _run_cases(args.policy, args.cwd)
    if args.tool is None or args.args is None:
        parser.error("check needs TOOL and ARGS")
    try:
        tool_args = json.loads(args.args)
        policies, default, _ = load_policy_file(args.policy, audit_enabled=False)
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
