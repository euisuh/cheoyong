"""Claude Code PreToolUse hook: stdin event JSON -> exit 0 (allow) or 2 (deny).

Exit 2 blocks the tool call and Claude Code shows stderr to the model. Any
error (bad JSON, unreadable policy, policy exception) also exits 2: a hook that
exits 1 is a non-blocking error in Claude Code, which would fail open.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from .engine import Cheoyong
from .loader import _load_policy
from .policies import TaintStore, is_taint_source
from .types import Effect, PolicyError


MAX_EVENT_BYTES = 8 * 1024 * 1024
PENDING_TTL = 86400  # seconds a deferred ask may wait for its PostToolUse


def _pending_path(state_dir: str | Path, session: str, tool: str, tool_input: object) -> Path:
    digest = hashlib.sha256(json.dumps([session, tool, tool_input], sort_keys=True, default=str).encode()).hexdigest()
    return Path(state_dir) / "pending" / digest


def hook_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cheoyong-hook")
    parser.add_argument("--policy", required=True, help="YAML or JSON policy file")
    parser.add_argument(
        "--state-dir",
        default=os.environ.get("CHEOYONG_STATE_DIR")
        or Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
        / "cheoyong",
        help="where rate-limit windows persist between hook calls "
        "(default: $CHEOYONG_STATE_DIR or $XDG_STATE_HOME/cheoyong)",
    )
    parser.add_argument(
        "--phase",
        choices=("pre", "post"),
        help="assert the event phase (normally derived from hook_event_name)",
    )
    parser.add_argument("--audit", type=Path, help="fallback JSONL path when the policy has no audit.path")
    parser.add_argument("--rewrite-input", action="store_true", help="return rewritten inputs to Claude Code")
    parser.add_argument(
        "--shadow",
        action="store_true",
        help="log decisions and report would-be denials on stderr, but never block or ask",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = hook_parser().parse_args(argv)
    error_status = 0 if args.shadow else 2
    error_prefix = "cheoyong (shadow): hook error" if args.shadow else "cheoyong: hook error, blocking"

    try:
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        payload = stream.read(MAX_EVENT_BYTES + 1)
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        if len(payload) > MAX_EVENT_BYTES:
            print(f"{error_prefix}: ValueError: hook event exceeds 8 MiB", file=sys.stderr)
            return error_status
        event = json.loads(payload)
        if not isinstance(event, dict):
            print(f"{error_prefix}: TypeError: expected an event object", file=sys.stderr)
            return error_status
        for field in ("tool_name", "tool_input"):
            if field not in event:
                print(f"{error_prefix}: KeyError: {field!r}", file=sys.stderr)
                return error_status
        phase = event.get("hook_event_name")
        if phase not in ("PreToolUse", "PostToolUse") or (
            args.phase is not None and phase != {"pre": "PreToolUse", "post": "PostToolUse"}[args.phase]
        ):
            print(f"{error_prefix}: missing, unsupported, or mismatched hook event phase", file=sys.stderr)
            return error_status
        post = phase == "PostToolUse"
        session = event.get("session_id")
        session_key = session if isinstance(session, str) else ""
        taint = TaintStore(args.state_dir)
        try:
            policies, default, audit, sources = _load_policy(
                args.policy, state_dir=args.state_dir, audit_fallback=args.audit, audit_enabled=not post
            )
            if sources and not session_key.strip():
                raise ValueError("taint requires a non-empty session_id")
            source = bool(sources) and is_taint_source(event["tool_name"], sources)
            if post:
                # ponytail: hash match; a rewritten input won't match, so that call is not charged.
                pending = _pending_path(args.state_dir, session_key, event["tool_name"], event["tool_input"])
                if pending.exists():
                    pending.unlink(missing_ok=True)
                    Cheoyong(policies, default=default).commit(
                        event["tool_name"],
                        event["tool_input"],
                        {"session_id": session, "cwd": event.get("cwd"), "tainted": bool(sources) and taint.is_tainted(session_key)},
                    )
                if source:
                    taint.mark(session_key)
                return 0
            tainted = bool(sources) and taint.is_tainted(session_key)
        except (PolicyError, ValueError, OSError) as exc:
            print(f"{error_prefix}: policy error: {exc}", file=sys.stderr)
            return error_status
        wall = Cheoyong(policies, default=default, audit=audit)
        tool_input = event["tool_input"]
        decision = wall.check(
            event["tool_name"],
            tool_input,
            {"session_id": session, "cwd": event.get("cwd"), "tainted": tainted},
            allow_rewrite=args.rewrite_input,
            defer_escalation=True,
            # Reserve taint before allowing or asking, even if PostToolUse never runs.
            before_commit=(lambda: taint.mark(session_key)) if source and not args.shadow else None,
        )
        if source and args.shadow:
            taint.mark(session_key)
        if decision.effect is Effect.ESCALATE and not args.shadow:
            pending = _pending_path(args.state_dir, session_key, event["tool_name"], tool_input)
            pending.parent.mkdir(parents=True, exist_ok=True)
            now = time.time()
            for old in pending.parent.iterdir():
                if now - old.stat().st_mtime > PENDING_TTL:
                    old.unlink(missing_ok=True)
            pending.touch()
    except json.JSONDecodeError as exc:
        print(f"{error_prefix}: JSONDecodeError: malformed JSON at line {exc.lineno}, column {exc.colno}",
              file=sys.stderr)
        return error_status
    except Exception as exc:
        print(f"{error_prefix}: {type(exc).__name__}: could not process hook event", file=sys.stderr)
        return error_status
    if args.shadow:
        if decision.effect is not Effect.ALLOW:
            print(f"cheoyong (shadow): would {decision.effect.value} by {decision.policy}", file=sys.stderr)
        return 0
    if decision.effect is Effect.DENY:
        reason = "invalid tool input" if decision.policy == "normalization" else decision.reason
        print(f"cheoyong: denied by {decision.policy}: {reason}", file=sys.stderr)
        return 2
    output: dict[str, object] = {"hookEventName": "PreToolUse"}
    if decision.effect is Effect.ESCALATE:
        output["permissionDecision"] = "ask"
        output["permissionDecisionReason"] = f"cheoyong: {decision.reason}"
    if decision.args != tool_input:
        output["updatedInput"] = decision.args
    if len(output) > 1:
        print(json.dumps({"hookSpecificOutput": output}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
