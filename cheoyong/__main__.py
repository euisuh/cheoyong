"""Configure the hook, evaluate policy cases, or summarize audit decisions."""

import argparse
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import sys
import tempfile
from typing import Any
import unicodedata
from urllib.parse import urlsplit

import yaml

from . import __version__
from .audit import masked_keys
from .engine import Cheoyong
from .hook import hook_parser
from .loader import _load, _load_policy, _validate_audit, load_cases, load_policy_file
from .policies import MAILBOX_ARGS, _contains, _resolved_path, _root, _url_host, is_taint_source
from .types import Effect, PolicyError, match_arg_key, normalize_name


def _expand_cwd(value: Any, cwd: Path) -> Any:
    if isinstance(value, str) and (value == "$cwd" or value.startswith("$cwd/")):
        return str(cwd) + value[4:]
    if isinstance(value, str) and (value == "~" or value.startswith("~/")):
        return os.path.expanduser(value)  # same expansion the policy rules use
    if isinstance(value, dict):
        return {key: _expand_cwd(item, cwd) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_cwd(item, cwd) for item in value]
    return value


def _run_cases(
    policy: Path, cwd: Path, baseline: Path | None = None, cases_path: Path | None = None,
    show_changes: bool = False,
) -> int:
    try:
        cases = load_cases(cases_path or policy)
        policies, default, _ = load_policy_file(policy, audit_enabled=False, clock=lambda: 0.0)
        original = None
        if baseline is not None:
            previous, previous_default, _ = load_policy_file(baseline, audit_enabled=False, clock=lambda: 0.0)
            original = Cheoyong(previous, default=previous_default)
    except (ValueError, PolicyError, RecursionError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if not cases:
        print("No policy cases found", file=sys.stderr)
        return 2
    cwd = cwd.absolute()
    wall = Cheoyong(policies, default=default)
    failed = regressions = 0
    for number, case in enumerate(cases, 1):
        tool_args = _expand_cwd(case["args"], cwd)
        context = {"cwd": str(cwd), **case["context"]}
        decision = wall.check(case["tool"], tool_args, context, defer_escalation=True)
        got = decision.effect.value
        if got != case["expect"]:
            failed += 1
            print(f"FAIL {case['tool']} {json.dumps(case['args'])}: expected {case['expect']}, got {got}")
        if original is not None:
            previous_decision = original.check(case["tool"], tool_args, context, defer_escalation=True)
            before = previous_decision.effect.value
            new_allow = before != "allow" and got == "allow"
            if new_allow:
                regressions += 1
            if new_allow or (show_changes and before != got):
                label = "NEW ALLOW" if new_allow else "CHANGED"
                detail = f" [{previous_decision.policy} -> {decision.policy}]" if show_changes else ""
                print(f"{label} case {number} ({case['tool']}): {before} -> {got}{detail}")
    print(f"{len(cases) - failed}/{len(cases)} cases passed")
    return 2 if failed or regressions else 0


def _hook_commands(config: dict, event: str) -> Iterator[tuple[dict, dict, list[str]]]:
    for group in config.get("hooks", {}).get(event, []):
        for hook in group.get("hooks", []):
            if hook.get("type") == "command":
                words = shlex.split(hook["command"])
                if words and Path(words[0]).name == "cheoyong-hook":
                    yield group, hook, words


def _hook_options(config: dict, event: str, phase: str) -> argparse.Namespace:
    commands = list(_hook_commands(config, event))
    if len(commands) != 1:
        raise ValueError(f"expected one cheoyong-hook command in {event}")
    group, hook, words = commands[0]
    if group.get("matcher") not in (None, "", "*") or hook.get("if"):
        raise ValueError(f"{event} matcher must cover every tool and input")
    if hook.get("async") or hook.get("asyncRewake"):
        raise ValueError(f"{event} hook must run synchronously")
    if hook.get("onFailure") != "block":
        raise ValueError(f'{event} hook requires onFailure: "block"')
    executable, *flags = words
    if shutil.which(executable) is None:
        raise ValueError(f"hook executable unavailable: {executable}")
    try:
        options = hook_parser().parse_args(flags)
    except SystemExit as exc:
        raise ValueError(f"invalid {event} cheoyong-hook command options") from exc
    if options.shadow:
        raise ValueError(f"{event} is in shadow mode")
    if options.phase not in (None, phase):
        raise ValueError(f"{event} has a mismatched --phase")
    return options


def _check_companion(config: dict, pre: argparse.Namespace) -> None:
    post = _hook_options(config, "PostToolUse", "post")
    if (
        Path(pre.policy).resolve() != Path(post.policy).resolve()
        or Path(pre.state_dir).resolve() != Path(post.state_dir).resolve()
    ):
        raise ValueError("PostToolUse must use the same --policy and --state-dir as PreToolUse")


def _write_settings(path: Path, entries: dict[str, list[dict]]) -> None:
    if path.is_symlink():
        raise ValueError("settings.json must be a regular file")
    try:
        original = path.read_bytes()
    except FileNotFoundError:
        original = None
    settings = json.loads(original) if original is not None else {}
    if not isinstance(settings, dict):
        raise ValueError("settings.json must contain a JSON object")
    changed = False
    settings_hooks = settings.setdefault("hooks", {})
    for event, groups in entries.items():
        event_groups = settings_hooks.setdefault(event, [])
        if not isinstance(event_groups, list):
            raise ValueError(f"{event} must be a list")
        if not list(_hook_commands(settings, event)):
            event_groups.extend(groups)
            changed = True
    if "PostToolUse" in entries:
        pre = _hook_options(settings, "PreToolUse", "pre")
        intended = hook_parser().parse_args(shlex.split(entries["PreToolUse"][0]["hooks"][0]["command"])[1:])
        if Path(pre.policy).resolve() != Path(intended.policy).resolve():
            raise ValueError("existing PreToolUse uses a different policy")
        _check_companion(settings, pre)
    if not changed:
        return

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
    try:
        _, _, _, sources = _load_policy(policy, audit_enabled=False)
    except (OSError, ValueError, PolicyError, RecursionError) as exc:
        if write:
            print(f"Cannot update {settings}: {exc}", file=sys.stderr)
            return 1
        print(f"Cannot validate {policy}: {exc}", file=sys.stderr)
        _, _, _, sources = _load_policy(_template(mode), audit_enabled=False)
    entries = {"PreToolUse": [entry]}
    if sources:
        entries["PostToolUse"] = [entry]
    if write:
        try:
            _write_settings(settings, entries)
        except (OSError, ValueError, PolicyError, TypeError, AttributeError, KeyError, RecursionError) as exc:
            print(f"Cannot update {settings}: {exc}", file=sys.stderr)
            return 1
    else:
        print(f"Merge this hook configuration into {settings}", file=sys.stderr)
        print(json.dumps({"hooks": entries}, indent=2))
    return 0


def _managed_settings_path() -> Path | None:
    directory = {
        "darwin": "/Library/Application Support/ClaudeCode",
        "linux": "/etc/claude-code",
        "win32": r"C:\Program Files\ClaudeCode",
    }.get(sys.platform)
    return Path(directory) / "managed-settings.json" if directory else None


def _doctor(cwd: Path) -> int:
    user_dir = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    managed = _managed_settings_path()
    paths = dict.fromkeys([
        user_dir / "settings.json", cwd / ".claude/settings.json", cwd / ".claude/settings.local.json", managed,
    ])
    config: dict = {"hooks": {}}
    configs: dict[Path, dict] = {}
    try:
        for settings in paths:
            if settings is None:
                continue
            try:
                current = json.loads(settings.read_text(encoding="utf-8"))
            except FileNotFoundError:
                continue
            if not isinstance(current, dict):
                raise ValueError(f"{settings}: expected a JSON object")
            if current.get("disableAllHooks"):
                raise ValueError(f"{settings}: hooks are disabled")
            configs[settings] = current
        if any(current.get("allowManagedHooksOnly") for current in configs.values()):
            if managed is None or not list(_hook_commands(configs.get(managed, {}), "PreToolUse")):
                raise ValueError("allowManagedHooksOnly requires a managed cheoyong hook")
            config = configs[managed]
        else:
            for current in configs.values():
                for event in ("PreToolUse", "PostToolUse"):
                    config["hooks"].setdefault(event, []).extend(current.get("hooks", {}).get(event, []))
        options = _hook_options(config, "PreToolUse", "pre")
        resolved = Path(options.policy)
        _, default, _, sources = _load_policy(resolved, audit_enabled=False)
        if sources:
            _check_companion(config, options)
    except (OSError, ValueError, PolicyError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        print(f"Cannot verify Claude Code hooks: {exc}", file=sys.stderr)
        return 1
    print(f"PreToolUse hook covers all tools, runs synchronously, and blocks on failure (policy default: {default.value})")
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


def _suggest(path: Path, source: Path | None) -> int:
    """Draft a deny-by-default policy from the allowed calls in an audit log."""
    seen: dict[str, list[tuple[dict, str | None]]] = {}
    try:
        redact = {
            match_arg_key(key)
            for key in _validate_audit(_load(source or _template("observe")).get("audit", {})).get("redact", [])
        }
        bundled = _load(_template("policy"))["tools"]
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
                redact.update(masked_keys(args))
                if effect == "allow" and tool and not record.get("args_omitted"):
                    context = record.get("context")
                    cwd = _root("$cwd", context) if isinstance(context, dict) else None
                    seen.setdefault(tool, []).append((args, cwd))
    except (OSError, ValueError, PolicyError, RecursionError) as exc:
        print(exc, file=sys.stderr)
        return 1
    tools: dict[str, dict] = {}
    cases: list[dict] = []
    names = {normalize_name(tool) for tool in seen}
    if "*" in names or len(names) != len(seen):
        print("Cannot draft a policy from ambiguous tool names", file=sys.stderr)
        return 1
    read_path = bundled["Read"]["args"]["file_path"]
    legacy_roots: set[str] = set()
    templates = {normalize_name(name): block for name, block in bundled.items()}
    examples: dict[type, Any] = {str: "example", bool: False, int: 0, float: 0.5, list: [], dict: {}}
    for tool, calls in sorted(seen.items()):
        rules: dict[str, dict] = {}
        fixture: dict[str, Any] = {}
        known_args = templates.get(normalize_name(tool), {}).get("args", {})
        required = {key for key, rule in known_args.items() if rule.get("required")}
        keys = sorted({key for call, _ in calls for key in call} | required)
        key_names = {match_arg_key(key) for key in keys}
        if "*" in key_names or len(key_names) != len(keys):
            print(f"Cannot draft a policy for {tool!r} from ambiguous argument names", file=sys.stderr)
            return 1
        approval = not keys
        for key in keys:
            observations = [(call[key], cwd) for call, cwd in calls if key in call]
            values = [value for value, _ in observations]
            known = known_args.get(key, {})
            types = {type(value) for value in values}
            rule: dict[str, Any] = {}
            if not values and "type" in known:
                rule["type"] = known["type"]
                fixture[key] = "example"
            if len(types) == 1 and (kind := next(iter(types))) in examples:
                rule["type"] = kind.__name__
                fixture[key] = examples[kind]
            masked = match_arg_key(key) in redact or any(
                isinstance(v, str) and any(marker in v for marker in ("<redacted>", "[REDACTED]"))
                for v in values
            )
            paths = [
                _resolved_path(os.path.dirname(value)) if isinstance(value, str) and os.path.isabs(value) else None
                for value in values
            ] if not masked else []
            path_key = "within" in known or match_arg_key(key) in {"file_path", "path"}
            if path_key or (paths and all(paths)):
                root = "$cwd"
                if paths and all(paths):
                    relative = [
                        os.path.relpath(path, cwd)
                        for path, (_, cwd) in zip(paths, observations)
                        if path is not None and cwd is not None and _contains(cwd, path)
                    ]
                    if len(relative) == len(paths):
                        common = os.path.commonpath(relative)
                        if (
                            common and common != "." and common == unicodedata.normalize("NFKC", common)
                            and not re.search(read_path["denies"], common)
                            and not any(
                                _contains(outside[5:], common) for outside in known.get("outside", [])
                                if outside.startswith("$cwd/")
                            )
                        ):
                            root += "/" + common
                    elif all(cwd is None for _, cwd in observations):
                        candidate = os.path.commonpath([path for path in paths if path is not None])
                        home = _root(str(Path.home()), {})
                        if (
                            candidate and home is not None and not _contains(candidate, home)
                            and os.path.dirname(candidate) != candidate
                            and not re.search(read_path["denies"], candidate)
                        ):
                            legacy_roots.add(candidate)
                outside = list(dict.fromkeys([*read_path["outside"], *known.get("outside", [])]))
                rule.update(type="str", within=[root], outside=outside, denies=read_path["denies"])
                fixture[key] = root
            elif not values and "allow_hosts" in known:
                rule.update(type="str", allow_hosts=known["allow_hosts"])
                fixture[key] = f'https://{known["allow_hosts"][0]}/'
            elif (
                not masked and match_arg_key(key) not in MAILBOX_ARGS and types == {str}
                and all(hosts := [_url_host(v) for v in values])
            ):
                allowed_hosts = sorted({host for host in hosts if host is not None})
                schemes = sorted({urlsplit(value).scheme for value in values})
                rule.update(allow_hosts=allowed_hosts, schemes=schemes)
                fixture[key] = f"{schemes[0]}://{allowed_hosts[0]}/"
            else:
                approval = True
            if masked:
                approval = True
            if (
                (key in required and (not masked or path_key))
                or (normalize_name(tool).startswith("mcp__") and ("within" in rule or "allow_hosts" in rule))
            ):
                rule["required"] = True
            rules[key] = rule
        tools[tool] = {"allow": True, "args": rules}
        if approval:
            tools[tool]["sensitive"] = True
        cases.append({"tool": tool, "args": fixture, "expect": "escalate" if approval else "allow"})
        for key in rules:
            if rules[key].get("required"):
                cases.append({"tool": tool, "args": {k: v for k, v in fixture.items() if k != key}, "expect": "deny"})
        unknown = "unexpected_argument"
        while match_arg_key(unknown) in key_names:
            unknown += "_"
        cases.append({"tool": tool, "args": fixture | {unknown: True}, "expect": "deny"})
    unseen = "unseen_tool"
    while unseen in names:
        unseen += "_"
    cases.append({"tool": unseen, "args": {}, "expect": "deny"})
    sys.stdout.write("# Drafted from audit traffic. Review before enforcing.\n")
    for root in sorted(legacy_roots):
        print(f"# Observed directory without project context: {json.dumps(root)}")
    sys.stdout.write(yaml.safe_dump(
        {"version": 1, "default": "deny", "audit": {"redact": sorted(redact)}, "tools": tools, "cases": cases},
        sort_keys=False,
    ))
    return 0


def _replay_check(
    wall: Cheoyong, sources: frozenset[str], sessions: set[str],
    tool: str, args: dict, context: dict,
) -> tuple[str, str]:
    raw_session = context.get("session_id")
    session = raw_session if isinstance(raw_session, str) else ""
    if sources and not session.strip():
        return "deny", "session_taint"
    result = wall.check(tool, args, {**context, "tainted": session in sessions if sources else False},
                        defer_escalation=True)
    if result.effect is not Effect.DENY and is_taint_source(tool, sources):
        sessions.add(session)
    return result.effect.value, result.policy


def _replay(
    policy: Path, audit: Path, baseline: Path | None, new_allows: bool, fail_on_new_allows: bool,
    coverage: bool = False, allow_skipped: bool = False,
) -> int:
    now = float("-inf")
    changes: Counter[tuple[str, str, str, str]] = Counter()
    examples: dict[tuple[str, str, str, str], int] = {}
    checked = skipped = 0
    number = 0
    fired: Counter[tuple[str, str, str]] = Counter()
    try:
        policies, default, _, sources = _load_policy(policy, audit_enabled=False, clock=lambda: now)
        wall = Cheoyong(policies, default=default)
        original_wall = None
        original_sources: frozenset[str] = frozenset()
        sessions: set[str] = set()
        original_sessions: set[str] = set()
        if baseline is not None:
            policies, default, _, original_sources = _load_policy(baseline, audit_enabled=False, clock=lambda: now)
            original_wall = Cheoyong(policies, default=default)
        with audit.open(encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                record = json.loads(line)
                tool, args, context = record["tool"], record["args"], record["context"]
                original = Effect(record["effect"]).value
                name = tool if isinstance(tool, str) else None
                if tool is None or any(record.get(flag) for flag in (
                    "rewritten", "args_redacted", "args_omitted", "context_redacted"
                )) or record.get("policy") == "normalization" or (
                    "args_redacted" not in record and "cheoyong_version" in record
                    and any(masked_keys(args))
                ):
                    if name is not None and (is_taint_source(name, sources) or is_taint_source(name, original_sources)):
                        print(f"{audit}:{number}: cannot reconstruct taint from a skipped source call (audit line {number})",
                              file=sys.stderr)
                        return 1
                    skipped += 1
                    continue
                if not isinstance(tool, str) or not isinstance(args, dict) or not isinstance(context, dict):
                    raise ValueError("invalid audit record")
                timestamp = datetime.fromisoformat(record["ts"].replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError("audit timestamp must include a timezone")
                now = max(now, timestamp.timestamp())
                if original_wall is not None:
                    original, _ = _replay_check(original_wall, original_sources, original_sessions, tool, args, context)
                effect, rule = _replay_check(wall, sources, sessions, tool, args, context)
                checked += 1
                fired[tool, rule, effect] += 1
                if effect != original and (not new_allows or effect == "allow"):
                    change = (tool, rule, original, effect)
                    changes[change] += 1
                    if fail_on_new_allows:
                        examples.setdefault(change, number)
    except (OSError, PolicyError, RecursionError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        print(f"Cannot replay {policy} against {audit} (audit line {number})", file=sys.stderr)
        return 1
    print(json.dumps({
        "checked": checked,
        "skipped": skipped,
        **({"coverage": [
            {"tool": tool, "policy": rule, "effect": effect, "count": count}
            for (tool, rule, effect), count in sorted(fired.items())
        ]} if coverage else {}),
        "changes": [
            {
                "tool": tool, "policy": rule, "from": before, "to": after, "count": count,
                **({"first_audit_line": examples[tool, rule, before, after]} if fail_on_new_allows else {}),
            }
            for (tool, rule, before, after), count in sorted(changes.items())
        ],
    }, indent=2))
    if fail_on_new_allows and not checked:
        print("Replay gate evaluated zero calls", file=sys.stderr)
        return 2
    if fail_on_new_allows and skipped and not allow_skipped:
        # Redacted, rewritten or omitted records are not replayed, so the gate cannot vouch for them.
        print(f"Replay gate skipped {skipped} records; pass --allow-skipped to accept", file=sys.stderr)
        return 2
    return 2 if fail_on_new_allows and changes else 0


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
    test.add_argument("--cases", type=Path, help="run a shared cases file against this policy")
    test.add_argument("--baseline", type=Path, help="also fail if a case becomes allowed compared with this policy")
    test.add_argument("--show-changes", action="store_true", help="show all decision changes and their rules with --baseline")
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
    replay.add_argument("--coverage", action="store_true",
                        help="also count calls by tool, deciding rule and effect; `tool_allowlist` or `default` means no argument rule fired")
    replay.add_argument("--new-allows", action="store_true", help="show only calls that become allowed")
    replay.add_argument(
        "--fail-on-new-allows", action="store_true",
        help="require --baseline, report audit line numbers, and exit 2 on newly allowed calls or zero evaluated calls",
    )
    replay.add_argument(
        "--allow-skipped", action="store_true",
        help="with --fail-on-new-allows, do not fail when redacted, rewritten or omitted records were skipped",
    )
    args = parser.parse_args(argv)
    if args.command == "init":
        return _init(write=args.write, observe=args.observe)
    if args.command == "doctor":
        return _doctor(args.cwd)
    if args.command == "replay":
        if args.fail_on_new_allows and args.baseline is None:
            replay.error("--fail-on-new-allows requires --baseline")
        return _replay(
            args.path, args.audit, args.baseline, args.new_allows or args.fail_on_new_allows,
            args.fail_on_new_allows, args.coverage, args.allow_skipped,
        )
    if args.command == "audit":
        return _audit(args.path)
    if args.command == "suggest":
        return _suggest(args.path, args.from_policy)
    if args.command == "test":
        if args.show_changes and args.baseline is None:
            test.error("--show-changes requires --baseline")
        return _run_cases(args.path, args.cwd, args.baseline, args.cases, args.show_changes)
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
