import io
import json
from pathlib import Path

import pytest

from cheoyong.hook import main

POLICY = str(Path(__file__).parents[1] / "examples" / "claude-code" / "policy.yaml")


def run(monkeypatch, capsys, stdin: str, policy: str = POLICY):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = main(["--policy", policy])
    out = capsys.readouterr()
    return code, out.out, out.err


def event(tool, **tool_input):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "session_id": "s"})


def test_allowed_call_exits_zero_silently(monkeypatch, capsys) -> None:
    code, out, err = run(monkeypatch, capsys, event("Glob", pattern="**/*.py"))
    assert (code, out, err) == (0, "", "")


@pytest.mark.parametrize(
    ("tool", "tool_input", "policy"),
    [
        ("Bash", {"command": "rm -rf /"}, "arg_rules:bash.command"),
        ("Bash", {"command": "ls", "dangerouslyDisableSandbox": True}, "arg_rules:bash.dangerouslydisablesandbox"),
        ("Write", {"file_path": "/home/you/src/../x", "content": ""}, "arg_rules:write.file_path"),
        ("WebFetch", {"url": "https://evil.example/", "prompt": ""}, "arg_rules:webfetch.url"),
        ("mcp__mail__send", {}, "default"),
    ],
)
def test_denied_call_exits_two_with_reason(monkeypatch, capsys, tool, tool_input, policy) -> None:
    code, out, err = run(monkeypatch, capsys, event(tool, **tool_input))
    assert code == 2
    assert out == ""
    assert f"denied by {policy}:" in err


def test_sensitive_tool_asks_claude_code_permission_prompt(monkeypatch, capsys) -> None:
    code, out, _ = run(monkeypatch, capsys, event("Task", prompt="x"))
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


@pytest.mark.parametrize(
    ("stdin", "policy"),
    [
        pytest.param("not json", POLICY, id="bad-json"),
        pytest.param('{"tool_name": "Bash"}', POLICY, id="missing-tool-input"),
        pytest.param(event("Bash", command="ls"), "/nonexistent.yaml", id="missing-policy"),
    ],
)
def test_errors_block_with_exit_two(monkeypatch, capsys, stdin, policy) -> None:
    code, _, err = run(monkeypatch, capsys, stdin, policy)
    assert code == 2
    assert "hook error, blocking" in err


def test_redaction_blocks_because_hook_cannot_rewrite_input(monkeypatch, capsys, tmp_path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\ntools:\n  '*':\n    args:\n"
        "      '*': {denies: SECRET, on_violation: redact}\n"
    )
    code, _, err = run(monkeypatch, capsys, event("Bash", command="echo SECRET"), str(policy))
    assert code == 2
    assert "rewrote the input" in err


RATE_POLICY = (
    "version: 1\ndefault: allow\ntools:\n"
    "  Bash:\n    rate_limit: {max: 2, per_seconds: 60, key: [session_id]}\n"
)


def test_rate_limit_persists_across_hook_invocations(monkeypatch, capsys, tmp_path) -> None:
    # Each main() builds a fresh engine, as each hook process does.
    policy = tmp_path / "p.yaml"
    policy.write_text(RATE_POLICY)
    state = ["--state-dir", str(tmp_path / "state")]
    codes = []
    for _ in range(3):
        monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="ls")))
        codes.append(main(["--policy", str(policy), *state]))
    assert codes == [0, 0, 2]
    assert "denied by rate_limit:bash" in capsys.readouterr().err


def test_declined_ask_keeps_rate_limit_slot_until_post_hook(monkeypatch, capsys, tmp_path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\ntools:\n"
        "  Bash:\n    sensitive: true\n    rate_limit: {max: 1, per_seconds: 60}\n"
    )
    flags = ["--policy", str(policy), "--state-dir", str(tmp_path / "state")]

    def pre():
        monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="ls")))
        code = main(flags)
        return code, capsys.readouterr().out

    def post():
        payload = json.loads(event("Bash", command="ls")) | {"hook_event_name": "PostToolUse"}
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        assert main(flags) == 0

    for _ in range(2):  # declined prompts never reach PostToolUse
        code, out = pre()
        assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    post()  # approved and ran
    assert pre()[0] == 2


def test_rate_limit_state_error_blocks(monkeypatch, capsys, tmp_path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(RATE_POLICY)
    not_a_dir = tmp_path / "file"
    not_a_dir.write_text("")
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="ls")))
    assert main(["--policy", str(policy), "--state-dir", str(not_a_dir)]) == 2
    assert "denied by state_error" in capsys.readouterr().err


def test_corrupt_rate_limit_state_blocks(monkeypatch, capsys, tmp_path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(RATE_POLICY)
    (tmp_path / "rate_limit.json").write_text("{not json")
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="ls")))
    assert main(["--policy", str(policy), "--state-dir", str(tmp_path)]) == 2


@pytest.mark.parametrize("tool", ["Grep", "Glob"])
def test_project_search_denies_private_path(monkeypatch, capsys, tmp_path, tool):
    monkeypatch.setenv("HOME", str(tmp_path))
    for path in ("~/.ssh", str(tmp_path / ".ssh")):
        payload = json.loads(event(tool, path=path, pattern="example"))
        code, _, err = run(monkeypatch, capsys, json.dumps({**payload, "cwd": str(tmp_path)}))
        assert code == 2
        assert f"arg_rules:{tool.casefold()}.path" in err


@pytest.mark.parametrize("directory", [".ssh", ".ssh-fixture"])
def test_project_read_denies_symlink_to_private_path(monkeypatch, capsys, tmp_path, directory):
    protected = tmp_path / directory
    protected.mkdir()
    target = protected / "fixture.txt"
    target.write_text("fixture")
    alias = tmp_path / "alias.txt"
    alias.symlink_to(target)
    payload = json.loads(event("Read", file_path=str(alias)))
    assert run(monkeypatch, capsys, json.dumps({**payload, "cwd": str(tmp_path)}))[0] == 2


def test_write_uses_project_cwd(monkeypatch, capsys, tmp_path):
    payload = json.loads(event("Write", file_path=str(tmp_path / "draft.txt"), content="test"))
    assert run(monkeypatch, capsys, json.dumps({**payload, "cwd": str(tmp_path)}))[0] == 0
    assert run(monkeypatch, capsys, json.dumps(payload))[0] == 2


@pytest.mark.parametrize("sensitive", [False, True])
def test_opt_in_rewrites_and_preserves_pending_approval(
    monkeypatch, capsys, tmp_path, sensitive
):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        RATE_POLICY
        + f"    sensitive: {str(sensitive).lower()}\n"
        + "    args:\n      command: {denies: FIXTURE, on_violation: redact}\n"
    )
    audit = tmp_path / "log.jsonl"
    flags = ["--policy", str(policy), "--state-dir", str(tmp_path), "--audit", str(audit)]

    def invoke(*extra):
        monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="echo FIXTURE")))
        code = main([*flags, *extra])
        return code, capsys.readouterr()

    assert invoke()[0] == 2
    for _ in range(2):
        code, output = invoke("--rewrite-input")
        assert code == 0
        result = json.loads(output.out)["hookSpecificOutput"]
        assert result["updatedInput"] == {"command": "echo [REDACTED]"}
        assert result.get("permissionDecision") == ("ask" if sensitive else None)
    # Allowed calls consume quota at once; deferred prompts wait for PostToolUse.
    assert invoke("--rewrite-input")[0] == (0 if sensitive else 2)
    records = [json.loads(line) for line in audit.read_text().splitlines()]
    assert records[0]["effect"] == "deny"
    assert records[1]["effect"] == ("escalate" if sensitive else "allow")
    assert records[-1]["policy"].startswith("sensitive" if sensitive else "rate_limit")
    assert records[1]["approved"] is None
    assert "FIXTURE" not in audit.read_text()


def test_example_settings_hook_subprocess(tmp_path):
    import shlex
    import subprocess
    import sys
    from pathlib import Path

    example = Path(__file__).resolve().parents[1] / "examples/claude-code"
    settings = json.loads((example / "settings.json").read_text())
    hook = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    command = shlex.split(hook["command"])
    assert hook["onFailure"] == "block"
    assert command[0].endswith("/cheoyong-hook")
    command[command.index("--policy") + 1] = str(example / "policy.yaml")
    command[command.index("--audit") + 1] = str(tmp_path / "audit.jsonl")
    argv = [sys.executable, "-m", "cheoyong.hook", *command[1:], "--state-dir", str(tmp_path)]
    for tool, args, status in (
        ("Glob", {"pattern": "**/*.py"}, 0),
        ("Write", {"file_path": str(tmp_path / ".git" / "hooks" / "pre-commit")}, 2),
        ("Agent", {}, 0),
    ):
        payload = {**json.loads(event(tool, **args)), "cwd": str(tmp_path)}
        result = subprocess.run(argv, input=json.dumps(payload), text=True, capture_output=True)
        assert result.returncode == status
        if tool == "Agent":
            assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
        else:
            assert result.stdout == ""
        if status == 2:
            assert "denied by arg_rules:write.file_path" in result.stderr
        else:
            assert result.stderr == ""


def test_hook_caps_bytes_before_decoding(monkeypatch, capsys):
    monkeypatch.setattr("cheoyong.hook.MAX_EVENT_BYTES", 16)
    code, stdout, stderr = run(monkeypatch, capsys, event("Read", file_path="/demo"))
    assert code == 2 and not stdout and "hook error, blocking" in stderr


def test_hook_denies_oversized_tool_name(monkeypatch, capsys):
    from cheoyong.types import MAX_TOOL_NAME_LENGTH

    code, _, stderr = run(monkeypatch, capsys, event("x" * (MAX_TOOL_NAME_LENGTH + 1)))
    assert code == 2 and "normalization" in stderr


def test_shadow_mode_reports_but_never_blocks(monkeypatch, capsys, tmp_path) -> None:
    audit = tmp_path / "a.jsonl"
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="rm -rf /")))
    code = main(["--policy", POLICY, "--shadow", "--audit", str(audit), "--state-dir", str(tmp_path)])
    out = capsys.readouterr()
    assert (code, out.out) == (0, "")
    assert "would deny" in out.err
    assert json.loads(audit.read_text().splitlines()[0])["effect"] == "deny"


@pytest.mark.parametrize(("flags", "status"), [([], 2), (["--shadow"], 0)])
def test_policy_error_names_invalid_key(monkeypatch, capsys, tmp_path, flags, status):
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault: deny\ntools: {Bash: {bogus: true}}\n")
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="ls")))
    assert main(["--policy", str(policy), *flags]) == status
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "policy error: tools.Bash.bogus: unknown key" in captured.err


@pytest.mark.parametrize(("payload", "message"), [
    ('{"tool_input": {}}', "KeyError: 'tool_name'"),
    ('{"tool_name": "Read"}', "KeyError: 'tool_input'"),
    ('{"private": "fixture-private",', "JSONDecodeError: malformed JSON"),
    ('["fixture-private"]', "TypeError: expected an event object"),
    ('"fixture-private"', "ValueError: hook event exceeds 8 MiB"),
])
def test_hook_reports_sanitized_event_errors(payload, message, monkeypatch, capsys):
    if "exceeds" in message:
        monkeypatch.setattr("cheoyong.hook.MAX_EVENT_BYTES", 4)
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    assert main(["--policy", POLICY]) == 2
    output = capsys.readouterr()
    assert message in output.err
    assert "fixture-private" not in output.err


TAINT_POLICY = """\
version: 1
default: allow
taint:
  sources: [WebFetch]
tools:
  Bash:
    when_tainted: deny
  Write:
    when_tainted: ask
"""


def test_taint_blocks_outbound_tools_after_untrusted_read(monkeypatch, capsys, tmp_path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(TAINT_POLICY)

    def go(phase: str, stdin: str):
        payload = json.loads(stdin)
        payload["hook_event_name"] = {"pre": "PreToolUse", "post": "PostToolUse"}[phase]
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        code = main(["--policy", str(policy), "--state-dir", str(tmp_path / "st"), "--phase", phase])
        out = capsys.readouterr()
        return code, out.out, out.err

    assert go("pre", event("Bash", command="ls"))[0] == 0
    assert go("post", event("Read", file_path="/x"))[0] == 0  # not a source
    assert go("pre", event("Bash", command="ls"))[0] == 0
    assert go("post", event("WebFetch", url="https://example.com"))[0] == 0
    code, _, err = go("pre", event("Bash", command="ls"))
    assert code == 2 and "when_tainted:bash" in err
    code, out, _ = go("pre", event("Write", file_path="/x", content=""))
    assert code == 0 and '"permissionDecision": "ask"' in out
    assert go("pre", event("Read", file_path="/x"))[0] == 0
    other = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}, "session_id": "other"})
    assert go("pre", other)[0] == 0  # taint is per session


@pytest.mark.parametrize("escalated", [False, True])
def test_taint_persistence_failure_audits_denial(monkeypatch, tmp_path, escalated):
    policy = tmp_path / "p.yaml"
    policy.write_text(TAINT_POLICY + ("  WebFetch: {sensitive: true}\n" if escalated else ""))
    log = tmp_path / "audit.jsonl"

    def fail_mark(self, session):
        raise OSError("fixture-private")

    monkeypatch.setattr("cheoyong.hook.TaintStore.mark", fail_mark)
    monkeypatch.setattr("sys.stdin", io.StringIO(event("WebFetch", url="https://example.com")))
    assert main(["--policy", str(policy), "--state-dir", str(tmp_path), "--audit", str(log)]) == 2
    record, = map(json.loads, log.read_text().splitlines())
    assert record["effect"] == "deny"
    assert record["error"] == "OSError"
    assert record["escalated"] is escalated
    assert "fixture-private" not in log.read_text()


def test_when_tainted_requires_sources(tmp_path) -> None:
    from cheoyong.loader import load_policy_file
    from cheoyong.types import PolicyError

    policy = tmp_path / "p.yaml"
    policy.write_text("version: 1\ndefault: allow\ntools:\n  Bash:\n    when_tainted: deny\n")
    with pytest.raises(PolicyError, match="taint.sources"):
        load_policy_file(policy)


@pytest.mark.parametrize("phase", [None, "Other", "PreToolUse"])
def test_post_flag_cannot_disable_pre_enforcement(monkeypatch, capsys, phase):
    payload = json.loads(event("Bash", command="git status"))
    payload["hook_event_name"] = phase
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert main(["--policy", POLICY, "--phase", "post"]) == 2
    assert "hook event phase" in capsys.readouterr().err


@pytest.mark.parametrize("session", [None, "", "  ", 42])
def test_hook_requires_valid_session_with_taint(monkeypatch, capsys, tmp_path, session):
    policy = tmp_path / "p.yaml"
    policy.write_text(TAINT_POLICY)
    payload = json.loads(event("Bash", command="git status"))
    if session is None:
        del payload["session_id"]
    else:
        payload["session_id"] = session
    assert run(monkeypatch, capsys, json.dumps(payload), str(policy))[0] == 2


def test_source_taints_before_oversized_post_event(monkeypatch, capsys, tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text(TAINT_POLICY)
    flags = ["--policy", str(policy), "--state-dir", str(tmp_path)]
    monkeypatch.setattr("cheoyong.hook.MAX_EVENT_BYTES", 512)
    source = event("WebFetch", url="https://example.org")
    monkeypatch.setattr("sys.stdin", io.StringIO(source))
    assert main(flags) == 0
    post = json.loads(source) | {"hook_event_name": "PostToolUse", "tool_response": "x" * 512}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(post)))
    assert main(flags) == 2
    assert "exceeds" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="git status")))
    assert main(flags) == 2
    assert "when_tainted:bash" in capsys.readouterr().err


@pytest.fixture
def subagent_hook_context():
    # Claude Code shares the session ID and identifies the subagent separately.
    return {
        "session_id": "s",
        "agent_id": "a1b2c3",
        "agent_type": "Explore",
        "transcript_path": "/home/fixture/.claude/projects/fixture/s.jsonl",
    }


@pytest.mark.parametrize("source_is_child", [False, True])
def test_mcp_source_shares_taint_between_parent_and_subagent(
    monkeypatch, capsys, tmp_path, subagent_hook_context, source_is_child,
):
    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\ntaint: {sources: ['mcp__docs__*']}\n"
        "tools: {'mcp__files__*': {when_tainted: deny}}\n"
    )
    flags = ["--policy", str(policy), "--state-dir", str(tmp_path)]
    source = json.loads(event("mcp__docs__read"))
    outbound = json.loads(event("mcp__files__write"))
    (source if source_is_child else outbound).update(subagent_hook_context)

    def go(payload):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        return main(flags)

    assert go(outbound) == 0
    assert go(source) == 0
    assert go(outbound) == 2
    assert "when_tainted:mcp__files__*" in capsys.readouterr().err


def test_hook_rejects_malformed_persisted_taint(monkeypatch, capsys, tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text(TAINT_POLICY)
    (tmp_path / "taint.json").write_text(json.dumps({"s": "true"}))
    monkeypatch.setattr("sys.stdin", io.StringIO(event("Bash", command="git status")))
    assert main(["--policy", str(policy), "--state-dir", str(tmp_path)]) == 2
    assert "malformed taint state" in capsys.readouterr().err


def test_example_web_search_taints_before_next_call(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("CHEOYONG_STATE_DIR", str(tmp_path))
    assert run(monkeypatch, capsys, event("WebSearch", query="Python documentation")) == (0, "", "")
    code, out, _ = run(monkeypatch, capsys, event("WebFetch", url="https://docs.python.org/"))
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_example_bash_asks_so_regex_bypasses_are_prompted(monkeypatch, capsys) -> None:
    code, out, _ = run(monkeypatch, capsys, event("Bash", command="rm -r -f ~"))
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_example_enforcing_redact_covers_observe_redact():
    import yaml

    example = Path(__file__).resolve().parents[1] / "examples/claude-code"
    load = lambda name: set(yaml.safe_load((example / name).read_text())["audit"]["redact"])
    assert load("observe.yaml") <= load("policy.yaml")
