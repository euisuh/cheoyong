import json
from pathlib import Path

import pytest

from cheoyong.__main__ import main


def test_check_reports_decision_without_auditing(tmp_path, capsys):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\ndefault: deny\naudit: {path: audit.jsonl}\n"
        "tools: {read: {allow: true}, push: {allow: true, sensitive: true}}\n"
    )
    for tool, effect, status in (("read", "allow", 0), ("push", "escalate", 2), ("other", "deny", 2)):
        assert main(["check", str(policy), tool, "{}"]) == status
        assert json.loads(capsys.readouterr().out)["effect"] == effect
    assert not (tmp_path / "audit.jsonl").exists()


def test_test_command_runs_cases(tmp_path, capsys):
    policy = tmp_path / "policy.yaml"
    body = (
        "version: 1\ndefault: deny\ntools: {read: {allow: true}}\n"
        "cases:\n  - {tool: read, expect: allow}\n  - {tool: other, args: {a: 1}, expect: deny}\n"
    )
    policy.write_text(body)
    assert main(["test", str(policy)]) == 0
    assert "2/2 cases passed" in capsys.readouterr().out
    policy.write_text(body.replace("expect: deny", "expect: allow"))
    assert main(["test", str(policy)]) == 2
    assert "FAIL other" in capsys.readouterr().out
    policy.write_text(body.replace("expect: deny", "expect: maybe"))
    assert main(["test", str(policy)]) == 1


def test_empty_cases_exit_nonzero(tmp_path, capsys):
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault: deny\n")
    assert main(["test", str(policy)]) == 2
    assert "No policy cases found" in capsys.readouterr().err


def test_init_prints_hook_and_preserves_settings_and_policy(tmp_path, monkeypatch, capsys):
    import shlex
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    hook = tmp_path / "bin with spaces" / "cheoyong-hook"
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda name: str(hook))
    directory = tmp_path / ".claude"
    directory.mkdir()
    settings = directory / "settings.json"
    settings.write_text('{"existing": true}')
    assert main(["init"]) == 0
    output = json.loads(capsys.readouterr().out)
    entry = output["hooks"]["PreToolUse"][0]["hooks"][0]
    policy = directory / "cheoyong-policy.yaml"
    assert shlex.split(entry["command"])[:3] == [str(hook), "--policy", str(policy)]
    assert entry["onFailure"] == "block"
    assert main(["test", str(policy), "--cwd", str(tmp_path)]) == 0
    policy.write_text("# customized")
    assert main(["init"]) == 0
    assert policy.read_text() == "# customized"
    assert settings.read_text() == '{"existing": true}'


def test_audit_summarizes_without_printing_arguments(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    entries = [
        {"tool": "Write", "effect": "deny", "policy": "rate_limit:write", "context": {"session_id": "A"}},
        {"tool": "Read", "effect": "allow", "policy": "default", "context": {"session_id": "B"}},
        {"tool": "Write", "effect": "escalate", "policy": "sensitive:write", "context": {"session_id": "A"}},
    ]
    path.write_text("\n".join(json.dumps(entry | {"args": {"data": "CANARY"}}) for entry in entries))
    assert main(["audit", str(path)]) == 0
    output = capsys.readouterr().out
    assert "CANARY" not in output
    first, second = json.loads(output)
    assert first["tools"] == {"Write": 2}
    assert first["effects"] == {"deny": 1, "escalate": 1, "escalated": 1}
    assert first["denies_by_policy"] == {"rate_limit:write": 1}
    assert second["session_id"] == "B"


def test_suggest_drafts_policy_that_passes_its_own_cases(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    rows = [
        {"tool": "Read", "effect": "allow", "args": {"file_path": "/p/src/a.py"}},
        {"tool": "Read", "effect": "allow", "args": {"file_path": "/p/src/b/c.py"}},
        {"tool": "Read", "effect": "deny", "args": {"file_path": "/etc/passwd"}},
        {"tool": "WebFetch", "effect": "allow", "args": {"url": "https://docs.python.org/3/"}},
        {"tool": "Bash", "effect": "allow", "args": {"command": "<redacted>"}},
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert main(["suggest", str(log)]) == 0
    out = capsys.readouterr().out
    assert "/p/src" in out and "docs.python.org" in out and "/etc" not in out
    policy = tmp_path / "policy.yaml"
    policy.write_text(out)
    assert main(["test", str(policy)]) == 0
    assert main(["check", str(policy), "Read", '{"file_path": "/etc/passwd"}']) == 2


def test_init_write_preserves_settings_and_installs_observe_once(tmp_path, monkeypatch):
    from pathlib import Path
    import shlex

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    directory = tmp_path / ".claude"
    directory.mkdir()
    settings = directory / "settings.json"
    original = {"permissions": {"deny": ["Bash"]}, "hooks": {"PreToolUse": [
        {"matcher": "Read", "hooks": [{"type": "command", "command": "other-hook"}]},
    ]}}
    settings.write_text(json.dumps(original))
    assert main(["init", "--observe", "--write"]) == 0
    assert main(["init", "--observe", "--write"]) == 0
    merged = json.loads(settings.read_text())
    assert merged["permissions"] == original["permissions"]
    existing, added = merged["hooks"]["PreToolUse"]
    assert existing == original["hooks"]["PreToolUse"][0]
    policy = shlex.split(added["hooks"][0]["command"])[2]
    assert Path(policy).name == "cheoyong-observe.yaml"
    assert json.loads(settings.with_suffix(".json.bak").read_text()) == original
    assert main(["test", policy]) == 0
    assert main(["check", policy, "Unlisted", "{}"]) == 0


def test_suggest_uses_synthetic_values(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps({"tool": "Fetch", "effect": "allow", "args": {
        "url": "https://u:fixture-password@example.org/private?token=fixture-token",
        "payload": {"password": "fixture-nested"},
        "file": "/project/fixture-file",
    }}))
    assert main(["suggest", str(log)]) == 0
    draft = capsys.readouterr().out
    assert "fixture-" not in draft
    assert "https://example.org/" in draft
    assert "/project" in draft
    policy = tmp_path / "draft.yaml"
    policy.write_text(draft)
    assert main(["test", str(policy)]) == 0


def test_replay_compares_decisions_at_original_intervals_without_writes(tmp_path, capsys):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\ndefault: deny\naudit: {path: candidate.jsonl}\n"
        "tools: {Read: {allow: true, rate_limit: {max: 1, per_seconds: 3}}}\n"
    )
    log = tmp_path / "audit.jsonl"
    rows = [
        {"ts": f"2026-01-01T12:00:0{second}Z", "context": {}, "effect": "allow",
         "tool": "Read", "args": {}}
        for second in (0, 1, 6, 7)
    ]
    rows[-1]["args_redacted"] = True
    original = "\n".join(map(json.dumps, rows))
    log.write_text(original)
    assert main(["replay", str(policy), str(log)]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "checked": 3, "skipped": 1,
        "changes": [{"tool": "Read", "policy": "rate_limit:read", "from": "allow", "to": "deny", "count": 1}],
    }
    assert log.read_text() == original
    assert not (tmp_path / "candidate.jsonl").exists()


def test_cwd_expansion_reaches_nested_case_args(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\n"
        "tools: {Read: {args: {files: {denies: '^/'}}}}\n"
        "cases: [{tool: Read, args: {files: [{path: $cwd/notes.txt}]}, expect: deny}]\n"
    )
    assert main(["test", str(policy), "--cwd", str(tmp_path)]) == 0


def test_init_refuses_invalid_policy_before_writing_settings(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    directory = tmp_path / ".claude"
    directory.mkdir()
    (directory / "cheoyong-observe.yaml").write_text("version: 1\ndefault: observe\n")
    assert main(["init", "--observe", "--write"]) == 1
    assert "default" in capsys.readouterr().err
    assert not (directory / "settings.json").exists()


def test_doctor_runs_cases_from_installed_policy(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    assert main(["init", "--observe", "--write"]) == 0
    assert main(["doctor"]) == 0
    assert "1/1 cases passed" in capsys.readouterr().out


@pytest.mark.parametrize("filename", ["settings.json", "settings.local.json"])
def test_doctor_checks_project_settings(tmp_path, monkeypatch, capsys, filename):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    monkeypatch.setattr("cheoyong.__main__._managed_settings_path", lambda: None)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    assert main(["init", "--observe", "--write"]) == 0
    project_settings = tmp_path / ".claude" / filename
    project_settings.parent.mkdir()
    project_settings.write_text('{"disableAllHooks": true}')
    assert main(["doctor", "--cwd", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert str(project_settings) in captured.err
    assert "covers all tools" not in captured.out


def test_doctor_requires_managed_hook_when_restricted(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    managed = tmp_path / "managed-settings.json"
    monkeypatch.setattr("cheoyong.__main__._managed_settings_path", lambda: managed)
    assert main(["init", "--write"]) == 0
    managed.write_text('{"allowManagedHooksOnly": true}')
    assert main(["doctor", "--cwd", str(tmp_path)]) == 1
    assert "allowManagedHooksOnly" in capsys.readouterr().err
    config = json.loads((tmp_path / ".claude/settings.json").read_text())
    managed.write_text(json.dumps(config | {"allowManagedHooksOnly": True}))
    assert main(["doctor", "--cwd", str(tmp_path)]) == 0
    managed.write_text(json.dumps(config | {"disableAllHooks": True}))
    assert main(["doctor", "--cwd", str(tmp_path)]) == 1
    assert str(managed) in capsys.readouterr().err


def test_check_help_lists_only_check_options(capsys):
    import pytest

    with pytest.raises(SystemExit) as error:
        main(["check", "--help"])
    assert error.value.code == 0
    help_text = capsys.readouterr().out
    assert "cheoyong check" in help_text and "POLICY" in help_text
    assert "--observe" not in help_text


def test_suggest_preserves_observation_redactions(tmp_path, capsys):
    from cheoyong import Cheoyong

    source = tmp_path / "observe.yaml"
    source.write_text("version: 1\ndefault: allow\naudit: {redact: [internal_note]}\n")
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps({"tool": "Bash", "effect": "allow", "args": {
        "command": "<redacted>", "meta": {"nested_note": "<redacted>"},
    }}))
    assert main(["suggest", str(log), "--from-policy", str(source)]) == 0
    draft = tmp_path / "draft.yaml"
    draft.write_text(capsys.readouterr().out)
    wall = Cheoyong.from_file(str(draft))
    wall.check("Bash", {"command": "test", "internal_note": "private", "meta": {"nested_note": "private"}})
    assert wall.audit.records[0]["args"] == {
        "command": "<redacted>", "internal_note": "<redacted>", "meta": {"nested_note": "<redacted>"},
    }


def test_replay_surfaces_new_allows_against_a_baseline(tmp_path, capsys):
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text("version: 1\ndefault: deny\ntools: {Read: {allow: true}}\n")
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text("version: 1\ndefault: deny\ntools: {Write: {allow: true}}\n")
    log = tmp_path / "audit.jsonl"
    rows = [
        {"ts": "2026-01-01T12:00:00Z", "context": {}, "effect": "allow", "tool": tool, "args": {}}
        for tool in ("Read", "Write")
    ]
    log.write_text("\n".join(map(json.dumps, rows)))
    assert main(["replay", str(candidate), str(log), "--baseline", str(baseline), "--new-allows"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "checked": 2, "skipped": 0,
        "changes": [{"tool": "Read", "policy": "tool_allowlist", "from": "deny", "to": "allow", "count": 1}],
    }


def test_suggest_scopes_paths_and_requires_review_for_redacted_command(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    import yaml

    home = tmp_path / "home"
    project = home / "project"
    monkeypatch.setattr(Path, "home", lambda: home)
    log = tmp_path / "observe.jsonl"
    rows = [
        {"tool": "Bash", "effect": "allow", "args": {"command": "<redacted>"}},
        {"tool": "Read", "effect": "allow", "args": {"file_path": str(project / "main.py")}},
        {"tool": "Read", "effect": "allow", "args": {"file_path": str(home / ".ssh/config")}},
    ]
    log.write_text("\n".join(map(json.dumps, rows)))
    assert main(["suggest", str(log)]) == 0
    draft = capsys.readouterr().out
    rules = yaml.safe_load(draft)["tools"]
    path_rule = rules["Read"]["args"]["file_path"]
    assert path_rule["within"] == ["$cwd"]
    assert "~/.ssh" in path_rule["outside"] and "denies" in path_rule
    assert rules["Bash"]["args"] == {"command": {"type": "str"}}
    assert rules["Bash"]["sensitive"] is True
    policy = tmp_path / "draft.yaml"
    policy.write_text(draft)
    assert main(["test", str(policy), "--cwd", str(project)]) == 0
    args = json.dumps({"command": "echo sample", "dangerouslyDisableSandbox": True})
    assert main(["check", str(policy), "Bash", args]) == 2
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["effect"] == "deny"


def test_doctor_reports_unsafe_hook_configuration(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    assert main(["init", "--write"]) == 0
    settings = tmp_path / ".claude/settings.json"
    original = settings.read_text()
    for change, message in [
        ({"matcher": "Read"}, "matcher must cover"),
        ({"if": "Read"}, "matcher must cover"),
        ({"async": True}, "synchronously"),
        ({"onFailure": None}, "onFailure"),
        ({"flags": " --shadow"}, "shadow mode"),
        ({"flags": " --phase post"}, "mismatched --phase"),
    ]:
        config = json.loads(original)
        group = config["hooks"]["PreToolUse"][0]
        hook = group["hooks"][0]
        if "matcher" in change:
            group.update(change)
        elif "flags" in change:
            hook["command"] += change["flags"]
        else:
            hook.update(change)
        settings.write_text(json.dumps(config))
        assert main(["doctor"]) == 1
        out = capsys.readouterr()
        assert message in out.err
        assert "cases passed" not in out.out


def test_replay_ci_gate_reports_first_line_and_skips_omitted_input(tmp_path, capsys):
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text("version: 1\ndefault: deny\ntools: {Read: {allow: true}}\n")
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text("version: 1\ndefault: deny\n")
    log = tmp_path / "audit.jsonl"
    record = {"ts": "2026-01-01T12:00:00Z", "context": {}, "effect": "deny",
              "tool": "Read", "args": {}}
    log.write_text("\n".join(map(json.dumps, [record | {"args_omitted": True}, record, record])))
    flags = [str(log), "--baseline", str(baseline), "--fail-on-new-allows"]
    assert main(["replay", str(candidate), *flags]) == 2
    result = json.loads(capsys.readouterr().out)
    assert (result["checked"], result["skipped"]) == (2, 1)
    assert result["changes"] == [{
        "tool": "Read", "policy": "tool_allowlist", "from": "deny", "to": "allow",
        "count": 2, "first_audit_line": 2,
    }]
    assert main(["replay", str(baseline), *flags]) == 2  # skipped record, gate cannot vouch
    assert main(["replay", str(baseline), *flags, "--allow-skipped"]) == 0


def test_replay_gate_requires_evaluated_calls_and_accepts_literal_markers(tmp_path, capsys):
    from cheoyong.audit import AuditLog

    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault: allow\n")
    log = tmp_path / "audit.jsonl"
    command = ["replay", str(policy), str(log), "--baseline", str(policy), "--fail-on-new-allows"]
    record = {"ts": "2026-01-01T12:00:00Z", "context": {}, "effect": "allow", "cheoyong_version": "0.2.0",
              "tool": "Write", "args": {"content": "fixture value"}}
    log.touch()
    assert main(command) == 2
    assert json.loads(capsys.readouterr().out)["checked"] == 0
    AuditLog(log, redact=["content"]).write(record)
    with log.open("a") as file:
        file.write(json.dumps(record | {"args": {"content": "<redacted>"}}) + "\n")
    assert main(command) == 2
    result = json.loads(capsys.readouterr().out)
    assert (result["checked"], result["skipped"]) == (0, 2)
    AuditLog(log).write(record | {"args": {"content": "<redacted>", "title": "[REDACTED]"}})
    assert main(command) == 2  # 2 skipped records
    capsys.readouterr()
    assert main([*command, "--allow-skipped"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["checked"], result["skipped"]) == (1, 2)


def test_doctor_requires_matching_post_hook_for_taint(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("cheoyong.__main__.shutil.which", lambda _: "/bin/cheoyong-hook")
    assert main(["init", "--write"]) == 0
    settings = tmp_path / ".claude/settings.json"
    original = settings.read_text()
    assert main(["doctor"]) == 0
    for change in ("missing", "duplicate", "policy", "state", "phase"):
        config = json.loads(original)
        hooks = config["hooks"]
        post = hooks["PostToolUse"]
        if change == "missing":
            del hooks["PostToolUse"]
        elif change == "duplicate":
            post.extend(post[:])
        else:
            post[0]["hooks"][0]["command"] += {
                "policy": " --policy other.yaml",
                "state": " --state-dir other-state",
                "phase": " --phase pre",
            }[change]
        settings.write_text(json.dumps(config))
        assert main(["doctor"]) == 1
        assert "PostToolUse" in capsys.readouterr().err


@pytest.mark.parametrize(("pattern", "source_tool"), [
    ("WebFetch", "WebFetch"), ("'mcp__docs__*'", "mcp__docs__read"),
])
def test_replay_reconstructs_each_policys_sessions(tmp_path, capsys, pattern, source_tool):
    baseline = tmp_path / "base.yaml"
    candidate = tmp_path / "candidate.yaml"
    policy = """\
version: 1
default: allow
taint: {sources: [WebFetch]}
tools: {Bash: {when_tainted: deny}}
"""
    baseline.write_text(policy.replace("WebFetch", pattern))
    candidate.write_text(policy.replace("[WebFetch]", "[WebSearch]"))
    log = tmp_path / "audit.jsonl"
    record = {"ts": "2026-01-01T12:00:00Z", "args": {}}
    source = record | {"tool": source_tool, "effect": "allow", "context": {"session_id": "a", "tainted": False}}
    outbound = record | {"tool": "Bash", "effect": "deny", "context": {"session_id": "a", "tainted": True}}
    other = outbound | {"effect": "allow", "context": {"session_id": "b", "tainted": True}}
    log.write_text("\n".join(map(json.dumps, [source, outbound, other])))
    flags = ["replay", str(candidate), str(log), "--baseline", str(baseline), "--fail-on-new-allows"]
    assert main(flags) == 2
    assert [(row["tool"], row["first_audit_line"], row["count"])
            for row in json.loads(capsys.readouterr().out)["changes"]] == [("Bash", 2, 1)]
    log.write_text("\n".join(map(json.dumps, [source | {"args_omitted": True}, outbound])))
    assert main(flags) == 1
    assert "audit line 1" in capsys.readouterr().err


def test_cases_use_session_context_and_check_baseline(tmp_path, capsys):
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text("""\
version: 1
default: allow
tools:
  Read:
    rate_limit: {max: 1, per_seconds: 60, key: [session_id]}
cases:
  - {tool: Read, context: {session_id: a}, expect: allow}
  - {tool: Read, context: {session_id: b}, expect: allow}
  - {tool: Read, context: {session_id: a}, expect: deny}
""")
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text("version: 1\ndefault: deny\n")
    flags = ["test", str(candidate)]
    assert main(flags) == 0
    assert main([*flags, "--baseline", str(baseline)]) == 2
    output = capsys.readouterr().out
    assert "3/3 cases passed" in output
    assert "NEW ALLOW case 1 (Read): deny -> allow" in output
    assert "NEW ALLOW case 2 (Read): deny -> allow" in output
    assert "NEW ALLOW case 3" not in output


def test_suggest_requires_read_path_and_uses_project_relative_roots(tmp_path, capsys):
    import yaml

    log = tmp_path / "audit.jsonl"
    project = tmp_path / "first"
    log.write_text(json.dumps({
        "tool": "Read", "effect": "allow", "context": {"cwd": str(project)},
        "args": {"file_path": str(project / "src" / "main.py")},
    }))
    assert main(["suggest", str(log)]) == 0
    draft = capsys.readouterr().out
    assert str(project) not in draft
    rule = yaml.safe_load(draft)["tools"]["Read"]["args"]["file_path"]
    assert rule["required"] is True and rule["within"] == ["$cwd/src"]
    policy = tmp_path / "draft.yaml"
    policy.write_text(draft)
    cwd = ["--cwd", str(tmp_path / "second")]
    assert main(["test", str(policy), *cwd]) == 0
    assert main(["check", str(policy), "Read", "{}", *cwd]) == 2
    assert main(["check", str(policy), "Read", json.dumps({"file_path": str(project / "src/main.py")}), *cwd]) == 2
    (project / "src").mkdir(parents=True)
    (tmp_path / "second").mkdir()
    (tmp_path / "second/src").symlink_to(project / "src", target_is_directory=True)
    assert main(["check", str(policy), "Read", json.dumps({
        "file_path": str(tmp_path / "second/src/main.py")
    }), *cwd]) == 2


def test_suggest_requires_inferred_mcp_path(tmp_path, capsys):
    log = tmp_path / "audit.jsonl"
    tool = "mcp__files__read"
    log.write_text(json.dumps({
        "tool": tool, "effect": "allow", "context": {"cwd": str(tmp_path)},
        "args": {"target": str(tmp_path / "notes.txt")},
    }))
    assert main(["suggest", str(log)]) == 0
    policy = tmp_path / "draft.yaml"
    policy.write_text(capsys.readouterr().out)
    assert main(["test", str(policy), "--cwd", str(tmp_path)]) == 0
    assert main(["check", str(policy), tool, "{}"]) == 2


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_suggest_requires_inferred_mcp_url_and_preserves_scheme(tmp_path, capsys, scheme):
    tool = "mcp__docs__fetch"
    log = tmp_path / "audit.jsonl"
    url = f"{scheme}://example.com/"
    log.write_text(json.dumps({"tool": tool, "effect": "allow", "args": {"destination": url}}))
    assert main(["suggest", str(log)]) == 0
    policy = tmp_path / "draft.yaml"
    policy.write_text(capsys.readouterr().out)
    assert main(["test", str(policy)]) == 0
    check = ["check", str(policy), tool]
    other = "http" if scheme == "https" else "https"
    assert main([*check, json.dumps({"destination": url})]) == 0
    assert main([*check, json.dumps({"destination": f"{other}://example.com/"})]) == 2
    assert main([*check, "{}"]) == 2


def test_policy_diff_shows_tightening_with_rule_names(tmp_path, capsys):
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text("version: 1\ndefault: deny\n")
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text("version: 1\ndefault: deny\ntools: {Read: {allow: true}}\n")
    cases = tmp_path / "cases.yaml"
    cases.write_text("cases: [{tool: Read, args: {}, expect: deny}, {tool: Write, args: {}, expect: deny}]\n")
    assert main(["test", str(candidate), "--cases", str(cases),
                 "--baseline", str(baseline), "--show-changes"]) == 0
    output = capsys.readouterr().out
    assert "CHANGED case 1 (Read): allow -> deny [tool_allowlist -> default]" in output
    assert "case 2" not in output


def test_shared_cases_score_and_compare_an_independent_policy(tmp_path, capsys):
    policy = tmp_path / "candidate.yaml"
    baseline = tmp_path / "baseline.yaml"
    cases = tmp_path / "cases.yaml"
    policy.write_text("version: 1\ndefault: allow\n")
    baseline.write_text("version: 1\ndefault: deny\n")
    cases.write_text("cases: [{tool: Read, args: {}, expect: allow}]\n")
    args = ["test", str(policy), "--cases", str(cases)]
    assert main(args) == 0
    assert "1/1 cases passed" in capsys.readouterr().out
    assert main([*args, "--baseline", str(baseline)]) == 2
    assert "NEW ALLOW case 1 (Read)" in capsys.readouterr().out


def test_replay_coverage_counts_deciding_rules(tmp_path, capsys):
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault: deny\ntools: {Read: {allow: true}}\n")
    log = tmp_path / "audit.jsonl"
    rows = [
        {"ts": "2026-01-01T12:00:00Z", "context": {}, "effect": "allow", "tool": tool, "args": {}}
        for tool in ("Read", "Read", "Bash")
    ]
    log.write_text("\n".join(map(json.dumps, rows)))
    assert main(["replay", str(policy), str(log), "--coverage"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {(c["tool"], c["effect"], c["count"]) for c in out["coverage"]} == {("Read", "allow", 2), ("Bash", "deny", 1)}


def test_replay_gate_fails_when_redacted_write_is_skipped(tmp_path, capsys):
    strict = tmp_path / "strict.yaml"
    strict.write_text(
        "version: 1\ndefault: deny\ntools:\n  Write:\n    allow: true\n"
        "    args: {file_path: {within: [/work]}}\n"
    )
    loose = tmp_path / "loose.yaml"
    loose.write_text(strict.read_text().replace("/work", "/"))
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps({
        "ts": "2026-01-01T12:00:00Z", "context": {}, "effect": "deny", "tool": "Write",
        "args": {"file_path": "/etc/x", "content": "[REDACTED]"}, "args_redacted": True,
    }) + "\n" + json.dumps({
        "ts": "2026-01-01T12:00:01Z", "context": {}, "effect": "deny", "tool": "Read", "args": {},
    }) + "\n")
    command = ["replay", str(loose), str(log), "--baseline", str(strict), "--fail-on-new-allows"]
    assert main(command) == 2
    assert json.loads(capsys.readouterr().out)["skipped"] == 1
    assert main([*command, "--allow-skipped"]) == 0


@pytest.mark.parametrize("cwd", [None, Path.home()])
def test_example_policy_cases_pass_when_cwd_is_home(tmp_path, capsys, cwd):
    example = Path(__file__).resolve().parents[1] / "examples/claude-code/policy.yaml"
    assert main(["test", str(example), "--cwd", str(cwd or tmp_path)]) == 0
    assert "cases passed" in capsys.readouterr().out
