import json
import os
from pathlib import Path

import pytest
import yaml

from cheoyong import Effect, PolicyError, Cheoyong, load_policy_file
from cheoyong.demo import DEMO_POLICY
from cheoyong.loader import main
from cheoyong.policies import (
    arg_rules,
    rate_limit,
    sensitive,
    tool_allowlist,
)


BASE = {"version": 1, "default": "deny", "tools": {}}


def write_yaml(tmp_path: Path, data, name: str = "policy.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def assert_rejected(tmp_path: Path, data, key_path: str) -> None:
    with pytest.raises(PolicyError) as caught:
        load_policy_file(write_yaml(tmp_path, data))
    assert key_path in str(caught.value)


def test_emitted_policy_order_matches_contract() -> None:
    policies, default, audit = load_policy_file(DEMO_POLICY)
    assert [policy._cheoyong_name for policy in policies] == [
        "arg_rules:*",
        "tool_allowlist:read_file,http_get,send_email,submit_order,write_file",
        "arg_rules:read_file,http_get,send_email,write_file",
        "rate_limit:http_get",
        "sensitive:submit_order",
    ]
    assert default is Effect.DENY
    assert audit is not None


def test_round_trip_matches_hand_constructed_engine() -> None:
    loaded = Cheoyong.from_file(str(DEMO_POLICY), escalate=lambda *_: True)
    hand = Cheoyong(
        [
            arg_rules({"*": {"*": {"denies": "CANARY-[0-9A-F]{4}"}}}),
            tool_allowlist(
                ["read_file", "http_get", "send_email", "submit_order", "write_file"]
            ),
            arg_rules(
                {
                    "read_file": {
                        "path": {
                            "type": "str",
                            "required": True,
                            "matches": "^/workspace/",
                        }
                    },
                    "http_get": {
                        "url": {
                            "type": "str",
                            "required": True,
                            "allow_hosts": [".example.com", "docs.python.org"],
                        }
                    },
                    "send_email": {
                        "to": {
                            "type": "str",
                            "required": True,
                            "allow_hosts": ["example.com"],
                        }
                    },
                    "write_file": {
                        "path": {
                            "type": "str",
                            "required": True,
                            "matches": "^/workspace/",
                        }
                    },
                }
            ),
            rate_limit("http_get", 5, 60, ["session_id"]),
            sensitive(["submit_order"]),
        ],
        default=Effect.DENY,
        escalate=lambda *_: True,
    )
    cases = [
        ("read_file", {"path": "/workspace/a.txt"}),
        ("read_file", {"path": "/etc/passwd"}),
        ("read_file", {}),
        ("http_get", {"url": "https://docs.python.org/3/"}),
        ("http_get", {"url": "https://api.example.com/x"}),
        ("http_get", {"url": "https://evil.example/x"}),
        ("send_email", {"to": "person@example.com"}),
        ("send_email", {"to": "attacker@evil.example"}),
        ("submit_order", {"symbol": "AAPL"}),
        ("write_file", {"path": "/workspace/result.txt"}),
        ("write_file", {"path": "/etc/cron.d/backdoor"}),
        ("unknown", {"body": "CANARY-7F3A"}),
        ("unknown", {}),
    ]
    for tool, args in cases:
        left = loaded.check(tool, args, {"session_id": "s1"})
        right = hand.check(tool, args, {"session_id": "s1"})
        assert (left.effect, left.policy, left.args) == (
            right.effect,
            right.policy,
            right.args,
        )


def test_allow_false_emits_denylist(tmp_path: Path) -> None:
    path = write_yaml(
        tmp_path,
        {"version": 1, "default": "allow", "tools": {"shell": {"allow": False}}},
    )
    wall = Cheoyong.from_file(path)
    assert wall.check("shell", {}).effect is Effect.DENY
    assert wall.check("other", {}).effect is Effect.ALLOW


def test_missing_version_rejected_with_path(tmp_path: Path) -> None:
    assert_rejected(tmp_path, {"default": "deny"}, "version")


def test_non_one_version_rejected_with_path(tmp_path: Path) -> None:
    assert_rejected(tmp_path, {"version": 2, "default": "deny"}, "version")


def test_missing_default_rejected_with_path(tmp_path: Path) -> None:
    assert_rejected(tmp_path, {"version": 1}, "default")


def test_invalid_default_rejected_with_path(tmp_path: Path) -> None:
    assert_rejected(tmp_path, {"version": 1, "default": "permit"}, "default")


def test_unknown_top_level_key_rejected_with_path(tmp_path: Path) -> None:
    assert_rejected(tmp_path, {**BASE, "defaults": "allow"}, "defaults")


def test_unknown_tool_key_typo_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"read_file": {"allw": True}}}
    assert_rejected(tmp_path, data, "tools.read_file.allw")


def test_validate_cli_prints_error_and_returns_one(tmp_path: Path, capsys) -> None:
    path = write_yaml(tmp_path, {"version": 1})
    assert main(["--validate", str(path)]) == 1
    assert "default" in capsys.readouterr().err


def test_unknown_arg_constraint_key_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"read_file": {"args": {"path": {"requird": True}}}}}
    assert_rejected(tmp_path, data, "tools.read_file.args.path.requird")


def test_invalid_matches_regex_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"read_file": {"args": {"path": {"matches": "["}}}}}
    assert_rejected(tmp_path, data, "tools.read_file.args.path.matches")


def test_invalid_denies_regex_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"read_file": {"args": {"path": {"denies": "("}}}}}
    assert_rejected(tmp_path, data, "tools.read_file.args.path.denies")


def test_non_positive_rate_limit_max_rejected_with_path(tmp_path: Path) -> None:
    data = {
        **BASE,
        "tools": {"http_get": {"rate_limit": {"max": 0, "per_seconds": 60}}},
    }
    assert_rejected(tmp_path, data, "tools.http_get.rate_limit.max")


def test_invalid_allow_hosts_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"http_get": {"args": {"url": {"allow_hosts": [""]}}}}}
    assert_rejected(tmp_path, data, "tools.http_get.args.url.allow_hosts")


def test_invalid_enum_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"order": {"args": {"side": {"enum": "buy"}}}}}
    assert_rejected(tmp_path, data, "tools.order.args.side.enum")


def test_unsupported_type_rejected_with_path(tmp_path: Path) -> None:
    data = {**BASE, "tools": {"order": {"args": {"qty": {"type": "number"}}}}}
    assert_rejected(tmp_path, data, "tools.order.args.qty.type")


def test_invalid_yaml_refuses_to_construct_cheoyong(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("tools: [", encoding="utf-8")
    constructed = False
    original = Cheoyong.__init__

    def spy(self, *args, **kwargs):
        nonlocal constructed
        constructed = True
        original(self, *args, **kwargs)

    monkeypatch.setattr(Cheoyong, "__init__", spy)
    with pytest.raises(PolicyError, match=r"\$"):
        Cheoyong.from_file(path)
    assert constructed is False


def test_non_mapping_yaml_refuses_to_return_partial_policies(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("- version\n- 1\n", encoding="utf-8")
    result = None
    with pytest.raises(PolicyError, match=r"\$"):
        result = load_policy_file(path)
    assert result is None


def test_empty_yaml_refuses_to_return_partial_policies(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("", encoding="utf-8")
    result = None
    with pytest.raises(PolicyError, match=r"\$"):
        result = load_policy_file(path)
    assert result is None


def test_json_and_yaml_load_identically(tmp_path: Path) -> None:
    data = {
        "version": 1,
        "default": "deny",
        "tools": {
            "read_file": {
                "allow": True,
                "args": {"path": {"matches": "^/workspace/"}},
            }
        },
    }
    yaml_path = write_yaml(tmp_path, data)
    json_path = tmp_path / "policy.json"
    json_path.write_text(json.dumps(data), encoding="utf-8")
    yaml_wall = Cheoyong.from_file(yaml_path)
    json_wall = Cheoyong.from_file(json_path)
    for tool, args in [
        ("read_file", {"path": "/workspace/a"}),
        ("read_file", {"path": "/etc/a"}),
        ("unknown", {}),
    ]:
        yaml_decision = yaml_wall.check(tool, args)
        json_decision = json_wall.check(tool, args)
        assert (yaml_decision.effect, yaml_decision.policy) == (
            json_decision.effect,
            json_decision.policy,
        )


@pytest.mark.parametrize(
    ("name", "source", "reason"),
    [
        ("p.yaml", "version: 1\ndefault: deny\ndefault: allow\n", "duplicate"),
        ("p.json", '{"version":1,"default":"deny","default":"allow"}', "duplicate"),
        ("p.yaml", "version: 1\ndefault: deny\ntools: {Read: {}, read: {}}", "ambiguous tool"),
        ("p.yaml", "version: 1\ndefault: deny\ntools: {x: {args: {to: {}, tо: {}}}}", "ambiguous argument"),
        ("p.yaml", "version: 1\ndefault: deny\ntools: {'*': {allow: false}}", r"tools\.\*\.allow"),
    ],
)
def test_ambiguous_policies_are_rejected(tmp_path, name, source, reason):
    policy = tmp_path / name
    policy.write_text(source, encoding="utf-8")
    with pytest.raises(PolicyError, match=reason):
        load_policy_file(policy)


def test_relative_audit_belongs_to_policy_directory(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    policy = write_yaml(config, {**BASE, "audit": {"path": "audit.jsonl"}})
    monkeypatch.chdir(tmp_path)
    Cheoyong.from_file(str(policy)).check("tool", {})
    audit = config / "audit.jsonl"
    assert json.loads(audit.read_text())["effect"] == "deny"
    assert not (tmp_path / "audit.jsonl").exists()
    if os.name == "posix":
        assert audit.stat().st_mode & 0o777 == 0o600


def test_explicit_empty_argument_rules_allow_only_empty_args(tmp_path):
    from cheoyong import Cheoyong, Effect

    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault: allow\ntools: {ping: {args: {}}, pong: {}}\n")
    wall = Cheoyong.from_file(str(policy))
    assert wall.check("ping", {}).effect is Effect.ALLOW
    assert wall.check("ping", {"extra": 1}).effect is Effect.DENY
    assert wall.check("pong", {"extra": 1}).effect is Effect.ALLOW


def test_taint_patterns_are_normalized_and_only_restrict_tools(tmp_path):
    data = {
        **BASE,
        "taint": {"sources": ["MCP__Docs__*"]},
        "tools": {
            "mcp__docs__*": {"when_tainted": "ask"},
            "mcp__docs__read": {"allow": True},
        },
    }
    policy = tmp_path / "taint.yaml"
    policy.write_text(json.dumps(data))
    wall = Cheoyong.from_file(str(policy))
    context = {"tainted": True}
    assert wall.check("mcp__docs__read", {}, context, defer_escalation=True).effect is Effect.ESCALATE
    assert wall.check("mcp__docs__other", {}, context, defer_escalation=True).effect is Effect.DENY
    assert_rejected(tmp_path, {**data, "taint": {"sources": ["*"]}}, "taint.sources")
    assert_rejected(tmp_path, {**data, "tools": {"*": {"when_tainted": "ask"}}}, "tools.*")
