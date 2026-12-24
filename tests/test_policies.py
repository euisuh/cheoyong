import pytest

from cheoyong import Effect, Cheoyong, ToolCall
from cheoyong.policies import arg_rules


def check(rules, args, tool="send_email"):
    return Cheoyong([arg_rules(rules)], default=Effect.ALLOW).check(tool, args)


@pytest.mark.parametrize(
    ("constraint", "value"),
    [
        pytest.param({"required": True}, "x", id="required"),
        pytest.param({"type": "int"}, 1, id="type"),
        pytest.param({"max_len": 3}, "abc", id="max_len"),
        pytest.param({"enum": ["draft", "sent"]}, "draft", id="enum"),
        pytest.param({"matches": r"^ok$"}, "ok", id="matches"),
        pytest.param({"denies": r"SECRET"}, "public", id="denies"),
        pytest.param({"allow_hosts": ["example.com"]}, "ok@example.com", id="allow_hosts"),
    ],
)
def test_each_constraint_allows_valid_value(constraint, value) -> None:
    assert check({"send_email": {"to": constraint}}, {"to": value}).effect is Effect.ALLOW


@pytest.mark.parametrize(
    ("constraint", "args", "name"),
    [
        pytest.param({"required": True}, {}, "required", id="required"),
        pytest.param({"type": "int"}, {"to": True}, "type", id="type-bool-is-not-int"),
        pytest.param({"max_len": 3}, {"to": "abcd"}, "max_len", id="max_len"),
        pytest.param({"enum": ["draft"]}, {"to": "sent"}, "enum", id="enum"),
        pytest.param({"matches": r"^ok$"}, {"to": "no"}, "matches", id="matches"),
        pytest.param({"denies": r"SECRET"}, {"to": "a SECRET"}, "denies", id="denies"),
        pytest.param(
            {"allow_hosts": ["example.com"]},
            {"to": "bad@evil.example"},
            "allow_hosts",
            id="allow_hosts",
        ),
    ],
)
def test_each_constraint_denies_invalid_value(constraint, args, name) -> None:
    decision = check({"send_email": {"to": constraint}}, args)
    assert decision.effect is Effect.DENY
    assert name in decision.reason
    assert "value" in decision.reason
    assert decision.policy == "arg_rules:send_email.to"


def test_matches_denies_parent_path_traversal() -> None:
    decision = check(
        {"write_file": {"path": {"matches": r"^/workspace/"}}},
        {"path": "/workspace/../etc/passwd"},
        "write_file",
    )
    assert decision.effect is Effect.DENY
    assert "matches" in decision.reason


@pytest.mark.parametrize("path", ["/workspace/v1..v2.diff", "/workspace/a..b.txt"])
def test_matches_allows_dotdot_inside_a_name(path) -> None:
    decision = check({"write_file": {"path": {"matches": r"^/workspace/"}}}, {"path": path}, "write_file")
    assert decision.effect is Effect.ALLOW


def test_taint_store_prunes_old_sessions(tmp_path) -> None:
    from cheoyong.policies import TaintStore

    now = [1000.0]
    store = TaintStore(tmp_path, ttl=100, clock=lambda: now[0])
    store.mark("old")
    now[0] = 1050.0
    store.mark("mid")
    now[0] = 1120.0
    store.mark("new")
    assert not store.is_tainted("old")
    assert store.is_tainted("mid") and store.is_tainted("new")
    (tmp_path / "taint.json").write_text('{"legacy": true}')
    store.mark("x")  # legacy flag is kept and restamped
    assert store.is_tainted("legacy")


def test_hook_failure_denies_at_every_site() -> None:
    def boom(call):
        raise RuntimeError("x")

    engine = Cheoyong([lambda call: None], default=Effect.ALLOW)
    for name in ("validate_final", "recheck", "commit"):
        engine.policies = [type("P", (), {"__call__": lambda self, c: None, name: staticmethod(boom)})()]
        decision = engine._run_hook(name, ToolCall("t", {}, {}))
        assert decision.effect is Effect.DENY and decision.policy == "policy_error"


def test_allow_hosts_denies_url_userinfo_trick() -> None:
    decision = check(
        {"http_get": {"url": {"allow_hosts": ["example.com"]}}},
        {"url": "https://example.com@evil.example/x"},
        tool="http_get",
    )
    assert decision.effect is Effect.DENY


def test_allow_hosts_accepts_casefolded_url_host() -> None:
    decision = check(
        {"http_get": {"url": {"allow_hosts": ["example.com"]}}},
        {"url": "https://EXAMPLE.COM/x"},
        tool="http_get",
    )
    assert decision.effect is Effect.ALLOW


def test_allow_hosts_bare_entry_denies_subdomain() -> None:
    decision = check(
        {"http_get": {"url": {"allow_hosts": ["example.com"]}}},
        {"url": "https://sub.example.com"},
        tool="http_get",
    )
    assert decision.effect is Effect.DENY


def test_allow_hosts_leading_dot_accepts_subdomain() -> None:
    decision = check(
        {"http_get": {"url": {"allow_hosts": [".example.com"]}}},
        {"url": "https://sub.example.com"},
        tool="http_get",
    )
    assert decision.effect is Effect.ALLOW


def test_allow_hosts_denies_comma_smuggled_recipient() -> None:
    decision = check(
        {"send_email": {"to": {"type": "str", "allow_hosts": ["example.com"]}}},
        {"to": "ok@example.com, attacker@evil.example"},
    )
    assert decision.effect is Effect.DENY


@pytest.mark.parametrize("value", ["not a url", ""], ids=["words", "empty"])
def test_allow_hosts_denies_unparseable_or_hostless_value(value) -> None:
    decision = check(
        {"send_email": {"to": {"allow_hosts": ["example.com"]}}}, {"to": value}
    )
    assert decision.effect is Effect.DENY


def test_allow_hosts_denies_ip_unless_explicitly_allowlisted() -> None:
    value = "http://127.0.0.1:8080/x"
    denied = check(
        {"http_get": {"url": {"allow_hosts": ["example.com"]}}}, {"url": value}, tool="http_get"
    )
    allowed = check(
        {"http_get": {"url": {"allow_hosts": ["127.0.0.1"]}}}, {"url": value}, tool="http_get"
    )
    assert denied.effect is Effect.DENY
    assert allowed.effect is Effect.ALLOW


def test_global_wildcard_denies_canary_in_any_tool_argument() -> None:
    decision = check(
        {"*": {"*": {"denies": r"CANARY-[0-9A-F]{4}"}}},
        {"unknown": "prefix CANARY-7F3A suffix"},
        "unlisted_tool",
    )
    assert decision.effect is Effect.DENY
    assert decision.policy == "arg_rules:unlisted_tool.unknown"


def test_on_violation_redact_replaces_match_and_allows() -> None:
    decision = check(
        {"send_email": {"body": {"denies": r"SECRET-\d+", "on_violation": "redact"}}},
        {"body": "token SECRET-1234 here"},
    )
    assert decision.effect is Effect.ALLOW
    assert decision.args["body"] == "token [REDACTED] here"
    assert "redact" in decision.reason


def test_global_rule_denies_before_tool_specific_redaction() -> None:
    decision = check(
        {
            "*": {"*": {"denies": "BLOCK"}},
            "send_email": {
                "body": {"denies": "BLOCK", "on_violation": "redact"}
            },
        },
        {"body": "BLOCK"},
    )
    assert decision.effect is Effect.DENY
    assert decision.args["body"] == "BLOCK"


def test_global_redaction_does_not_skip_tool_specific_deny() -> None:
    decision = check(
        {
            "*": {"*": {"denies": "SECRET", "on_violation": "redact"}},
            "send_email": {"to": {"allow_hosts": ["example.com"]}},
        },
        {"to": "attacker@evil.example", "body": "SECRET"},
    )
    assert decision.effect is Effect.DENY
    assert decision.policy == "arg_rules:send_email.to"
    assert decision.args["body"] == "[REDACTED]"


def test_allow_hosts_list_denies_non_string_member() -> None:
    decision = check(
        {
            "send_email": {
                "to": {"type": "list", "allow_hosts": ["example.com"]}
            }
        },
        {"to": ["ok@example.com", 1]},
    )
    assert decision.effect is Effect.DENY


def test_argument_wildcard_runs_before_specific_argument_rule() -> None:
    decision = check(
        {
            "send_email": {
                "body": {"denies": "BLOCK", "on_violation": "redact"},
                "*": {"denies": "BLOCK"},
            }
        },
        {"body": "BLOCK"},
    )
    assert decision.effect is Effect.DENY
    assert decision.args["body"] == "BLOCK"


def test_redaction_does_not_override_default_deny() -> None:
    wall = Cheoyong(
        [arg_rules({"send_email": {"body": {"denies": "secret", "on_violation": "redact"}}})],
        default=Effect.DENY,
    )
    assert wall.check("send_email", {"body": "hello"}).effect is Effect.DENY
    redacted = wall.check("send_email", {"body": "my secret"})
    assert redacted.effect is Effect.DENY
    assert redacted.args["body"] == "my [REDACTED]"


def test_redaction_with_allowlist_still_allows() -> None:
    from cheoyong.policies import tool_allowlist

    wall = Cheoyong(
        [
            arg_rules({"send_email": {"body": {"denies": "secret", "on_violation": "redact"}}}),
            tool_allowlist(["send_email"]),
        ],
        default=Effect.DENY,
    )
    decision = wall.check("send_email", {"body": "my secret"})
    assert decision.effect is Effect.ALLOW
    assert decision.args["body"] == "my [REDACTED]"


def test_idna2008_preserves_sharp_s():
    args = {"to": "reader@faß.de"}
    assert check({"send_email": {"to": {"allow_hosts": ["fass.de"]}}}, args).effect is Effect.DENY
    assert check({"send_email": {"to": {"allow_hosts": ["xn--fa-hia.de"]}}}, args).effect is Effect.ALLOW


def test_final_rewrite_revalidates_earlier_constraints():
    wall = Cheoyong(
        [
            arg_rules({"*": {"body": {"max_len": 1}}}),
            arg_rules({"send_email": {"body": {"denies": "X", "on_violation": "redact"}}}),
        ],
        default=Effect.ALLOW,
    )
    decision = wall.check("send_email", {"body": "X"})
    assert decision.effect is Effect.DENY
    assert "max_len" in decision.reason


@pytest.mark.parametrize("constraint", [{"type": "str"}, {"enum": ["active"]}])
def test_optional_constraint_distinguishes_absent_from_null(constraint):
    wall = Cheoyong([arg_rules({"t": {"status": constraint}})], default=Effect.ALLOW)
    assert wall.check("t", {}).effect is Effect.ALLOW
    assert wall.check("t", {"status": None}).effect is Effect.DENY


def test_declared_names_remain_exact_with_wildcard():
    rule = arg_rules({"t": {"path": {"type": "str"}, "*": {}}})
    wall = Cheoyong([rule], default=Effect.ALLOW)
    assert wall.check("t", {"path": "ok", "extra": 1}).effect is Effect.ALLOW
    assert wall.check("t", {"PATH": "ok"}).effect is Effect.DENY


@pytest.mark.parametrize(("url", "schemes", "expected"), [
    ("https://example.com/", None, Effect.ALLOW),
    ("file://example.com/test", None, Effect.DENY),
    ("ftp://example.com/test", None, Effect.DENY),
    ("ftp://example.com/test", ["ftp"], Effect.ALLOW),
    ("https://example.com/", ["ftp"], Effect.DENY),
])
def test_host_allowlist_checks_url_scheme(url, schemes, expected):
    rule = {"allow_hosts": ["example.com"]}
    if schemes is not None:
        rule["schemes"] = schemes
    wall = Cheoyong([arg_rules({"fetch": {"url": rule}})], default=Effect.ALLOW)
    assert wall.check("fetch", {"url": url}).effect is expected


def test_wildcard_redaction_normalizes_once_for_all_matches(monkeypatch):
    from cheoyong import types

    normalize = types.normalize_args
    calls = []

    def count(args):
        calls.append(len(args))
        return normalize(args)

    monkeypatch.setattr(types, "normalize_args", count)
    rule = arg_rules({"t": {"*": {"denies": "CANARY", "on_violation": "redact"}}})
    result = rule(ToolCall("t", {f"key{i}": "CANARY" for i in range(200)}, {}))
    assert set(result.args.values()) == {"[REDACTED]"}
    assert calls == [200, 200]


@pytest.mark.parametrize(
    ("recipients", "effect"),
    [
        (["alice@example.com", "bob@example.com"], Effect.ALLOW),
        (["evil.com, bob@example.com"], Effect.DENY),
        (["x\r\nBcc: y@example.com"], Effect.DENY),
        (['"bob"@example.com'], Effect.DENY),
    ],
)
def test_allow_hosts_validates_each_recipient(recipients, effect):
    rules = {"send_email": {"to": {"type": "list", "allow_hosts": ["example.com"]}}}
    assert check(rules, {"to": recipients}).effect is effect


def test_https_only_host_rule_requires_an_absolute_url():
    rule = {"fetch": {"target": {"allow_hosts": ["example.com"], "schemes": ["https"]}}}
    wall = Cheoyong([arg_rules(rule)], default=Effect.ALLOW)
    assert wall.check("fetch", {"target": "https://example.com/path"}).effect is Effect.ALLOW
    for value in ("//other.invalid/@example.com", "example.com", "mail@example.com"):
        assert wall.check("fetch", {"target": value}).effect is Effect.DENY


def test_float_accepts_json_numbers_except_booleans():
    rules = {"send_email": {"timeout": {"type": "float"}}}
    for value in (1, 1.5):
        assert check(rules, {"timeout": value}).effect is Effect.ALLOW
    assert check(rules, {"timeout": True}).effect is Effect.DENY


def test_enum_requires_nested_exact_types():
    rules = {"send_email": {"options": {"enum": [{"values": [1]}]}}}
    assert check(rules, {"options": {"values": [1]}}).effect is Effect.ALLOW
    for value in (True, 1.0):
        assert check(rules, {"options": {"values": [value]}}).effect is Effect.DENY


@pytest.mark.parametrize("value", ["https://example.com/path", "example.com", "a..b@example.com"])
def test_recipient_host_rule_requires_explicit_mailbox(value):
    rules = {"send_email": {"to": {"allow_hosts": ["example.com"]}}}
    assert check(rules, {"to": value}).effect is Effect.DENY


def test_taint_survives_ttl_while_session_is_active(tmp_path) -> None:
    from cheoyong.policies import TaintStore

    now = [0.0]
    store = TaintStore(tmp_path, ttl=100, clock=lambda: now[0])
    store.mark("a")
    for t in (60, 120, 180, 240):  # resumed/active: each check refreshes last-seen
        now[0] = float(t)
        assert store.is_tainted("a")
        store.mark("b")
    assert store.is_tainted("a")
    now[0] = 500.0  # silent for > ttl: expires
    store.mark("c")
    assert not store.is_tainted("a")
