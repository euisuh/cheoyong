import pytest

from cheoyong import Effect, ToolCallBlocked, Cheoyong
from cheoyong.policies import tool_allowlist, tool_denylist


def test_allowlist_with_default_deny() -> None:
    wall = Cheoyong([tool_allowlist(["read_file"])], default=Effect.DENY)

    assert wall.check("read_file", {"path": "a"}).effect is Effect.ALLOW
    denied = wall.check("send_email", {})
    assert denied.effect is Effect.DENY
    assert denied.reason == "default"


def test_denylist_with_default_allow() -> None:
    wall = Cheoyong([tool_denylist(["send_email"])], default=Effect.ALLOW)

    assert wall.check("read_file", {"path": "a"}).effect is Effect.ALLOW
    assert wall.check("send_email", {}).effect is Effect.DENY


def test_empty_default_deny_wall_denies_every_call() -> None:
    wall = Cheoyong([], default=Effect.DENY)

    assert wall.check("read_file", {}).effect is Effect.DENY
    assert wall.check("send_email", {}).effect is Effect.DENY


def test_policy_exception_fails_closed() -> None:
    def broken_policy(call):
        raise ValueError("broken")

    decision = Cheoyong([broken_policy], default=Effect.ALLOW).check("tool", {})

    assert decision.effect is Effect.DENY
    assert decision.reason.startswith("policy_error:")


def test_check_copies_args_without_mutating_input() -> None:
    args = {"nested": {"value": 1}}
    decision = Cheoyong([], default=Effect.ALLOW).check("tool", args)

    assert args == {"nested": {"value": 1}}
    assert decision.args is not args
    assert decision.args["nested"] is not args["nested"]


def test_call_executes_allowed_function() -> None:
    wall = Cheoyong([], default=Effect.ALLOW)

    assert wall.call("add", {"left": 2, "right": 3}, lambda left, right: left + right) == 5


def test_call_blocks_function_execution() -> None:
    called = False

    def fn() -> None:
        nonlocal called
        called = True

    with pytest.raises(ToolCallBlocked) as caught:
        Cheoyong([], default=Effect.DENY).call("blocked", {}, fn)

    assert caught.value.decision.effect is Effect.DENY
    assert called is False


def test_wildcard_lists_match_every_tool() -> None:
    assert Cheoyong([tool_allowlist(["*"])], default=Effect.DENY).check("any", {}).effect is Effect.ALLOW
    assert Cheoyong([tool_denylist(["*"])], default=Effect.ALLOW).check("any", {}).effect is Effect.DENY


def test_invalid_arguments_are_denied_before_copy():
    wall = Cheoyong([], default=Effect.ALLOW)
    nested = []
    nested.append(nested)
    for args in (["a"], {"x": nested}, {"x": [0] * 50_000}, {"x": "한" * 1_500_000}):
        assert wall.check("x", args).effect is Effect.DENY


@pytest.mark.parametrize("phase", ["recheck", "validate_final"])
def test_late_policy_exceptions_deny(phase):
    from cheoyong.audit import AuditLog
    from cheoyong.policies import arg_rules, sensitive

    def broken(call):
        raise AttributeError("late policy failure")

    def policy(call):
        return None

    setattr(policy, phase, broken)
    rules = [policy]
    args = {}
    if phase == "recheck":
        rules.append(sensitive(["Write"]))
    else:
        rules.append(arg_rules({"Write": {"text": {"denies": "fixture", "on_violation": "redact"}}}))
        args = {"text": "fixture"}
    audit = AuditLog()
    wall = Cheoyong(rules, default=Effect.ALLOW, audit=audit, escalate=lambda *_: True)
    assert wall.check("Write", args).policy == "policy_error"
    assert audit.records[0]["effect"] == "deny"


def test_allowlist_rejects_aliases_before_sensitive_approval() -> None:
    from cheoyong.policies import sensitive

    wall = Cheoyong([tool_allowlist(["Read"]), sensitive(["Read"])], default=Effect.DENY)
    assert wall.check("Read", {}, defer_escalation=True).effect is Effect.ESCALATE
    for alias in ("read", "Ｒｅａｄ"):
        assert wall.check(alias, {}, defer_escalation=True).effect is Effect.DENY
