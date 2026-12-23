import json

import cheoyong
from cheoyong.audit import AuditLog
from cheoyong.types import Decision, Effect


RECORD_KEYS = {
    "ts",
    "cheoyong_version",
    "tool",
    "args",
    "context",
    "effect",
    "reason",
    "policy",
    "escalated",
    "approved",
    "error",
    "duration_ms",
}


def test_one_check_writes_one_record_and_ten_checks_write_ten_lines(tmp_path):
    memory = AuditLog()
    wall = cheoyong.Cheoyong([], default=Effect.DENY, audit=memory)
    wall.check("read_file", {})
    assert len(memory.records) == 1

    path = tmp_path / "audit.jsonl"
    wall = cheoyong.Cheoyong([], default=Effect.DENY, audit=AuditLog(path))
    for _ in range(10):
        wall.check("read_file", {})
    assert len(path.read_text().splitlines()) == 10


def test_allowed_calls_are_recorded():
    audit = AuditLog()
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit).check("read_file", {})
    assert any(record["effect"] == "allow" for record in audit.records)


def test_record_shape_and_types():
    audit = AuditLog()
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit).check(
        "read_file", {"path": "a"}, {"session_id": "s1"}
    )
    record = audit.records[0]
    assert set(record) == RECORD_KEYS
    assert isinstance(record["ts"], str)
    assert record["cheoyong_version"] == cheoyong.__version__
    assert isinstance(record["cheoyong_version"], str)
    assert isinstance(record["tool"], str)
    assert isinstance(record["args"], dict)
    assert isinstance(record["context"], dict)
    assert record["effect"] in {"allow", "deny", "escalate"}
    assert isinstance(record["reason"], str)
    assert isinstance(record["policy"], str)
    assert record["escalated"] is False
    assert record["approved"] is None
    assert record["error"] is None
    assert isinstance(record["duration_ms"], float)


def test_redacts_normalized_keys_at_any_depth():
    audit = AuditLog(redact=["api_key"])
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit).check(
        "request",
        {"api_key": "sk-real", "nested": {"API_KEY": "sk-real"}},
    )
    assert "sk-real" not in json.dumps(audit.records[0])


def test_file_is_flushed_after_each_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(path)
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit).check("read_file", {})
    with path.open(encoding="utf-8") as reader:
        assert len(reader.readlines()) == 1


def test_non_json_serializable_argument_is_coerced(tmp_path):
    class Custom:
        pass

    path = tmp_path / "audit.jsonl"
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=AuditLog(path)).check(
        "custom", {"value": Custom()}
    )
    record = json.loads(path.read_text())
    assert isinstance(record["args"]["value"], str)
    assert "Custom object" in record["args"]["value"]


def test_policy_exception_is_denied_and_recorded():
    def broken_policy(call):
        raise ValueError("broken")

    audit = AuditLog()
    decision = cheoyong.Cheoyong(
        [broken_policy], default=Effect.ALLOW, audit=audit
    ).check("tool", {})
    assert decision.effect is Effect.DENY
    assert audit.records[0]["effect"] == "deny"
    assert audit.records[0]["error"] == "ValueError"  # category only; message may hold secrets


def test_record_is_written_when_escalation_resolves():
    def escalating_policy(call):
        return Decision(Effect.ESCALATE, "sensitive", "sensitive", call.args)

    audit = AuditLog()
    wall = cheoyong.Cheoyong([escalating_policy], default=Effect.DENY, audit=audit)
    assert wall.check("tool", {}).effect is Effect.DENY
    assert len(audit.records) == 1
    assert audit.records[0]["escalated"] is True
    assert audit.records[0]["approved"] is False


def test_large_audit_record_uses_one_append(tmp_path, monkeypatch):
    import os

    append = os.write
    sizes = []

    def observe(fd, data):
        sizes.append(len(data))
        return append(fd, data)

    monkeypatch.setattr(os, "write", observe)
    audit = AuditLog(tmp_path / "audit.jsonl")
    cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit).check(
        "write", {"content": "x" * 24_000}
    )
    assert len(sizes) == 1
    assert sizes[0] > 8192


def test_invalid_tool_name_is_audited_as_normalization_deny():
    audit = AuditLog()
    wall = cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit)
    assert wall.check(1, {}).policy == "normalization"
    assert audit.records[0]["effect"] == "deny"


def test_audit_logs_only_final_rewritten_args():
    from cheoyong.policies import arg_rules

    audit = AuditLog(redact=["private"])
    rule = arg_rules({"write": {"*": {"denies": "CANARY", "on_violation": "redact"}}})
    wall = cheoyong.Cheoyong([rule], default=Effect.ALLOW, audit=audit)
    args = {"title": "CANARY", "body": ["CANARY"], "private": "other"}
    assert wall.check("write", args).effect is Effect.ALLOW
    assert audit.records[0]["rewritten"] is True
    assert audit.records[0]["args"] == {
        "title": "[REDACTED]", "body": ["[REDACTED]"], "private": "<redacted>"
    }
    assert args["body"] == ["CANARY"]


def test_denied_url_and_nested_keys_are_redacted_from_jsonl(tmp_path):
    from cheoyong.engine import Cheoyong

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\naudit: {path: audit.jsonl}\n"
        "tools: {'*': {args: {'*': {denies: 'fixture-[a-z]+'}}}}\n"
    )
    wall = Cheoyong.from_file(str(policy))
    for args in (
        {"url": "https://example.org/?token=fixture-value"},
        {"payload": [{"fixture-nested": "nested-key-value"}]},
        {"fixture-key": "top-key-value"},
    ):
        assert wall.check("WebFetch", args).effect is Effect.DENY
    log = (tmp_path / "audit.jsonl").read_text()
    assert "fixture-" not in log and "key-value" not in log
    assert json.loads(log.splitlines()[0])["args"] == {"url": "[REDACTED]"}


def test_denied_call_retains_rewritten_args_in_audit(tmp_path):
    from cheoyong import Cheoyong, Effect

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\naudit: {}\ntools:\n  send_email:\n    args:\n"
        "      body: {denies: SECRET, on_violation: redact}\n"
        "      to: {allow_hosts: [example.com]}\n"
    )
    wall = Cheoyong.from_file(str(policy))
    assert wall.check("send_email", {"body": "SECRET", "to": "a@invalid.test"}).effect is Effect.DENY
    assert wall.audit.records[0]["args"] == {"body": "[REDACTED]", "to": "a@invalid.test"}


def test_confusable_redaction_covers_context_and_exception_messages():
    canary = "fixture-private-value"

    def broken_policy(call):
        raise ValueError(call.args["tоken"])

    audit = AuditLog(redact=["token"])
    wall = cheoyong.Cheoyong([broken_policy], default=Effect.ALLOW, audit=audit)
    decision = wall.check("tool", {"tоken": canary}, {"metadata": {"tоken": canary}})
    record = audit.records[0]
    assert canary not in json.dumps(record)
    assert canary not in decision.reason
    assert record["error"] == "ValueError"
    assert record["args"] == {"tоken": "<redacted>"}
    assert record["context"] == {"metadata": {"tоken": "<redacted>"}}


def test_audit_marks_input_omitted_by_normalization():
    audit = AuditLog()
    wall = cheoyong.Cheoyong([], default=Effect.ALLOW, audit=audit)
    assert wall.check("tool", {"text": "a" * (4 * 1024 * 1024 + 1)}).effect is Effect.DENY
    assert audit.records[0]["args_omitted"] is True
    assert audit.records[0]["args"] == {}
