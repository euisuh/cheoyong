import json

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
