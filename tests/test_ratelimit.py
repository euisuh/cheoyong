from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from cheoyong.engine import Cheoyong
from cheoyong.policies import arg_rules, rate_limit
from cheoyong.types import Effect


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def wall(max_calls=3, per_seconds=60, *, clock=None, key=()):
    return Cheoyong(
        [rate_limit("send", max_calls, per_seconds, key, clock or Clock())],
        default=Effect.ALLOW,
    )


def test_first_three_calls_allow_and_fourth_denies():
    limiter = wall()

    decisions = [limiter.check("send", {}) for _ in range(4)]
    assert [decision.effect for decision in decisions] == [
        Effect.ALLOW,
        Effect.ALLOW,
        Effect.ALLOW,
        Effect.DENY,
    ]
    assert decisions[-1].policy == "rate_limit:send"
    assert "3 calls per 60 seconds" in decisions[-1].reason


def test_advancing_clock_past_window_reallows():
    clock = Clock()
    limiter = wall(1, clock=clock)

    assert limiter.check("send", {}).effect is Effect.ALLOW
    assert limiter.check("send", {}).effect is Effect.DENY
    clock.now = 61
    assert limiter.check("send", {}).effect is Effect.ALLOW


def test_calls_denied_by_earlier_policy_do_not_consume_budget():
    clock = Clock()
    limiter = Cheoyong(
        [
            arg_rules({"send": {"to": {"required": True}}}),
            rate_limit("send", 3, 60, clock=clock),
        ],
        default=Effect.ALLOW,
    )

    assert all(limiter.check("send", {}).effect is Effect.DENY for _ in range(5))
    assert all(
        limiter.check("send", {"to": "ok"}).effect is Effect.ALLOW
        for _ in range(3)
    )
    assert limiter.check("send", {"to": "ok"}).effect is Effect.DENY


def test_rejected_attempts_do_not_extend_window():
    clock = Clock()
    limiter = wall(1, clock=clock)

    assert limiter.check("send", {}).effect is Effect.ALLOW
    for now in (10, 20, 30, 40, 50, 60):
        clock.now = now
        assert limiter.check("send", {}).effect is Effect.DENY
    clock.now = 61
    assert limiter.check("send", {}).effect is Effect.ALLOW


def test_context_key_isolates_sessions():
    limiter = wall(1, key=("session_id",))

    assert limiter.check("send", {}, {"session_id": "A"}).effect is Effect.ALLOW
    assert limiter.check("send", {}, {"session_id": "A"}).effect is Effect.DENY
    assert limiter.check("send", {}, {"session_id": "B"}).effect is Effect.ALLOW


def test_concurrent_calls_allow_exactly_the_limit():
    limiter = wall(50)
    barrier = Barrier(8)

    def issue_calls():
        barrier.wait()
        return sum(
            limiter.check("send", {}).effect is Effect.ALLOW for _ in range(100)
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        allowed = sum(pool.map(lambda _: issue_calls(), range(8)))

    assert allowed == 50


def _hook_like_check(policy_and_state):
    # A fresh engine per call, as in one cheoyong-hook process per tool call.
    policy, state = policy_and_state
    return Cheoyong.from_file(policy, state_dir=state).check("send", {}).effect


def test_file_store_counts_exactly_across_concurrent_processes(tmp_path):
    from concurrent.futures import ProcessPoolExecutor

    policy = tmp_path / "p.yaml"
    policy.write_text(
        "version: 1\ndefault: allow\ntools:\n"
        "  send:\n    rate_limit: {max: 5, per_seconds: 60}\n"
    )
    with ProcessPoolExecutor(8) as pool:
        effects = list(pool.map(_hook_like_check, [(str(policy), str(tmp_path))] * 20))
    assert effects.count(Effect.ALLOW) == 5


def _store_wall(tmp_path, max_calls=1):
    from cheoyong.policies import FileWindowStore

    store = FileWindowStore(tmp_path)
    return Cheoyong([rate_limit("send", max_calls, 60, store=store)], default=Effect.ALLOW)


@pytest.mark.parametrize(
    "state",
    [
        '{"rate_limit:send": {"[\\"send\\"]": [NaN]}}',
        '{"rate_limit:send": {"[\\"send\\"]": ["nan"]}}',
        '{"rate_limit:send": {"[\\"send\\"]": 5}}',
        "[]",
        "{not json",
    ],
)
def test_malformed_store_state_denies(tmp_path, state):
    (tmp_path / "rate_limit.json").write_text(state)
    assert _store_wall(tmp_path).check("send", {}).effect is Effect.DENY


def test_failed_state_write_keeps_previous_window(tmp_path, monkeypatch):
    import json as json_module

    wall = _store_wall(tmp_path)
    assert wall.check("send", {}).effect is Effect.ALLOW

    def broken_dump(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(json_module, "dump", broken_dump)
        assert wall.check("other", {}).effect is Effect.DENY
    assert wall.check("send", {}).effect is Effect.DENY


def test_deferred_approval_uses_persistent_quota(tmp_path):
    from cheoyong.policies import FileWindowStore, sensitive

    def check():
        store = FileWindowStore(tmp_path)
        return Cheoyong(
            [rate_limit("send", 1, 60, store=store), sensitive(["send"])],
            default=Effect.ALLOW,
        ).check("send", {}, defer_escalation=True)

    # A deferred ask is not charged until PostToolUse commits it: a declined prompt keeps its slot.
    assert check().effect is Effect.ESCALATE
    assert check().effect is Effect.ESCALATE
    Cheoyong([rate_limit("send", 1, 60, store=FileWindowStore(tmp_path))], default=Effect.ALLOW).commit("send", {})
    assert check().policy == "rate_limit:send"


def test_approval_releases_file_lock_and_rechecks_quota(tmp_path):
    from threading import Event

    from cheoyong.policies import FileWindowStore, sensitive

    waiting, resume = Event(), Event()

    def confirm(call, decision):
        waiting.set()
        return resume.wait(10)

    wall = Cheoyong(
        [rate_limit("send", 1, 60, store=FileWindowStore(tmp_path)), sensitive(["send"])],
        default=Effect.ALLOW,
        escalate=confirm,
    )
    with ThreadPoolExecutor(2) as pool:
        pending = pool.submit(wall.check, "send", {})
        try:
            assert waiting.wait(5)
            other = pool.submit(_store_wall(tmp_path).check, "send", {})
            assert other.result(timeout=5).effect is Effect.ALLOW
        finally:
            resume.set()
        assert pending.result(timeout=5).policy == "rate_limit:send"


def test_failed_commit_audits_the_returned_deny(tmp_path, monkeypatch):
    from cheoyong.audit import AuditLog

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr("cheoyong.policies.os.replace", fail)
    wall = _store_wall(tmp_path)
    wall.audit = AuditLog()
    assert wall.check("send", {}).policy == "state_error"
    assert [record["effect"] for record in wall.audit.records] == ["deny"]


def test_policy_files_and_rate_settings_isolate_persistent_windows(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setattr("cheoyong.policies.time.time", clock)
    strict, other = (tmp_path / name for name in ("strict.yaml", "other.yaml"))
    body = (
        "version: 1\ndefault: allow\ntools:\n"
        "  send:\n    rate_limit: {max: 1, per_seconds: 3600}\n"
    )
    strict.write_text(body)
    other.write_text(body)
    assert _hook_like_check((strict, tmp_path)) is Effect.ALLOW
    assert _hook_like_check((other, tmp_path)) is Effect.ALLOW
    clock.now = 10
    other.write_text(body.replace("max: 1, per_seconds: 3600", "max: 100, per_seconds: 5, key: [session_id]"))
    assert _hook_like_check((other, tmp_path)) is Effect.ALLOW
    assert _hook_like_check((strict, tmp_path)) is Effect.DENY
    strict.write_text(other.read_text())
    assert _hook_like_check((strict, tmp_path)) is Effect.ALLOW
    strict.write_text(body)
    assert _hook_like_check((strict, tmp_path)) is Effect.DENY


def test_store_uses_private_files_without_reusing_legacy_temp_name(tmp_path):
    state = tmp_path / "state"
    wall = _store_wall(state)
    assert wall.check("send", {}).effect is Effect.ALLOW
    legacy_temp = state / "rate_limit.tmp"
    legacy_temp.write_text("unrelated data")
    assert wall.check("other", {}).effect is Effect.ALLOW
    assert legacy_temp.read_text() == "unrelated data"
    assert state.stat().st_mode & 0o077 == 0
    assert (state / "rate_limit.json").stat().st_mode & 0o077 == 0
