from collections.abc import Callable, Iterable
from contextlib import ExitStack, nullcontext
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from pprint import pformat
import sys
from threading import Lock
from time import perf_counter
from typing import Any

from .audit import AuditLog
from .types import (
    MAX_TOOL_NAME_LENGTH,
    Decision,
    Effect,
    NormalizationError,
    Policy,
    ToolCall,
    ToolCallBlocked,
    bound_args,
)


def auto_deny(call: ToolCall, decision: Decision) -> bool:
    return False


def cli_confirm(call: ToolCall, decision: Decision) -> bool:
    if not sys.stdin.isatty():
        return False
    print(f"Tool: {call.tool}")
    print(f"Args: {pformat(call.args)}")
    print(f"Reason: {decision.reason}")
    return sys.stdin.readline().strip().casefold() in {"y", "yes"}


def _hook_error(decision: Decision) -> str | None:
    return decision.reason.partition(": ")[2] if decision.policy == "policy_error" else None


class Cheoyong:
    """Evaluate policies in order and fail closed on policy errors.

    Args are copied before evaluation. Decisions thread replacement args to later
    policies, the first DENY stops evaluation, and an unmatched call uses the
    caller-supplied default posture.
    """

    def __init__(
        self,
        policies: Iterable[Policy],
        *,
        default: Effect,
        audit: AuditLog | None = None,
        escalate: Callable[[ToolCall, Decision], bool] | None = None,
    ) -> None:
        if default is not Effect.ALLOW and default is not Effect.DENY:
            raise ValueError("default must be Effect.ALLOW or Effect.DENY")
        self.policies = tuple(policies)
        self.default = default
        self.audit = audit
        self.escalate = auto_deny if escalate is None else escalate
        stores = {
            id(store): store
            for policy in self.policies
            if (store := getattr(policy, "store", None)) is not None
        }
        if len(stores) > 1:
            raise ValueError("policies must share one rate-limit store")
        # A file store doubles as the lock so check and commit are atomic
        # across processes, not just threads.
        self._commit_lock = (
            next(iter(stores.values()))
            if stores
            else Lock()
            if any(hasattr(policy, "commit") for policy in self.policies)
            else nullcontext()
        )

    @classmethod
    def from_file(
        cls,
        path: str,
        escalate: Callable[[ToolCall, Decision], bool] | None = None,
        state_dir: str | None = None,
    ) -> "Cheoyong":
        from .loader import load_policy_file

        policies, default, audit = load_policy_file(path, state_dir=state_dir)
        return cls(policies, default=default, audit=audit, escalate=escalate)

    def check(
        self,
        tool: str,
        args: dict[str, Any],
        context: dict[str, Any] | None = None,
        *,
        allow_rewrite: bool = True,
        defer_escalation: bool = False,
        before_commit: Callable[[], None] | None = None,
    ) -> Decision:
        try:
            return self._check(tool, args, context, allow_rewrite, defer_escalation, before_commit)
        except (OSError, ValueError) as exc:
            return Decision(Effect.DENY, f"audit_error: {type(exc).__name__}", "audit_error", args)

    def commit(self, tool: str, args: dict[str, Any], context: dict[str, Any] | None = None) -> None:
        """Charge rate-limit windows for a call whose commit was deferred (an approved ask)."""
        with self._commit_lock:
            call = ToolCall(tool, args, dict(context or {}))
            if (failure := self._run_hook("commit", call)) is not None:
                raise ValueError(failure.reason)

    def _run_hook(
        self,
        name: str,
        call: ToolCall,
        before: Callable[[], None] | None = None,
        *,
        policies: bool = True,
    ) -> Decision | None:
        """Run `name` on every policy that has it; fail closed on any exception."""
        try:
            if before is not None:
                before()
            for policy in self.policies if policies else ():
                hook = getattr(policy, name, None)
                if hook is not None and (failure := hook(call)) is not None:
                    return failure
        except Exception as exc:
            return Decision(Effect.DENY, f"policy_error: {type(exc).__name__}", "policy_error", call.args)
        return None

    def _check(
        self,
        tool: str,
        args: dict[str, Any],
        context: dict[str, Any] | None,
        allow_rewrite: bool,
        defer_escalation: bool,
        before_commit: Callable[[], None] | None,
    ) -> Decision:
        started = perf_counter()
        incoming_args: dict[str, Any] = {}
        audit_tool = tool if type(tool) is str and len(tool) <= MAX_TOOL_NAME_LENGTH else None
        rewritten = False
        audit_args: dict[str, Any] | None = None
        copied_context = dict(context or {})
        decision: Decision | None = None
        error: str | None = None
        escalated = False
        approved: bool | None = None
        try:
            with ExitStack() as transaction:
                transaction.enter_context(self._commit_lock)
                try:
                    if audit_tool is None:
                        raise NormalizationError("invalid tool name type or length")
                    bound_args(args)
                    incoming_args = args
                    call = ToolCall(tool, args, copied_context)
                    call = replace(call, args=deepcopy(args))
                except NormalizationError as exc:
                    decision = Decision(
                        Effect.DENY, str(exc), "normalization", {}
                    )
                    return decision
                decided: Decision | None = None
                rewrite: Decision | None = None
                escalation: Decision | None = None
                taint_ask: Decision | None = None

                for policy in self.policies:
                    try:
                        result = policy(call)
                        if result is None:
                            continue
                        rewritten |= call.args != result.args
                        call = replace(call, args=result.args)
                        if rewritten:
                            audit_args = call.args
                        if result.effect is Effect.DENY:
                            decided = result
                            break
                        if result.effect is Effect.ESCALATE:
                            if result.policy.startswith("when_tainted:"):
                                taint_ask = result
                            else:
                                escalation = result
                                escalated = True
                        elif result.rewrite_only:
                            rewrite = result
                        else:
                            decided = result
                    except Exception as exc:
                        error = type(exc).__name__
                        decided = Decision(
                            Effect.DENY,
                            f"policy_error: {error}",
                            "policy_error",
                            call.args,
                        )
                        break

                if decided is not None and decided.effect is Effect.DENY:
                    decision = decided
                    return decision
                if rewritten:
                    if (failure := self._run_hook("validate_final", call)) is not None:
                        decision = failure
                        error = _hook_error(failure)
                        return decision
                    if not allow_rewrite:
                        decision = Decision(
                            Effect.DENY, "rewrote the input; blocking",
                            rewrite.policy if rewrite else "rewrite", call.args,
                        )
                        return decision
                if taint_ask is not None and (
                    escalation is not None or decided is not None or self.default is Effect.ALLOW
                ):
                    escalation = taint_ask
                    escalated = True
                if escalation is not None:
                    escalation = replace(escalation, args=call.args)
                    decision = escalation
                    if not defer_escalation:
                        transaction.close()
                        try:
                            approved = self.escalate(deepcopy(call), deepcopy(escalation)) is True
                            decision = replace(
                                escalation,
                                effect=Effect.ALLOW if approved else Effect.DENY,
                                reason=f"escalation {'approved' if approved else 'denied'}: {escalation.reason}",
                            )
                        except Exception as exc:
                            error = type(exc).__name__
                            approved = False
                            decision = replace(
                                escalation, effect=Effect.DENY, reason=f"escalation_error: {error}"
                            )
                        if approved:
                            transaction.enter_context(self._commit_lock)
                            for hook in ("validate_final", "recheck"):
                                if (failure := self._run_hook(hook, call)) is not None:
                                    decision = failure
                                    error = _hook_error(failure)
                                    return decision
                if decision is None:
                    decision = decided or Decision(
                        self.default,
                        rewrite.reason if rewrite else "default",
                        rewrite.policy if rewrite else "default",
                        call.args,
                    )
                if decision.effect is Effect.DENY:
                    return decision
                decision = replace(decision, args=call.args)
                # A deferred ask may be declined and PostToolUse never fires: charge
                # policy windows there (Cheoyong.commit), but still reserve taint now.
                deferred_ask = defer_escalation and decision.effect is Effect.ESCALATE
                if (
                    failure := self._run_hook("commit", call, before_commit, policies=not deferred_ask)
                ) is not None:
                    decision = failure
                    error = _hook_error(failure)
                return decision
        except (OSError, ValueError) as exc:
            error = type(exc).__name__
            decision = Decision(Effect.DENY, f"state_error: {error}", "state_error", args)
            return decision
        finally:
            if self.audit is not None and decision is not None:
                from . import __version__

                logged_args = (audit_args or {}) if rewritten else incoming_args
                unredacted_args = logged_args
                if audit_tool is not None:
                    for policy in self.policies:
                        redact = getattr(policy, "redact_audit", None)
                        if redact is not None:
                            logged_args = redact(audit_tool, logged_args)
                self.audit.write(
                    {
                        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace(
                            "+00:00", "Z"
                        ),
                        "cheoyong_version": __version__,
                        "tool": audit_tool,
                        "args": logged_args,
                        **({"args_omitted": True} if decision.policy == "normalization" else {}),
                        **({"args_redacted": True} if logged_args != unredacted_args else {}),
                        **({"rewritten": True} if rewritten else {}),
                        "context": copied_context,
                        "effect": decision.effect.value,
                        "reason": ("invalid tool input" if decision.policy == "normalization" else decision.reason),
                        "policy": decision.policy,
                        "escalated": escalated,
                        "approved": approved,
                        "error": error,
                        "duration_ms": (perf_counter() - started) * 1000,
                    }
                )

    def call(
        self,
        tool: str,
        args: dict[str, Any],
        fn: Callable[..., Any],
        context: dict[str, Any] | None = None,
    ) -> Any:
        decision = self.check(tool, args, context)
        if decision.effect is not Effect.ALLOW:
            raise ToolCallBlocked(decision)
        return fn(**decision.args)
