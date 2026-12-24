# Changelog

## Unreleased
- Charge rate-limit windows when an ask is issued (PreToolUse), so parallel asks cannot exceed `max`. Removes the pending-file mechanism and its double-charge, race and rewrite leaks. A declined prompt now uses a slot.
- `replay --fail-on-new-allows` exits 2 when records were skipped, unless `--allow-skipped` is passed.
- Example policy: protect `~/.netrc`, `~/.config/gh`, `~/.docker/config.json`; `cheoyong test` expands `~` in cases.

## 0.2.0 — 2026-12-22
- Add `cheoyong-hook --shadow` to audit decisions without blocking.
- Add backed-up hook setup with `init --write`, an observation template with `init --observe`, and audit decision replay.
- Isolate persistent rate limits by policy, bound hook input, and redact deny-pattern matches from audit arguments.
- Add `cheoyong init` for Claude Code setup and `cheoyong audit` for per-session summaries.
- Keep approval prompts outside the rate-limit lock and charge quota for deferred prompts.
- Require exact declared argument names, validate explicit nulls, and limit URL schemes by default.
- Batch wildcard redactions, audit final decisions after persistence, and create demo logs exclusively.
- Harden the example write policy, allow pathless Glob and Grep, and enforce example cases in CI.
- `cheoyong suggest AUDIT.jsonl` drafts a deny-by-default policy (tool allowlist, path roots, URL hosts, cases) from allowed calls in an audit log.
- `cheoyong test POLICY` runs a policy's `cases:` block.
- `cheoyong.load_policy_file` forwards all arguments (including `state_dir`).
- PyPI metadata: keywords, classifiers, issue and changelog URLs.

## 0.1.0 — 2026-08-19
- Initial release: policy engine, audit log, Claude Code PreToolUse hook.
