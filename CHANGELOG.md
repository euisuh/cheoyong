# Changelog

## 0.2.0 — 2026-12-22
- Add `cheoyong init` for Claude Code setup and `cheoyong audit` for per-session summaries.
- Keep approval prompts outside the rate-limit lock and charge quota for deferred prompts.
- Require exact declared argument names, validate explicit nulls, and limit URL schemes by default.
- Batch wildcard redactions, audit final decisions after persistence, and create demo logs exclusively.
- Harden the example write policy, allow pathless Glob and Grep, and enforce example cases in CI.
- `cheoyong suggest AUDIT.jsonl` drafts a deny-by-default policy (tool allowlist, path roots, URL hosts, cases) from allowed calls in an audit log.
- `cheoyong test POLICY` runs a policy's `cases:` block.
- `cheoyong.load_policy_file` forwards all arguments (including `state_dir`).
- PyPI metadata: keywords, classifiers, issue and changelog URLs.

## 0.1.0
- Initial release: policy engine, audit log, Claude Code PreToolUse hook.
