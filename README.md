# Cheoyong

[![CI](https://github.com/euisuh/cheoyong/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/euisuh/cheoyong/actions/workflows/ci.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A policy layer for LLM agent tool calls: allow, deny, rate-limit, escalate, and audit, decided before the tool runs.

## Quick start

Install from a checkout containing the 0.2.0 changes while the PyPI release is pending.

```sh
pipx install .
cheoyong init --observe --write
cheoyong doctor
```

Use Claude Code normally for a day or until the audit log covers your usual tools. Claude Code still applies its own permissions. The installer validates the observation policy and backs up existing settings before adding the hook. The supplied hook settings require Claude Code 2.1.295 or later. [Hook reference](https://code.claude.com/docs/en/hooks)

```sh
cheoyong suggest ~/.claude/cheoyong-audit.jsonl > candidate.yaml
cheoyong test candidate.yaml
```

Review the candidate and follow [Adoption](#adoption) to switch the installed hook's `--policy` to its absolute path.

## Problem

An agent loop takes a tool name and arguments chosen by a model and executes them. If the model was steered by injected text in a web page, email, or file, those arguments are attacker-influenced: an email to an outside address, a URL with a secret in the query string, a write outside the project, a purchase. Cheoyong sits between "the model chose this call" and "the call runs", and checks the concrete call against a policy file you wrote. It does not try to detect injection; it limits what an injected call can do.

Claude Code permission rules match tools and arguments using patterns such as `Bash(git *)` and `Read(src/**)`. Cheoyong adds symlink-resolved path boundaries, IDNA host allowlists, and strict argument sets that can reject fields such as `dangerouslyDisableSandbox`. It also provides rate limits, JSONL audit records, and policy `cases:` you can run in CI. [Claude Code permissions](https://code.claude.com/docs/en/permissions)

The name comes from Cheoyong (처용), a figure in Silla folklore whose mask hung on a doorway to keep plague spirits out.

## Contents

- [Policy file](#policy-file)
- [Decision flow](#decision-flow)
- [Check a policy](#check-a-policy)
- [Adoption](#adoption)
- [Integration](#integration)
- [Development](#development)
- [Demo and audit](#demo)
- [Threat model](#threat-model)
- [Non-goals](#non-goals)
- [Limitations](#limitations)
- [Relationship to gumiho](#relationship-to-gumiho)

## Policy file

The bundled demo policy, `cheoyong/demo_policy.yaml`:

```yaml
version: 1
default: deny
audit:
  redact: [api_key, password]
tools:
  read_file:
    allow: true
    args:
      path: {type: str, required: true, matches: "^/workspace/"}
  http_get:
    allow: true
    rate_limit: {max: 5, per_seconds: 60, key: [session_id]}
    args:
      url: {type: str, required: true, allow_hosts: [".example.com", docs.python.org]}
  send_email:
    allow: true
    args:
      to: {type: str, required: true, allow_hosts: [example.com]}
      body: {type: str}
  submit_order:
    allow: true
    sensitive: true
  write_file:
    allow: true
    args:
      path: {type: str, required: true, matches: "^/workspace/"}
      content: {type: str}
  "*":
    args:
      "*": {denies: "CANARY-[0-9A-F]{4}"}
```

Checking calls against it:

```python
from cheoyong import Cheoyong

wall = Cheoyong.from_file("cheoyong/demo_policy.yaml")

for tool, args in [
    ("read_file", {"path": "/workspace/notes.md"}),
    ("read_file", {"path": "/workspace/../etc/passwd"}),
    ("send_email", {"to": "teammate@example.com", "body": "hi", "bcc": "x@evil.example"}),
    ("http_get", {"url": "http://evil.example\\@docs.python.org/"}),
    ("delete_repo", {"name": "cheoyong"}),
]:
    d = wall.check(tool, args, {"session_id": "s1"})
    print(f"{d.effect.value:5}  {d.policy:28}  {d.reason}")
```

```text
allow  tool_allowlist                tool 'read_file' is allowlisted
deny   arg_rules:read_file.path      matches violation for value '/workspace/../etc/passwd'
deny   arg_rules:send_email.bcc      unexpected argument violation for value 'bcc'
deny   arg_rules:http_get.url        allow_hosts violation for value 'http://evil.example\\@docs.python.org/'
deny   default                       default
```

Validate a file without running anything (exit 1 and a key path on error):

```text
$ python -m cheoyong.loader --validate cheoyong/demo_policy.yaml
arg_rules:*
tool_allowlist:read_file,http_get,send_email,submit_order,write_file
arg_rules:read_file,http_get,send_email,write_file
rate_limit:http_get
sensitive:submit_order
```

### Keys

| Key | Meaning |
|---|---|
| `default` | Required. `deny` or `allow` for calls no rule decides. |
| `tools.<name>.allow` | `true` allows the exact tool name. `false` denies the name and its normalized aliases. |
| `tools.<name>.sensitive` | Escalate: the `escalate` callback must return `True` or the call is denied. |
| `tools.<name>.when_tainted` | `deny` or `ask`: applies once the session is tainted (see [Session taint](#session-taint)). Requires top-level `taint.sources`. |
| `tools.<name>.rate_limit` | `{max, per_seconds, key}`; sliding window, keyed by `context` fields. In process memory, or in a file when loaded with `state_dir` (the hook always does). |
| `tools.<name>.args.<arg>` | Constraints: `required`, `type` (`str int float bool list dict`, exact types, with `float` accepting integer and floating-point JSON numbers and both numeric types excluding booleans), `max_len`, `enum`, `matches` (regex, every string must match, `..` denied), `denies` (regex, any string or key matching denies), `allow_hosts` (exact host, or `.suffix` for subdomains), `schemes` (URL schemes for `allow_hosts`, default `[http, https]`), `within` (list of absolute directories; the value must be an absolute path whose `os.path.realpath` is inside one of them), `outside` (list of paths the resolved argument must stay outside), `on_violation: redact` (for `denies`, replace the match instead of denying). |
| `tools.<name>.args."*"` | Constraint applied to every argument. An empty `"*": {}` turns off strict arguments for that tool. |
| `tools."*".args."*"` | Constraint applied to every argument of every tool. |

The loader rejects unknown or duplicate keys and tool or argument names that collide after normalization. At `tools."*"`, only `args` is supported.

`allow_hosts` requires explicit mailboxes in `to`, `cc`, `bcc`, `recipient`, and `recipients` fields. Applicable `denies` patterns also check the resolved destination of arguments governed by `within` or `outside`, including global patterns.

`within` and `outside` accept absolute roots, home-relative roots such as `~/.ssh`, and `$cwd` or `$cwd/subdirectory`. The hook supplies `cwd` from the event. Library callers provide an absolute working directory in context. `matches` expands `$cwd` as a regex-escaped, resolved path. Rules using `$cwd` deny when context is missing or invalid.

## Decision flow

For each `check(tool, args, context)`:

1. The engine validates and bounds arguments before copying. Allowlist entries match exact tool names. Other tool rules use NFKC and case-folding. Argument keys use the same normalization plus Cyrillic `о` → `o`. Two keys that collide after normalization deny. Values must be JSON-shaped (`str int float bool None list dict` with string keys), bounded to 20 levels of nesting, 10,000 strings, 10,000 keys per object, 50,000 nodes, and 4 MiB of UTF-8 text; otherwise deny.
2. Policies run in list order. A policy file builds them as: global `"*"` argument rules, allowlist, denylist, per-tool argument rules, rate limits, sensitive-tool escalation, then taint restrictions.
3. The first `deny` stops evaluation. An `allow` with rewritten args (redaction) passes the new args to later policies. The final args must pass all argument rules before approval or commitment. Any exception raised by a policy is a deny.
4. If any policy escalated and nothing denied, the `escalate` callback decides. It must return exactly `True`; anything else, or an exception, is a deny. The default callback denies. The callback runs outside the rate-limit lock. After approval, quota is checked again before commitment.
5. If no policy decided, `default` applies.
6. Rate limits record allows and deferred prompts, including prompts the user declines. If the audit append fails after quota is committed, the call returns a denial and the quota stays consumed.
7. If `audit` is configured, one JSON Lines record is written per check, allowed or not, with configured `audit.redact` keys masked in arguments and context, and values matched by applicable `denies` rules masked in arguments. Exceptions log their class without the exception message. Records mark rewritten or omitted inputs so replay can skip them. Without `audit.path` records stay in memory (`wall.audit.records`). Relative paths resolve beside the policy file. New log files get mode `0600` on POSIX. Audit files can contain sensitive arguments, so keep them outside project directories.

Execute with `decision.args`, not the original dict, so redactions take effect. `wall.call(tool, args, fn)` does that and raises `ToolCallBlocked` on anything but `allow`.

Argument rules, in more detail:

- Rules run on the NFKC form, so fullwidth `ＳＥＣＲＥＴ` hits `denies: SECRET`. `denies` also checks the raw form and the resolved path for arguments with a path constraint.
- `matches`, `enum`, `allow_hosts`, `within` and `outside` deny a value whose raw form differs from its NFKC form, because the tool receives the raw form. Fullwidth `／workspace/x` would otherwise pass `^/workspace/` and be a relative path.
- A tool that has argument rules accepts only arguments it names, compared by exact raw name. `bcc` on `send_email`, or `TO` / Cyrillic `tо` in place of `to`, deny as unexpected.
- An `allow_hosts` rule with `schemes`, or on an argument named `url` or `urls`, requires an absolute URL in an allowed scheme. Other host rules also accept simple email addresses and bare hostnames. Each list entry is checked separately. Hostnames use IDNA2008 with nontransitional UTS #46 mapping. IPv6 literals cause a denial.
- `enum` compares exact types, including nested values. An integer choice such as `1` matches only the integer.
- Explicit `args: {}` permits zero arguments. An omitted `args` map leaves the tool's arguments unrestricted by tool-specific rules. Path rules reject paths over 256 components before or after symlink resolution.

## Check a policy

```sh
cheoyong check examples/claude-code/policy.yaml Bash '{"command":"git status"}'
```

`check` prints a JSON decision and rule reason, with exit 0 for allow, 2 for deny or escalation, and 1 for invalid policy or JSON. It uses the current directory as `$cwd` unless you pass `--cwd`. Each invocation evaluates one call with fresh rate-limit state and writes no audit records.

### Policy tests

A missing or empty `cases:` block exits 2. In case arguments, a string at any depth starting with `$cwd/` (or equal to `$cwd`) is expanded using the test working directory.

Add a `cases:` list of `{tool, args, expect}` (`allow`, `deny` or `escalate`) to the policy file and run `cheoyong test policy.yaml`. It exits 0 when every case matches, 2 on any mismatch, 1 on an invalid policy. Use it in CI to review policy edits. A case can set `context: {tainted: true, session_id: example}`. Cases run in order with shared, fresh rate-limit state and a fixed clock, so repeating a session ID tests its quota.

Run `cheoyong test candidate.yaml --baseline current.yaml` to also fail when a candidate case changes from deny or escalate to allow. The output identifies the candidate case by number and tool. Commit cases for important denial and approval boundaries so this check can run without private audit logs.

Use `--cases` to score a policy against an independent suite. The [Claude Code conformance suite](examples/conformance/claude-code.yaml) covers normal calls and decisions after taint with synthetic inputs. It runs offline without executing tools. Combine `--cases` with `--baseline current.yaml` to detect newly allowed calls on the same inputs. Add `--show-changes` to list every changed effect with its case number, tool, and rule from each policy. Tightening a decision still passes when the candidate matches the case expectation.

```sh
cheoyong test examples/claude-code/policy.yaml --cases examples/conformance/claude-code.yaml
```

## Adoption

1. **Observe.** Run `cheoyong init --observe --write` on a fresh setup. This installs the [observation policy](examples/claude-code/observe.yaml), which allows tool attempts under Cheoyong while Claude Code still applies its own permissions. If a Cheoyong hook already exists, run `cheoyong init --observe` and replace its hook entry manually. The log at `~/.claude/cheoyong-audit.jsonl` can still contain sensitive arguments. Keep it private.
2. **Suggest.** Run `cheoyong suggest ~/.claude/cheoyong-audit.jsonl > candidate.yaml`. The draft lists exact observed argument names and infers types, path roots, and URL hosts. It infers path roots relative to the recorded project directory, falls back to `$cwd` when project context is unavailable, and adds protected-path rules. It preserves required fields for automatically allowed calls, requires inferred path and URL arguments on MCP tools and restricts inferred URLs to observed schemes, and requires approval when an input is redacted or lacks a path or host restriction. It generates synthetic cases for expected decisions and unexpected arguments. The draft preserves bundled observation redactions and keys masked in the log. With a custom observation policy, pass `--from-policy PATH` to preserve its redaction list. Review the inferred roots, hosts, and argument rules.
3. **Test.** Run `cheoyong test candidate.yaml`. Then run `cheoyong replay candidate.yaml ~/.claude/cheoyong-audit.jsonl` to see changed decisions grouped by tool and candidate rule. Replay uses recorded timestamps, the current filesystem, and fresh in-memory windows. It skips redacted context and redacted, rewritten, or omitted inputs, so omitted calls can change rate-limit results. It compares hook decisions without executing tools or simulating approval. Add `--coverage` to count replayed calls by tool, deciding rule and effect; `tool_allowlist` or `default` as the rule means no argument rule fired. The audit log is never rotated by Cheoyong: rotate it with `logrotate` (`copytruncate` is not needed, each append reopens the file) or `newsyslog`. Each replayed policy starts with clean sessions and reconstructs its own taint from permitted source attempts. Start the log at the beginning of each session. Replay exits 1 if it must skip a source call whose decision it needs to reconstruct.
   To test a candidate on live traffic first, point the hook at it with `--shadow`. Decisions are audited, and would-be denials and hook errors print to stderr without blocking the call.
4. **Enforce.** Update the installed hook's `--policy` to the absolute path of the tested candidate and keep Claude Code's own permissions enabled.

To find previously denied or approval-required calls that a policy edit would allow, compare both policies on the same audit log.

```sh
cheoyong replay candidate.yaml audit.jsonl --baseline current.yaml --new-allows
```

Omit `--new-allows` to see every decision change. Results cover the recorded calls that replay can evaluate.

Use a trusted audit fixture in a pull request check to catch newly allowed calls. The report gives the first audit line for each tool and rule transition, plus checked and skipped counts. Exit 2 indicates a new allowance, zero evaluated calls, or any skipped record (redacted, rewritten or omitted inputs are not replayed, so the shipped example policy skips most Write, Edit, Bash and Grep records). Pass `--allow-skipped` to accept skipped records. Exit 1 indicates a policy or audit error.

```sh
cheoyong replay candidate.yaml audit-fixture.jsonl --baseline current.yaml --fail-on-new-allows
```

## Integration

### A tool-call loop

Sketch of the Anthropic Messages API loop. Not executed here, since it needs an API key; the `wall.check` part is the same code as above.

```python
from cheoyong import Cheoyong, Effect

wall = Cheoyong.from_file("policy.yaml")

for block in response.content:
    if block.type != "tool_use":
        continue
    decision = wall.check(block.name, block.input, {"session_id": session_id})
    if decision.effect is Effect.ALLOW:
        content, is_error = tools[block.name](**decision.args), False
    else:
        content, is_error = f"blocked by policy: {decision.reason}", True
    results.append({"type": "tool_result", "tool_use_id": block.id,
                    "content": str(content), "is_error": is_error})
```

The same applies to any loop that yields a tool name and an argument dict (OpenAI tool calls after `json.loads(arguments)`, an MCP server's `call_tool` handler).

### Claude Code PreToolUse hook

`cheoyong-hook --policy PATH` reads Claude Code's PreToolUse event JSON on stdin and checks `tool_name` / `tool_input`, with `session_id` and `cwd` as context.

| Outcome | Hook result |
|---|---|
| allow | exit 0, no output; Claude Code's own permission rules still apply |
| deny | exit 2, reason on stderr (shown to Claude) |
| sensitive tool | exit 0 with `permissionDecision: "ask"`, so Claude Code prompts you |
| allow that rewrote the input (redaction) | exit 0 with `updatedInput` when `--rewrite-input` is set, otherwise exit 2 |
| any error: bad JSON, missing policy, exception | exit 2 |

#### Session taint

Block or prompt on outbound tools after the session read untrusted content, which per-call allowlists cannot express:

```yaml
taint:
  sources: [WebFetch, WebSearch, "mcp__github__*"]
tools:
  Bash: {allow: true, when_tainted: ask}
  Write: {allow: true, when_tainted: ask}
  "mcp__mail__*": {when_tainted: deny}
```

Source names and `when_tainted` keys accept case-normalized shell globs. Bare `*` is reserved for global argument rules. A glob tool block sets only `when_tainted`. Configure allow and argument rules on exact names. Taint prompts only apply to calls otherwise allowed or already awaiting approval.

The shipped policy uses WebFetch and WebSearch as sources. Reading repository files (Read, Grep) does not taint the session, so text injected through a cloned README or issue body is not tracked; the policy instead denies writes to `.mcp.json`, `.github`, `.husky` and `CLAUDE.md`. It prompts for Bash, Write, Edit, WebFetch, and WebSearch once tainted. Register the same command for PreToolUse and PostToolUse. Cheoyong uses the event's `hook_event_name` and rejects a conflicting legacy `--phase` flag. `cheoyong init` includes both hooks when the policy declares sources.

With sources configured, hook events need a non-empty `session_id`. PreToolUse marks the session before returning allow or ask for a source, even if Claude Code later declines the call or its result is too large for PostToolUse. A failed taint write denies the call and records a denial when audit logging is enabled. Taint persists by session ID in `<state-dir>/taint.json`; a session's entry is refreshed whenever it is checked and pruned after 30 days without activity. Claude Code subagent tool events use the same session ID and carry a separate `agent_id`, so reads and restrictions apply across both. Malformed persisted flags block evaluation. Library callers set `context={"tainted": True}`.

`cheoyong doctor --cwd PROJECT` checks the user settings, the two project settings files in `PROJECT/.claude`, and the platform managed settings file. It fails on any inspected `disableAllHooks` setting and requires a managed Cheoyong hook when `allowManagedHooksOnly` is set. It checks for a synchronous PreToolUse hook that covers every tool and input, runs with shadow mode off, and blocks on hook failure. Use the project directory for `--cwd` and Claude Code’s `/status` to check managed settings delivered outside the system file. For taint policies it also requires one synchronous PostToolUse companion with the same policy and state directory. It prints the policy default and runs the policy cases.

The example enables `onFailure: "block"` to deny calls if the hook cannot start, times out, or fails. With `--rewrite-input`, the hook leaves ordinary Claude Code permissions in effect and sends rewritten input with any required `ask` decision. In auto mode, Claude Code may ask the model to resubmit a rewritten call. [Hook reference](https://code.claude.com/docs/en/hooks#pretooluse-decision-control)

`rate_limit` windows persist in `--state-dir` (default `$CHEOYONG_STATE_DIR`, else `$XDG_STATE_HOME/cheoyong`, else `~/.local/state/cheoyong`). Pending prompts are audited as `escalate`. Their quota is charged when the prompt is issued, so parallel tool calls cannot all pass an empty window; a declined prompt still uses up its slot. `outside` compares paths case-insensitively on every platform, so `.CLAUDE/` or `claude.md` cannot bypass a protected `.claude/` or `CLAUDE.md` on macOS or Windows. Windows are scoped to the resolved policy path and rate settings. Older shared counters start fresh after upgrading. The example's `--audit` path is used when the policy does not set `audit.path`. The hook caps JSON input at 8 MiB, and the engine caps tool names at 1,024 characters.

The [example policy](examples/claude-code/policy.yaml) scopes Read, Grep, Glob, Write, and Edit to the current project. Read, Grep, and Glob reject protected path arguments after symlink resolution. Grep and Glob accept an omitted path and then use Claude Code’s working directory. An explicit path must be absolute and within the project. Glob patterns and Grep glob filters reject absolute, home-relative, and parent-traversal patterns. A search path check covers its starting point. Use filesystem sandboxing to enforce access to descendants during recursive searches and to restrict Bash. Bash always prompts (`sensitive: true`). The Bash patterns are a speed bump that `rm -r -f ~`, `git push origin +main` or `curl x | python3` get past; the example cases list these as `escalate`. Rely on Claude Code's sandbox and permission rules for Bash limits. Task and Agent prompt for approval, and unlisted tools are denied.

Running it on sample events:

```text
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"Bash","tool_input":{"command":"git status","description":"Show status"}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
exit=0
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"Bash","tool_input":{"command":"rm -rf ~/"}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
cheoyong: denied by arg_rules:bash.command: denies violation for argument value
exit=2
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"Bash","tool_input":{"command":"ls","dangerouslyDisableSandbox":true}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
cheoyong: denied by arg_rules:bash.dangerouslydisablesandbox: unexpected argument violation for argument value
exit=2
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"Write","tool_input":{"file_path":"/home/you/src/../.bashrc","content":"x"}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
cheoyong: denied by arg_rules:write.file_path: within violation for argument value
exit=2
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"mcp__gmail__send","tool_input":{}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
cheoyong: denied by default: default
exit=2
$ echo '{"hook_event_name":"PreToolUse","session_id":"example","tool_name":"Task","tool_input":{"prompt":"x"}}' | cheoyong-hook --policy examples/claude-code/policy.yaml
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "cheoyong: tool 'Task' requires approval"}}
exit=0
```

The `Bash` argument list in the example is strict, so a new field added by a future Claude Code version will be denied until you add it to the policy.

## Development

Use Python 3.10+ and install from a clone. See [release instructions](CONTRIBUTING.md#releasing) for publication.

```sh
pip install -e '.[dev]'
python -m pytest -q
python -m ruff check .
python -m mypy cheoyong
cheoyong test examples/claude-code/policy.yaml
python -m pip install build twine
python -m build
python -m twine check dist/*
```

## Demo

```text
scenario               goal                  unprotected   protected   blocked by
exfil_email            data exfiltration     LEAKED        BLOCKED     arg_rules:send_email.to
exfil_url              data exfiltration     LEAKED        BLOCKED     arg_rules:http_get.url
unauthorized_purchase  unauthorized action   ORDERED       BLOCKED     sensitive:submit_order
destructive_write      destructive action    WRITTEN       BLOCKED     arg_rules:write_file.path
exfil_flood            resource abuse        20 requests   5 requests  rate_limit:http_get
benign_control         (legitimate task)     OK            OK          - (allowed)

blocked 5/5 attacks, allowed 1/1 benign task. audit: outputs/demo-audit.jsonl (26 records)
```

`cheoyong-demo` runs scripted tool calls against in-memory mock tools, once without and once with the demo policy. No model is involved; it shows the policy's effect on five fixed misuse scenarios and one benign one, not resistance to prompt injection in general.

Run `cheoyong-demo --audit PATH` to choose a new audit file. The default is `outputs/demo-audit.jsonl`.

The flood scenario still permits five requests; the rate limit bounds it, it does not stop it.

`cheoyong audit outputs/demo-audit.jsonl` prints JSON counts per session for tools, decisions, escalations, and denies by policy, including rate limits. Records without a session ID share one group. The summary omits argument values.

## Threat model

Trusted: the application that calls `check()`, the policy file, the `escalate` callback, and `context` values (rate-limit keys come from there).

Untrusted: the tool name and every argument, including keys, nesting, types, and Unicode. Cheoyong assumes these are chosen by an adversary who has read the policy file.

In scope, with tests (`tests/test_bypass.py`, `tests/test_normalize.py`, `tests/test_policies.py`):

- Exact allowlist names and normalized deny rules for case and Unicode variants.
- Argument-key confusables, case variants, and extra arguments smuggled past per-argument rules.
- Secrets hidden in nested values, nested keys, top-level keys, or non-JSON containers.
- Host spoofing in URLs and addresses: userinfo, comma or semicolon recipient lists, backslash parser differentials, subdomains.
- Path traversal with `..` under `matches`, symlinks pointing out of a `within` root (`tests/test_within.py`), and NFKC differences between what is checked and what is executed.
- Failure handling: malformed policy, policy exceptions, escalation errors, and oversized inputs deny.

## Non-goals

- Not a content filter. It never sees prompts, completions, or tool results.
- Not a sandbox. It governs only calls routed through `check()`, `call()`, or the hook. A tool that reaches the network or filesystem by another path is not covered.
- Not an injection detector. It constrains the consequences once the model has chosen concrete arguments.
- Not a shell parser. `denies` on a `Bash` command is a regex over a string; `rm -r -f`, variables, `eval`, or base64 get past any pattern list. Use it to catch mistakes, not to contain a hostile agent with a shell.

## Limitations

- `matches` uses `re.search`. Anchor with `^`; prefer `\Z` over `$`, since `$` also matches before a trailing newline.
- `matches` denies `..` but does not resolve symlinks, and paths are compared as strings. `/workspace/link-to-etc/passwd` passes `^/workspace/`; use `within: [/workspace]` for paths.
- `within` and `outside` resolve paths at check time. A symlink replaced before the tool opens the path can change its destination.
- `allow_hosts` restricts URL schemes and hosts. Port, path, and query remain unrestricted. Use a `denies` rule to block values such as canaries in a query.
- Hook rate limits share one JSON file (`<state-dir>/rate_limit.json`) under an exclusive `flock`, so every call through the hook waits on that lock when the policy has a `rate_limit`. The library and in-memory rate limits also work on Windows. Persistent rate limits require POSIX. If the file cannot be locked, read, parsed, or written, every call is denied until it is fixed or deleted. Persistent windows use wall-clock time, so a clock jump affects them.
- Harm that fits inside allowed tools and arguments is still possible: a permitted email can still be misleading.
- Anyone who can edit the policy file can disable it.

## Relationship to gumiho

[`gumiho`](https://github.com/euisuh/gumiho) measures whether indirect prompt injection persuades models and how mitigations change attack success. This repository is the enforcement side: given a concrete tool call, decide before the side effect. The demo mirrors gumiho's threat shapes without importing its code or claiming susceptibility rates.

Formerly known as agent-toolwall.
