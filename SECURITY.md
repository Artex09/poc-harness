# Security Policy

poc-harness is an **offensive** security tool: it sends real traffic to a target
and tries to confirm real bugs. That makes two things matter — how you *use* it,
and how *it* is built. This file covers both, plus exactly what data leaves your
machine.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.4.x   | ✅ |
| 0.3.x   | ❌ |
| < 0.3   | ❌ |

## Reporting a vulnerability in the tool

If you find a security issue **in poc-harness itself** (e.g. a way the Scope
Guard can be bypassed, a secret that leaks into evidence, a path traversal in the
report generator):

- **Do not** open a public issue.
- Use the repository's **Security → Report a vulnerability** (GitHub private
  security advisory) so it stays private until fixed.
- Please include a minimal repro and the version (`poch version`).

A Scope-Guard bypass — any way to make the agent send a request to a host, port,
or path that `scope.yaml` does not authorize — is treated as the highest
severity, because that boundary is the whole safety model.

## Authorized use only

This tool is for testing systems you are **explicitly authorized** to test
(your own, or a bug-bounty/pentest program whose scope and rules you follow).

- **`scope.yaml` is a technical boundary, not legal authorization.** It cannot
  verify that permission exists, is current, or covers a particular test. Read
  the target's current policy, obtain permission independently, and keep the
  scope file aligned with that permission. An incorrect or stale file can still
  cause unauthorized traffic.
- **Built-in target requests** pass through the scope guard, which checks host,
  port, path, resolved addresses, and every manually followed request. Private
  and non-public addresses are blocked by default; `rules.allow_private_addresses`
  is an explicit opt-in for self-owned local or private test targets.
- **External components have a wider boundary.** Browser requests are intercepted
  and rechecked, but browser DNS resolution cannot be pinned by the HTTP adapter.
  Browser downloads are disabled by default.
  External (non-builtin) `TOOL_PLUGIN` modules run in an **isolated subprocess**
  by default (`plugins.isolate_subprocess`) with a **scrubbed environment** (no
  API keys or inherited secrets) and their HTTP **routed back through the parent
  scope guard**, so a plugin cannot read parent-process secrets or reach
  out-of-scope hosts. That is process isolation, not full OS/container sandboxing.
  MCP servers still execute outside the guarded request path (stdio servers get a
  scrubbed environment by default, `mcp.allow_env_inherit`); MCP checks declared
  targets and pins tool schemas, but cannot control a server's own internal
  requests, redirects, filesystem access, or subprocesses. Use reviewed
  integrations in isolated test environments.
- **Non-destructive by default.** `DELETE`/`PUT`/`PATCH` are blocked unless you
  deliberately set `destructive_allowed: true`. `GET`/`POST` are allowed (login
  and the business-logic/race checks need `POST`), so it is not *purely*
  read-only — but it demonstrates impact, it doesn't maximize it.
- **Rate + request budget** are enforced per target, shared across all identities.
- **Human-in-the-loop** for sensitive tools (identity creation, payload sends,
  CSRF state-change probes, JWT forgery probes, SQLi probes, race/deserialization,
  low-level `http_request`) unless you opt into `--yes`.

Using it outside your authorization is on you, not the tool.

## What leaves your machine

**With the local brain (default, Ollama):** nothing leaves your machine except
the requests the agent makes to the **in-scope target**, plus — only if you use
temp-email identity creation — calls to the configured temp-email utility
(`mail.tm` by default). The LLM runs locally; no prompt data is sent anywhere.

**With a cloud brain (`--provider claude` or `--provider openai`):** as the agent
reasons, it sends to that provider, in its prompts:

- target **URLs** and HTTP **status codes** it has seen,
- **snippets of response bodies** (capped) and the agent's own observations/notes,
- the goal and plan text.

`llm.redact_cloud_prompts` defaults to `true` and applies local secret scrubbing
plus replacement of private IP literals and common local hostnames before a
Claude/OpenAI request is sent. This is a targeted reduction, not anonymization:
public target names, response content, and goals may still identify the system.
Set it to `false` only when the lost private-address context would prevent the
intended analysis and you accept sending that context to the provider.

Your provider **API key** is read from the environment (`ANTHROPIC_API_KEY` /
`OPENAI_API_KEY`). The provider may log or retain that data under its own policy.
The run prints a one-line notice when a cloud brain is active. **If target data
must not leave your machine, use the local Ollama brain.**

**Evidence on disk.** Captured request/response pairs go to the evidence
directory (`evidence/` by default). HTTP response bodies are capped at 5 MB by
default (`rules.max_response_bytes`, max 50 MB). Each stored record and check
verdict has a SHA-256 digest; traffic records are hash-chained. These hashes are
not externally signed, so they detect ordinary tampering but do not prove who
created an artifact. Passwords, tokens, and JWTs in bodies/URLs
are redacted by default (`evidence.scrub_secrets`; set `log_bodies: false` to
drop bodies entirely). Test-account passwords and session cookies are **not**
written to the state DB unless you set `persist_credentials: true`. Treat the
evidence directory as sensitive regardless, and wipe it with `poch clean`.
Audit-event arguments redact request bodies, headers, token-like fields, and
secret-looking values before they are written to SQLite.

## Known limitations that affect safety/coverage

- **Email verification is only partly automated.** When a `verify_spec` is set and
  a real inbox provider is configured (`email_provider: local`, the Mailpit/MailHog-style
  `LocalHttpInboxProvider`, or mail.tm), `AccountManager.create` polls the inbox for
  the link/code and confirms it **through the scope guard**. But the default provider
  is the offline `MockEmailProvider`, which receives no mail, so out of the box a
  target that requires a verified email is **not** verified automatically — configure
  a real inbox provider and a `verify_spec`, or handle the link manually. CAPTCHA and
  MFA challenges are **detected and surfaced** as a `manual-action-required` state
  (`_has_manual_challenge`), never bypassed.
- **Cloud-brain data exposure** (above) is inherent to using a hosted model: the
  model must see target data to reason about it. Only the local brain avoids it.
- **Browser third-party resources are blocked, not proxied.** The browser's
  scope gate aborts every out-of-scope request (subresources, XHR, redirect
  targets). A page that genuinely depends on an out-of-scope host will not load
  those resources until you add that host to `scope.yaml`.
- **Active checks use caller-controlled inputs.** The CSRF check sends one
  supplied GET or POST request with its configured token missing or mismatched;
  use harmless test-account data. The JWT check only probes a protected GET
  endpoint and caps local weak-secret candidates to a short list. The SQLi check
  sends two quote probes using GET and confirms only recognizable database
  errors; response differences without an error are reported as anomalies.
- **Retry policy is bounded.** Only GET, HEAD, and OPTIONS requests retry, with
  each attempt charged against the shared request budget. Other methods are not
  retried automatically, avoiding duplicate state changes.
- **External plugins run isolated, but are not fully sandboxed.** A SHA-256 pin
  must match before any `TOOL_PLUGIN` module is loaded. External modules then run
  in a subprocess with a scrubbed environment and their HTTP routed through the
  parent scope guard (`plugins.isolate_subprocess`, default on), so a plugin
  cannot read parent secrets or reach out-of-scope hosts — but native code can
  still consume local resources or touch the filesystem. Add only code you trust,
  and run untrusted plugins in a container/VM. Built-in checks run in-process by
  design. See [`docs/PLUGIN_API.md`](docs/PLUGIN_API.md).
