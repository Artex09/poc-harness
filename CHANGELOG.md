# Changelog

All notable changes to poc-harness are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Release workflow builds versioned wheel/sdist artifacts, validates distribution
  metadata, generates `SHA256SUMS`, and publishes stable or `-rcN` GitHub releases.
- Deterministic reports separate agent proposals from check-oracle outcomes and
  report `CONFIRMED`, `DISPROVEN`, or `UNKNOWN`; evidence records are hash-chained.
- Differential checks (`idor`, `idor_semantic`, `access_control`) now emit a real
  `DISPROVEN` state when a working baseline plus a negative control actively rules
  the issue out, and `UNKNOWN` when the baseline is missing or the result is
  ambiguous — a failed probe is never reported as "secure".
- `poch mcp-verify` and `poch plugin-verify` display and validate reviewed SHA-256
  pins before MCP tools or external check modules are exposed.
- Published reproducible benchmark results in `docs/BENCHMARK_RESULTS.md` with raw
  artifacts under `results/`: deterministic oracles 6/6 on the loopback fixture;
  the `qwen2.5:7b` autonomous agent 0/3 on the same fixture (zero false positives),
  with a failure analysis identifying the local-model driver as the bottleneck.
- Autonomous-reliability layer: a deterministic prerequisite gate runs before every
  tool call, a failure classifier + bounded recovery controller detect loops and
  attempt a safe re-auth, the surface is mapped to eligible checks as actionable
  affordances, and an optional recon/identity bootstrap seeds a run. The LLM only
  proposes; deterministic components enforce prerequisites, permissions, and verdicts.
- Operation risk tiers (`read_only` / `auth` / `state_changing` / `destructive`) with
  per-tier approval prompts and impact notes, plus `autonomy.read_only` and
  `autonomy.dry_run` modes that block or plan-only the mutating tools.
- External `TOOL_PLUGIN` modules run in an isolated subprocess with a scrubbed
  environment and HTTP routed back through the parent scope guard
  (`plugins.isolate_subprocess`); stdio MCP servers receive a scrubbed environment
  by default (`mcp.allow_env_inherit`).
- Session lifecycle: `verify_session`, `reauthenticate` from a stored `login_spec`,
  per-identity session capabilities (JWT/cookie/bearer), and a
  `LocalHttpInboxProvider` for Mailpit/MailHog-style email-verification workflows.
- Generalized suite benchmark runner (`selftest/run_suite_benchmark.py`) with
  finding / AgentSecBench / XBOW adapters, per-case isolated scope and evidence, and
  tool-call / request / recovery / token metrics. It never deploys datasets or targets
  non-loopback hosts without explicit `--allow-private` confirmation.
- `poch selftest reliability` (`selftest/run_reliability_selftest.py`, 58 assertions)
  covering failure classification, recovery/loop-breaking, the prerequisite gate,
  risk classification + approval, the session lifecycle, surface affordances, and
  external-plugin subprocess isolation (env scrubbing + scope enforcement).

### Changed
- Built-in HTTP traffic resolves all DNS answers, rejects non-public targets by
  default, connects to validated IP literals, ignores ambient proxies, disables
  automatic redirects, and caps response bodies at 5 MB by default.
- Browser requests recheck DNS and final navigation URLs; browser downloads are
  disabled. Cloud LLM prompts locally redact secrets and private IPs by default.
- `poch init` requires an explicit authorization confirmation; private IP access
  requires an explicit per-scope opt-in.
- The planner prompt tags all target-derived content as untrusted data and lists
  deterministic "actionable affordances"; a fault while building the prompt now
  surfaces instead of being mislabeled as a recoverable model parse error.
- Docs set expectations more carefully: the README headline no longer says
  "minimize ban risk" or "mostly read-only" (now "reduce ban risk" and
  "non-destructive by default", matching `SECURITY.md`), and the `SECURITY.md`
  email-verification note is corrected to reflect that verification is now partly
  automated via `verify_spec` + a real inbox provider (still offline/mock by default).

### Security
- Removed real-looking test-account credentials from the tracked `scope.yaml`
  (example passwords in `test_accounts` notes) and replaced them with placeholders,
  plus an inline warning not to store credentials in this git-tracked file. Keep
  credentials in the gitignored `agent.yaml`/`profile.json` or the environment.
- Scope documentation states that a technical allowlist does not grant legal
  authorization. MCP tool definitions are pinned and checked again before calls;
  external plugin source must match a configured hash before import.

### Fixed
- **CI `poch demo`:** the `demo` command (shipped in 0.3.0/0.4.0) had been dropped
  from the CLI while the `package` CI job still invoked `poch demo --no-tui` as its
  installed-package regression guard, failing the matrix. The command is restored
  as a thin wrapper over the offline agent self-test (`run_agent_selftest.py`),
  resolved from the installed package, so it also works from a clean wheel.
- **Critical:** the autonomous planner crashed on *every* step because
  `surface_affordances` queried a non-existent `pages.id` column (the `pages`
  primary key is `url`), so agent runs executed zero actions and exhausted their
  budget. The query now orders by `rowid`, and the planner no longer runs prompt
  construction inside the parse-recovery `try`, so a bug like this surfaces loudly
  instead of masquerading as a model parse error. Verified by the restored
  `run_agent_selftest` (9/9 steps, 4 findings CONFIRMED).
- `reauthenticate` could raise on a network/transport error during recovery and
  crash the run it was trying to rescue; it now reports the failure instead.
- `run_agent_benchmark.py` rejected the canonical loopback reference because it
  assumed each case path was `/{category}/...`; the fixture serves the `sqli`
  category under `/sql/...`. The runner now maps categories to fixture routes, so
  the autonomous-agent benchmark runs end to end.

## [0.4.0] - 2026-12-03

### Added
- First public PyPI release: install with `python -m pip install poc-harness`; optional
  integrations are available with `python -m pip install "poc-harness[all]"`.

- **CI** (`.github/workflows/ci.yml`): runs every self-test suite on a *minimal*
  install (base deps only, no optional extras) across Linux + Windows and Python
  3.10/3.13; separately builds the wheel/sdist, runs `twine check`, asserts the
  `selftest` package + `scope.yaml` ship, and runs the installed `poch` from a
  neutral directory — a regression guard for the installed-package bug below.
- **`SECURITY.md`** — vulnerability reporting, authorized-use policy, and an
  authoritative "what leaves your machine" section (local vs. cloud brain).
- **This changelog.**
- **Full browser scope-gating**: Playwright now intercepts *every* request the
  browser makes — documents, subresources, XHR/fetch, and each redirect hop — and
  aborts out-of-scope ones. `recon.browser.scope_allows_request` is the pure,
  unit-tested decision; `browser_login` returns `blocked_requests`.
- **Race-burst evidence**: the concurrent race-condition burst now records each
  request as evidence (shared `harness.http_evidence_entry` / `write_evidence`,
  secret-scrubbed), in addition to counting against the shared budget.
- **Real Playwright integration test** (`selftest/run_browser_integration.py`,
  `poch selftest browser`): launches headless Chromium against a loopback page that
  pulls in out-of-scope subresources/XHR plus an in-scope endpoint that 302-redirects
  off-host, and asserts the interceptor aborts every out-of-scope request (including
  the redirect hop) while in-scope resources load. A dedicated CI job runs it with a
  browser installed; `POCH_REQUIRE_BROWSER=1` turns a missing browser into a failure
  there rather than a skip.

### Fixed
- **Installed-package bug (B3)**: `poch demo` and `poch selftest` shelled out to a
  path relative to the CLI that did not exist after `pip install`. The `selftest`
  package (and its `scope.yaml`) now ships in the wheel/sdist, the CLI resolves it
  via the installed package, and the suites write evidence to a writable temp dir
  instead of the (possibly read-only) install tree. Verified from a clean venv in
  a neutral directory.
- **Browser requests now honor the shared budget + rate limit, and fail closed.**
  The Playwright interceptor runs each in-scope request through `guard.gate()`, so
  `route.fetch` traffic counts against `max_requests` / `max_rps` instead of
  bypassing them; and if a hop can't be fetched-and-gated it is now aborted rather
  than `continue_()`d (which would have restored ungated internal redirect-following
  on the error path). The browser integration test gained a budget-enforcement case.

### Changed
- `ScopeGuard.check` gained `enforce_method` (default `True`): browser subresource
  gating checks host/host:port/path scope without aborting the application's own
  non-GET requests, while our own attack traffic through `GuardedSession` stays
  method-gated.
- README caveats updated: browser is now fully scope-gated, email verification is
  not automated, and cloud-brain data exposure is spelled out.
- Version bumped to **0.4.0**. Corrected remaining over-claims: the CLI banner and
  package description no longer say "read-only" / "won't get you banned" — the agent
  sends `POST` and an intentional race burst, so it is *non-destructive by default*,
  not read-only, and nothing can guarantee you won't be banned.

## [0.3.0] - 2026-11-30

Autonomous agent, depth features, a real CLI, and a security-hardening pass.

### Added
- **Autonomous agent layer**: orchestrator loop (plan → authorize → act → observe
  → record), pluggable LLM (Ollama/Claude/OpenAI/Scripted), SQLite state, governance
  (human-in-the-loop), tool registry, scope-bound recon crawler, temp-email
  multi-identity accounts, OAST listener, Markdown report.
- **Phase 2**: Differential Response Engine + semantic IDOR (marker-free, public-vs-
  per-user), blind SSRF/XSS via OAST, Playwright browser→API handoff + stealth, live
  `rich` TUI, Juice Shop / DVWA templates.
- **Phase 3**: multi-step attack chains (`planner` + `chain`), self-healing retry
  loop, and business-logic / race-condition / blind-deserialization checks.
- **`poch` CLI**: `run/recon/report/scope/state/oast/init/demo/doctor/clean/selftest/
  version`, installable via `pip install -e .` (`[all]` extra for TUI/LLM/browser).

### Security
- Secret scrubbing + `EvidencePolicy` for logged bodies/URLs; `host:port` and
  `out_of_scope_paths` scoping; a shared per-target rate limit **and** `max_requests`
  budget across all identities; test-account credentials not persisted by default;
  cloud-brain disclosure on run; `poch clean` to wipe evidence.

## [0.1.0] - 2026-09-14

Initial PoC-validation harness.

### Added
- `ScopeGuard` + `GuardedSession` (scope-gated, evidence-logging HTTP) and the
  `idor` / `access_control` / `reflected_xss` checks.
- Evidence capture with header redaction, `report.py`, and a loopback self-test
  against a deliberately-vulnerable mock target.

[Unreleased]: https://github.com/Artex09/poc-harness/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Artex09/poc-harness/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Artex09/poc-harness/releases/tag/v0.3.0
[0.1.0]: https://github.com/Artex09/poc-harness/releases/tag/v0.1.0
