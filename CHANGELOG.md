# Changelog

All notable changes to poc-harness are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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

### Fixed
- **Installed-package bug (B3)**: `poch demo` and `poch selftest` shelled out to a
  path relative to the CLI that did not exist after `pip install`. The `selftest`
  package (and its `scope.yaml`) now ships in the wheel/sdist, the CLI resolves it
  via the installed package, and the suites write evidence to a writable temp dir
  instead of the (possibly read-only) install tree. Verified from a clean venv in
  a neutral directory.

### Changed
- `ScopeGuard.check` gained `enforce_method` (default `True`): browser subresource
  gating checks host/host:port/path scope without aborting the application's own
  non-GET requests, while our own attack traffic through `GuardedSession` stays
  method-gated.
- README caveats updated: browser is now fully scope-gated, email verification is
  not automated, and cloud-brain data exposure is spelled out.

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

[Unreleased]: https://github.com/Artex09/poc-harness/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Artex09/poc-harness/releases/tag/v0.3.0
[0.1.0]: https://github.com/Artex09/poc-harness/releases/tag/v0.1.0
