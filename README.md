# poc-harness — the polite AI bug-bounty hunter 🕵️

**An autonomous, black-box web pentest agent that confirms *real* bugs with evidence — designed to reduce ban risk.**

Most "AI hacking" tools are noisy scanners that hammer production, hallucinate
findings, and get your HackerOne/Bugcrowd account suspended. poc-harness is the
opposite: a scope-gated, non-destructive-by-default, rate-limited agent that proves a vulnerability
the way a triager wants to see it — with the raw request/response — and stops.
It is a careful tool, not a magic shield — read **[Limits & honest caveats](#limits--honest-caveats)** before you point it at anything.

```text
╭────────────────────────────── POCH / LIVE RUN ────────────────────────────────────╮
│ POCH   MockShop   ollama / qwen35-9b-256k                                          │
│ Goal: map the surface and safely confirm access-control and injection issues      │
│ Step 8/40  ##################----  2.4s                                           │
│ Plan  ->  ScopeCheck  ->  Act  ->  Verdict                                         │
│ #  action              scope    verdict       note                                │
│ 5  check_idor          allow    CONFIRMED     /v1/orders/{id}                      │
│ 7  check_idor_semantic allow    CONFIRMED     marker-free response comparison     │
│ 8  check_blind_oast    allow    CONFIRMED     callback received                    │
│                                                                                   │
│       4                 1                 3                 4                     │
│     PAGES           ENDPOINTS         IDENTITIES         CONFIRMED                 │
╰───────────────────────────────────────────────────────────────────────────────────╯

╭ Offline demo [PASS] ──────────────────────────────────────────────────────────────╮
│ Confirmed IDOR, reflected XSS, and blind SSRF on the safe loopback mock.           │
│ Steps 9   Pages 4   Endpoints 1   Test identities 3   Confirmed findings 4          │
│ Report: .../poch_selftest/agent_evidence/report.md                                 │
╰───────────────────────────────────────────────────────────────────────────────────╯
```

## Why it's built to reduce ban risk
Bug hunters are rightly terrified of automated tools torching their reputation.
No tool can *guarantee* you won't be banned — but every design decision here is
aimed at reducing that risk:

1. **One `scope.yaml` per program.** Built-in requests are checked against host,
   port, path, and resolved IPs; the socket connects to the validated IP. Ambient
   proxy settings and automatic redirects are disabled for target traffic. Private
   IPs require an explicit opt-in for self-owned targets. Browser and MCP traffic
   have documented limits because their own network stacks are outside that socket.
2. **Non-destructive by default.** `DELETE/PUT/PATCH` are blocked unless you opt in.
   `GET`/`POST` are allowed (login, and the business-logic/race checks use POST), so
   it's not *purely* read-only — impact is *demonstrated*, not *maximized*. No mass
   create/modify/delete to "prove" a bug.
3. **Polite rate limiting.** One clean request that proves the bug beats a thousand
   noisy ones. No scanner storm against prod.
4. **Automatic token redaction.** Your `Cookie`/`Authorization` never land in a report.
5. **Human-in-the-loop.** Sensitive actions (account creation, payload sends) ask first,
   unless you opt into full-auto.
6. **Evidence-based.** LLM actions are proposals. Only deterministic check results
   can produce a confirmed finding; insufficient evidence is reported as UNKNOWN.

## Limits & honest caveats
Real talk, so you can make an informed call before pointing this at a program:
- **Scope defaults to host-level, but can go finer.** `ScopeGuard` matches hostname by default
  (any port, any path). Scope a port with a `host:port` pattern in `in_scope_hosts`, and block
  paths with `out_of_scope_paths` (fnmatch) in `scope.yaml`.
- **Not purely read-only.** `GET`/`POST` are allowed; `check_business_logic` and the race test
  send `POST`, and **`check_race_condition` fires a concurrent burst that intentionally skips the
  polite throttle** (that's the test — it still counts against the budget). Those tools, and the
  low-level `http_request`, are gated behind human approval by default.
- **Rate + budget are now shared per-target.** The rate limit and the `max_requests` budget are
  enforced across *all* identities on one target (not per-session), so multiple accounts can't
  collectively outrun them.
- **Evidence is scrubbed but still sensitive.** Logged bodies/URLs have passwords, tokens, and
  JWTs redacted by default (`evidence.scrub_secrets`; set `log_bodies: false` to drop bodies
  entirely). Test-account passwords/sessions are **not** written to the state DB unless you set
  `persist_credentials: true`. Still treat the evidence dir as secret; wipe it with `poch clean`.
- **A cloud brain sees target data.** With `--provider claude|openai`, target responses (URLs,
  status, body snippets, the agent's observations) are sent to that provider in prompts as the
  agent reasons, and your API key is read from the environment (the run prints a notice). The
  local Ollama brain keeps all of it on your machine. Full detail: [`SECURITY.md`](SECURITY.md).
- **The browser is fully scope-gated.** When a `guard` is attached, Playwright intercepts *every*
  request the browser makes — documents, subresources, XHR/fetch, and each redirect hop — and
  aborts anything out of scope (the number dropped is returned as `blocked_requests`). Trade-off:
  a page that genuinely needs a third-party host (a CDN, an SSO origin) will have those requests
  blocked until you add that host to `scope.yaml`.
- **Email verification is partly automated.** For a local test inbox, set a `verify_spec` and
  `email_provider: local` (Mailpit/MailHog-style HTTP via `LocalHttpInboxProvider`) and the flow
  polls for the link/code and confirms it through the scope guard. The offline `MockEmailProvider`
  remains the default and cannot receive mail; CAPTCHA/MFA are detected and surfaced as a
  `manual-action-required` state rather than bypassed. See [`SECURITY.md`](SECURITY.md).

## What it does
- **Maps** a target's attack surface (pages, forms, parameters) — scope-bound crawler.
- **Creates** the test accounts it needs (disposable email via mail.tm, multi-identity).
- **Reasons** with an LLM — local **Ollama** (free, default), **Claude**, or **OpenAI** — to pick what to test where.
- **Checks** authorized targets for IDOR/BOLA, access control, reflected XSS, blind SSRF/XSS, CSRF, JWT verification flaws, and basic error-based SQLi.
- **Writes** a submission-ready Markdown report with the raw evidence.

## 30-second start (fully offline — no target, no API key, no model)
```bash
python selftest/run_agent_selftest.py          # scripted brain drives the real loop end-to-end
python selftest/run_agent_selftest.py --tui    # ...with the live dashboard
python selftest/run_features_selftest.py       # diffing / semantic-IDOR / OAST / browser handoff
python selftest/run_advanced_selftest.py       # self-healing / attack-chains / race / deser / stealth
python selftest/run_reliability_selftest.py    # recovery / prerequisites / risk-gating / sessions / plugin isolation
python selftest/run_benchmarks.py              # loopback CSRF/JWT/SQLi checks + versioned JSON artifact
python selftest/compare_benchmarks.py --help   # strict same-suite/same-case comparison
```
These scripts use a deliberately-vulnerable loopback app. The benchmark also runs
secure controls and reports true/false positives, accuracy, and per-check latency;
its small fixture set is a regression baseline, not a prediction of real-world accuracy.
Published results (deterministic oracles 6/6; the `qwen2.5:7b` autonomous agent 0/3
on the same fixture, with a failure analysis) are in
[`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md).
The end-to-end demo recons the target, makes two accounts, **confirms IDOR + reflected
XSS + a true per-user IDOR + blind SSRF**, and writes a Markdown report (its path is printed at the end).

## Quick start
```bash
python poch.py selftest agent  # safe loopback run; no live target or model needed
python poch.py doctor      # check your setup (brain, deps, PATH)
```
On Windows you can use the bundled launcher — `.\poch selftest agent`, `.\poch doctor` — no install, no PATH setup.

## Install
```bash
python -m pip install poc-harness
python -m pip install "poc-harness[all]"  # cloud LLM providers and browser support
python -m pip install "poc-harness[mcp]"  # optional MCP client bridge
```

The base install includes the `poch` command, the live Rich dashboard, and required HTTP/YAML/HTML packages.
The `all` extra adds Anthropic/OpenAI clients and Playwright for SPA browser handoff.
Install Chromium separately with `python -m playwright install chromium`.
For development from a clone, use `python -m pip install -e .` (or `python -m pip install -e ".[all]"`).

## Run it for real (authorized targets only)
```bash
poch init                 # interactive: asks program name, hosts, start URL, brain
poch init --defaults --confirm-authorization  # non-interactive setup after reading policy and obtaining permission
poch scope                # inspect the allowed hosts, paths, and request limits
poch doctor               # check provider, dependencies, and project config
poch run                  # live dashboard; auto-uses ./agent.yaml + ./profile.json from init
#   --no-tui                                plain output for logs or scripts
#   --yes                                   full-auto (skip approvals)
#   --provider claude --model claude-opus-5   stronger brain (set ANTHROPIC_API_KEY)
```
Review `scope.yaml` against the current program policy before running. The file is a
technical boundary, not legal authorization; it cannot verify that your permission is
current or covers the planned tests. `poch init` asks you to confirm this before it
writes a config.
Or try a legal practice target right now — see [`templates/`](templates/) (OWASP Juice Shop, DVWA).

## CLI (`poch`)
```
poch doctor     check environment + setup and suggest fixes
poch init       set up a program (scope + config), interactively
poch run        run the autonomous agent with the live TUI (auto-uses ./agent.yaml + ./profile.json)
poch recon      map a target's attack surface (crawl only)
poch report     build the Markdown report from an evidence dir
poch scope      validate and show what a scope.yaml allows / blocks
poch state      inspect an evidence/state.db (counts, findings, identities)
poch oast       start a standalone out-of-band callback listener
poch clean      delete an evidence directory (captured traffic, state, report)
poch selftest   run offline checks (agent | features | advanced | security | reliability) or browser integration
poch mcp-verify verify all configured MCP tool schema pins
poch plugin-verify show hashes for external check modules
poch version    show version + environment
```
`poch <command> -h` for options. On Windows use `.\poch <command>` (bundled launcher) if the
bare `poch` isn't on PATH — or `python poch.py <command>`.

> The built-in request path **blocks targets outside the configured technical boundary**.
> `scope.yaml` does not grant legal permission, and browser/MCP/plugin code has additional
> boundaries described in [`SECURITY.md`](SECURITY.md).

## Headline features
| Feature | What it buys you |
|---|---|
| **Differential Response Engine** (`agent/diffing.py`) | Marker-free IDOR proof: strips timestamps/tokens/nonces before comparing A's response to B's, so dynamic noise doesn't cause false positives. Also tells a real per-user IDOR apart from merely-public data. |
| **Hybrid Browser → API handoff** (`recon/browser.py`) | Playwright logs into JS/SPA apps, then hands the cookies/JWT to the fast `GuardedSession`. SPA support without the speed tax. (Optional dep.) |
| **Out-of-Band (OAST) listener** (`oast/`) | Catches blind SSRF/XSS via a local callback canary. Honest about reachability: set `public_base` to a tunnel for external targets. |
| **Live TUI dashboard** (`agent/dashboard.py`) | The `Plan → ScopeCheck → Act → Verdict` loop, live, powered by `rich`. |
| **Local-first brain** | Runs on your own Ollama for free; swap to Claude/OpenAI with one flag. |
| **Deterministic reliability layer** (`agent/tools.py`, `agent/recovery.py`) | A prerequisite gate validates every tool's runtime preconditions and argument shape before it runs; a failure classifier + bounded recovery controller detect retry loops, suggest fixes, and attempt a safe re-auth. The LLM proposes; deterministic code enforces. |
| **Operation risk gating** (`agent/governance.py`) | Every action is tiered `read_only` / `auth` / `state_changing` / `destructive`, with per-tier approval prompts and impact notes. `autonomy.read_only` blocks mutating tools; `autonomy.dry_run` plans and scope-checks without executing them. |
| **Check plugins** (`checks/`, `docs/PLUGIN_API.md`) | External modules require reviewed SHA-256 pins before import (`poch plugin-verify`), then run in an **isolated subprocess** with a scrubbed environment and scope-guarded HTTP (`plugins.isolate_subprocess`) — process isolation, not full OS sandboxing. |
| **CSRF, JWT, and SQLi checks** (`checks/csrf.py`, `checks/jwt.py`, `checks/sqli.py`) | Bounded probes use the scope-guarded session. State-changing CSRF and token-forgery checks require approval by default; SQLi uses GET and confirms only recognizable database errors. |
| **Response and network resilience** (`harness.py`) | Agent observations reduce HTML to bounded visible content; safe HTTP methods use bounded exponential retries that count against the request budget. |
| **SQLite state integrity** (`agent/state.py`) | WAL, a busy timeout, serialized transactions, and per-tool transaction scopes support consistent state writes. |
| **Role-based agents** (`agent/multi_agent.py`) | A Planner assigns workstreams, independent Checkers propose actions, and a Verifier reviews positive results. The central Orchestrator still owns approvals and execution. |
| **Bounded agent context** (`agent/context.py`) | Keeps compact recent observations and confirmed findings, with older actions summarized by tool; surface summaries are length-capped and secret-scrubbed. |
| **MCP tool bridge** (`agent/mcp_bridge.py`) | Optional MCP stdio/Streamable HTTP clients; explicit tool allowlists, required in-scope target arguments, approval prompts, and bounded scrubbed output. See [`docs/MCP_BRIDGE.md`](docs/MCP_BRIDGE.md). |
| **Comparable benchmark artifacts** (`selftest/benchmark_io.py`) | Versioned per-case reports, a same-suite comparator, CSV import for external agents, and a manifest path for prepared external suites. A generalized suite runner (`selftest/run_suite_benchmark.py`) drives the agent per-case with finding / AgentSecBench / XBOW adapters and records recovery/tool-call/token metrics. See [`docs/BENCHMARK_COMPARISON.md`](docs/BENCHMARK_COMPARISON.md). |

### From scanner to operator (Phase 3)
| Capability | What it buys you |
|---|---|
| **Multi-step attack chains** (`agent/planner.py`, `agent/chain.py`) | A dependency graph of steps where each one's output feeds the next: *leak a token → reuse it → reach `/admin`*. Not just isolated findings — composite impact. |
| **Self-healing loop** (`agent/healing.py`) | On a WAF/4xx/5xx block, the failing response is fed back to the LLM, which proposes a repaired retry (extra header, tweaked param), bounded to N tries. The agent adapts instead of stalling. |
| **Browser stealth + SPA waiting** (`recon/browser.py`) | Built-in anti-automation evasions (masks `navigator.webdriver`, WebGL, plugins; uses `playwright-stealth` if installed) and `networkidle` waiting + token pre-injection for React/Vue apps behind anti-bot. |
| **Business-logic testing** (`checks/business_logic.py`) | Abuses the *workflow* (negative quantities, price tampering) and flags when the server accepts it — the flaws fuzzers miss. |
| **Race conditions** (`checks/race_condition.py`) | `asyncio`+`httpx` fires a concurrent burst to break single-use actions (TOCTOU/locking), counting successes vs. what should be possible. |
| **Blind deserialization** (`checks/deserialization.py`, `agent/payloads.py`) | Sends pickle/PHP/JSON payloads carrying an OAST canary and watches for the callback — object injection proven out-of-band. |

## How the agent works
```
plan workstreams → checker proposals → select one action → authorize → act through ScopeGuard
   → verify evidence → update bounded memory + SQLite → repeat until finish/budget
```
In multi-agent mode, the Planner assigns bounded workstreams, Checkers propose
one action each, and the Verifier reviews tool-confirmed results. The Orchestrator
selects one action and still routes it through governance and `ScopeGuard`.
All capability lives in `agent/tools.py`; safety remains in
`agent/governance.py` + `harness.ScopeGuard`. Tools today: `recon_crawl`, `list_surface`,
`create_identity`, `browser_handoff`, `http_request` (with `heal`), `run_attack_chain`,
`check_idor`, `check_idor_semantic`, `check_access_control`, `check_reflected_xss`,
`check_blind_oast`, `check_business_logic`, `check_race_condition`, `check_deserialization`,
`check_csrf`, `check_jwt`, `check_sqli`,
`record_note`, `finish`.

## Add a check plugin

Add a Python module under `checks/` and export a `TOOL_PLUGIN` mapping. Startup
discovery registers it automatically; the orchestrator does not need edits.
The handler receives the shared context, so HTTP calls can stay on the
scope-checked `GuardedSession`:

```python
# checks/example.py
def run_tool(ctx, url: str) -> dict:
    identity = ctx.accounts.get("anon") or ctx.accounts.anonymous("anon")
    response = identity.session.get(url)
    return {"ok": True, "confirmed": response.status_code == 200, "url": url}

TOOL_PLUGIN = {
    "name": "check_example",
    "description": "One-line description shown to the agent.",
    "args": {"url": "in-scope URL"},
    "handler": run_tool,
}
```

See [`docs/PLUGIN_API.md`](docs/PLUGIN_API.md) for the full contract and safety
notes. Plugins are trusted Python code loaded into the agent process.

## Project layout
- `harness.py` — ScopeGuard + GuardedSession + evidence capture (the safety spine).
- `agent/` — orchestrator loop, pluggable LLM, SQLite state, governance, tools, dashboard, diffing, planner+chain (multi-step), healing (self-correction), payloads.
- `recon/` — scope-bound crawler (`crawler.py`) + browser handoff (`browser.py`).
- `identity/` — mail.tm temp-email + multi-account session manager.
- `oast/` — out-of-band callback listener for blind vulns.
- `checks/` — the confirmable bug modules.
- `report.py` — evidence + verdicts → Markdown.
- `cli/` — the `poch` command (run/recon/report/scope/state/oast/init/selftest).
- `templates/` — ready-to-use Juice Shop / DVWA configs.
- `selftest/` — loopback vulnerable app + offline proofs.

## The one boundary
It only ever talks to hosts a program has authorized you to test. Keep it that way,
and this tool keeps you *paid, not banned*.
