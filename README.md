# poc-harness — from "here are the steps" to "here is the proof"

A small framework that lets an AI (or you) **actually run** a proof-of-concept
against an **authorized, in-scope** bug-bounty target, capture the evidence, and
emit a submission-ready report — instead of just describing steps.

## Why this exists
Programs pay for **reproducible proof**, not theory. A report that says "this
*might* be IDOR" gets closed as Informational. A report that shows account A
reading account B's object, with the raw request/response, gets triaged and paid.

## The rules that keep you safe (and paid, not banned)
1. **One `scope.yaml` per program.** Fill it from the program's policy page.
   Every request is checked against it *before it leaves your machine*. Off-scope
   host → hard block. This is the whole ballgame — never disable it.
2. **Non-destructive by default.** DELETE/PUT/PATCH are blocked. You prove impact
   read-only. Never mass-create/modify/delete records to "demonstrate" a bug.
3. **Use accounts you own.** Prove cross-account bugs with *your own* A and B
   accounts. Never pull a real user's PII as your proof — reading one of your own
   test objects is proof enough for triage.
4. **Be a polite guest.** Rate limit is on. No scanners hammering prod. One clean
   request that proves the bug beats a thousand noisy ones.
5. **Stay in the lane.** Confirm the bug, capture it, stop. Don't pivot deeper,
   don't chain into infra you weren't invited to, don't exfiltrate. Impact is
   *demonstrated*, not *maximized*.
6. **Redact.** Evidence auto-redacts your Cookie/Authorization so you never paste
   a live session token into a report.

## Workflow
1. `cp scope.yaml` and fill it for your program (in/out-of-scope hosts).
2. Copy `run_example.py` per finding. Paste your **test-account** session values
   (from Burp or Firefox devtools) and the object/URL under test.
3. Run it. Check the printed verdict.
4. `python report.py evidence` → `evidence/report.md` to paste into the platform.

## What's included
- `harness.py`    — ScopeGuard + GuardedSession + evidence capture. `python harness.py` self-tests the gate.
- `checks/idor.py`           — cross-account object read (BOLA/IDOR).
- `checks/access_control.py` — endpoint that leaks to low-priv/anon.
- `checks/reflected_xss.py`  — proves unencoded reflection + context, no live payload spray.
- `report.py`     — evidence + verdicts → Markdown.
- `agent/`        — the autonomous orchestration layer (LLM core, state/memory, governance, tool registry, loop).
- `recon/`        — scope-bound attack-surface crawler (pages, forms, params).
- `identity/`     — temp-email (mail.tm) + multi-account session manager.
- `selftest/`     — a planted-vuln loopback target; `run_selftest.py` (checks) and `run_agent_selftest.py` (full agent) prove it offline.

## Verify it works right now (no live target, fully offline)
```
python selftest/mock_target.py &      # deliberately vulnerable, 127.0.0.1 only
python selftest/run_selftest.py       # exploits + confirms IDOR and XSS
python report.py selftest/evidence    # writes selftest/evidence/report.md
```

## The autonomous agent (`agent/`)
The checks above are the hands. `agent/` is the head: an LLM-driven loop that
maps a target, creates the test accounts it needs, picks which checks to run
where, confirms findings, and writes the report — all **inside the same Scope
Guard**. It follows the black-box, modular, tool-agnostic, stateful,
human-in-the-loop, evidence-based design.

```
plan (LLM picks a tool) -> authorize (governance / you) -> act (through ScopeGuard)
   -> observe -> record (SQLite state + audit log) -> repeat until finish/budget
```

Pieces: `agent/llm.py` (Ollama / Claude / OpenAI / scripted — swappable brain),
`agent/state.py` (SQLite memory), `agent/governance.py` (permission manager +
approval prompt), `agent/tools.py` (the actions it may take), `agent/orchestrator.py`
(the loop). Tools today: `recon_crawl`, `list_surface`, `create_identity`,
`check_idor`, `check_access_control`, `check_reflected_xss`, `record_note`, `finish`.

### Prove the whole agent offline (no live target, no API key, no model)
```
python selftest/run_agent_selftest.py          # ScriptedLLM drives the real loop end-to-end
python selftest/run_agent_selftest.py --real    # same safe mock, driven by your local Ollama brain
```

### Run it for real (authorized target only)
```
cp agent.yaml.example agent.yaml                # pick brain, limits, autonomy
cp target_profile.example.json profile.json     # register/login flow hints (optional)
# edit scope.yaml for the program FIRST — nothing runs outside it
python run_agent.py --config agent.yaml --profile profile.json
#   add --yes for full-auto; omit it to approve sensitive actions yourself
```
Default brain is your local Ollama (`qwen35-9b-256k`, free). Swap to Claude with
`--provider claude --model claude-opus-5` and `ANTHROPIC_API_KEY` set.

> The agent cannot test anything `scope.yaml` doesn't authorize. Autonomy changes
> *what it decides*, never *what it's allowed to touch*.

## Adding a new bug class
Each check is ~40 lines: take guarded session(s) + a `target` dict, send the
minimal request(s), decide confirmed/not, call `record_verdict(...)`. Copy
`checks/access_control.py` as your template. Good next ones: SSRF (via a callback
listener you control), open redirect, CSRF, auth/JWT flaws, SQLi (error/boolean,
read-only).

**One boundary this tool enforces and you should too:** it only ever talks to
hosts a program has authorized you to test. Keep it that way.
