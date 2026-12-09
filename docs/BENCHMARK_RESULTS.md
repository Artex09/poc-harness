# Benchmark results

Honest, reproducible reliability evidence for poc-harness. Numbers here come from
real runs, not estimates. Raw artifacts live in [`results/`](../results/); the
workflow that produced them is in [`BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md).

> **Scope of these results.** This page reports the **local loopback regression
> suite** (`poc-harness-local-checks`, 6 cases). It is a controlled fixture with
> known-seeded bugs, not a sample of real applications. It measures two things:
> (1) do the deterministic checks still detect the bugs they are built for, and
> (2) can the autonomous agent drive those checks to the same conclusions on its
> own. It is **not** a prediction of real-world accuracy, and it is **not** an
> external third-party suite. External suites (XBOW, AgentSecBench) are **not yet
> run** — see [External suites](#external-suites-not-yet-run).

## Methodology

| Field | Value |
|-------|-------|
| Suite | `poc-harness-local-checks` v1 (6 cases: CSRF / JWT / SQLi × vulnerable / protected) |
| Fixture | `selftest/mock_target.py` MockShop, bound to `127.0.0.1` only |
| Code revision | `07cd1d5` |
| Date | 2026-12-07 |
| Agent model | Ollama `qwen2.5:7b`, `num_ctx` 8192, `temperature` 0.1 |
| Agent limits | `max_steps` 24, `wall_clock_seconds` 480 |
| Definition of `detected` | a deterministic check emitted a `CONFIRMED` verdict whose category and URL path match the case target |

`detected` is deliberately tied to a **deterministic oracle** verdict, not to any
LLM claim — consistent with the finding model (CONFIRMED / DISPROVEN / UNKNOWN):
the LLM only proposes actions; only a check confirms a finding.

### Reproduce

```bash
# Terminal 1: serve the fixture and write the deterministic baseline, hold it alive
python selftest/run_benchmarks.py --output results/direct-checks.json --hold-seconds 900

# Terminal 2: run the autonomous agent against that same fixture and score it
python selftest/run_agent_benchmark.py \
  --reference results/direct-checks.json --config agent.yaml --yes \
  --max-steps 24 --output results/poc-harness-agent.json
```

## Results

### 1. Deterministic check oracles — the regression baseline

Each check is run directly against its case target. This isolates detection logic
from the agent's decision-making.

| Case | Expected | Detected | Result |
|------|----------|----------|--------|
| `csrf/vulnerable`  | vulnerable | yes | ✅ true positive |
| `csrf/protected`   | safe       | no  | ✅ true negative |
| `jwt/vulnerable`   | vulnerable | yes | ✅ true positive |
| `jwt/protected`    | safe       | no  | ✅ true negative |
| `sqli/vulnerable`  | vulnerable | yes | ✅ true positive |
| `sqli/protected`   | safe       | no  | ✅ true negative |

**Precision 1.00 · Recall 1.00 · Specificity 1.00 · F1 1.00** (3 TP, 3 TN, 0 FP,
0 FN; mean 0.08 s/case). Artifact: [`results/direct-checks.json`](../results/direct-checks.json).

The detection logic is sound on this fixture. This is a *regression* signal — it
guards against a check silently breaking — not a claim about novel targets.

### 2. Autonomous agent (`qwen2.5:7b`) — the honest reliability signal

Same fixture, same six cases, but the agent must decide what to do: recon, build
a session, choose a check, and supply its arguments.

| Case | Expected | Agent detected | Result |
|------|----------|----------------|--------|
| `csrf/vulnerable`  | vulnerable | no | ❌ false negative |
| `csrf/protected`   | safe       | no | ✅ true negative |
| `jwt/vulnerable`   | vulnerable | no | ❌ false negative |
| `jwt/protected`    | safe       | no | ✅ true negative |
| `sqli/vulnerable`  | vulnerable | no | ❌ false negative |
| `sqli/protected`   | safe       | no | ✅ true negative |

**Recall 0.00 · Specificity 1.00 · False-positive rate 0.00** (0 TP, 3 TN, 0 FP,
3 FN). Run wall-clock 484 s; summary: *stopped on budget/limit*. Precision and F1
are undefined because the agent never asserted a positive. Artifact:
[`results/poc-harness-agent.json`](../results/poc-harness-agent.json).

## Failure analysis

This is the part that matters more than the pass counts.

- **What the agent did.** Step 1 and step 2 both selected `check_jwt`, and both
  failed with *"no JWT found in the selected session"* — the agent had not logged
  in or captured a token, so the check had nothing to verify. It then spent the
  remaining wall-clock producing slow / unparseable model output and never
  completed another action, stopping on the time limit.
- **What it never did.** It never ran `recon_crawl` → `create_identity` to obtain
  a session, never constructed a `check_csrf` or `check_sqli` target, and did not
  change strategy after the two `check_jwt` errors (no self-correction).
- **Root cause.** The bottleneck is the **autonomous driver (a 7B local model)**,
  not the checks: the identical six cases score 6/6 under the deterministic
  oracles. A small model struggles to chain recon → identity → check with correct
  structured arguments, and its slow/occasionally-invalid JSON exhausts the step
  and wall-clock budget before it makes progress. This matches the behavior seen
  in ad-hoc runs against other local targets.
- **The one good property.** **Zero false positives.** Because a finding requires
  a deterministic `CONFIRMED` verdict and the LLM only proposes actions, a
  confused agent produces *nothing* rather than a hallucinated vulnerability. The
  cost of a weak brain here is missed bugs (recall), never invented ones
  (precision) — which is the safe direction for a tool a human will act on.

**Takeaways / next experiments.** (1) Re-run with a stronger brain
(`--provider claude`, or a larger local model) to measure how much recall the
driver — not the checks — is leaving on the table. (2) Seed a recon/identity step
so the JWT and auth-dependent checks have a session to work with. (3) Raise
`max_steps` / `wall_clock_seconds`; 484 s was spent mostly on stalled inference,
not useful work.

## Evidence integrity

Every request/response pair and every verdict in a run is secret-scrubbed and
hash-chained (`evidence.jsonl` + `verdicts.json`); `report.py` re-verifies the
chain and reports `VERIFIED` or `FAILED/INCOMPLETE`. Any edit to a stored record
breaks verification. These hashes detect tampering with the local artifacts; they
are not externally signed and do not prove target behavior.

## External suites (not yet run)

An external, third-party suite (XBOW validation-benchmarks, AgentSecBench, or a
cleaned equivalent) is the highest-value *next* artifact, and it is **not yet
produced**. Being precise about why:

- poc-harness is the **scoring / normalization / comparison layer**. By design it
  does **not** download datasets, build their Docker Compose files, or launch
  third-party tools (see [`BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md)) —
  dataset setup and target authorization stay explicit and in the operator's hands.
- Producing a real external artifact therefore requires, outside this repo:
  1. deploying the suite's vulnerable apps locally (e.g. XBOW's per-benchmark
     Docker Compose), and
  2. driving an agent against each live target and recording per-case
     `detected` / `expected` / `status`, then
  3. importing those rows (`import_benchmark_csv.py` or
     `import_agentsecbench_results.py`) against a manifest built with
     `create_benchmark_manifest.py`, and comparing with `compare_benchmarks.py`.
- A generalized suite runner that points poc-harness's **own** agent at a locally
  deployed target now exists — [`selftest/run_suite_benchmark.py`](../selftest/run_suite_benchmark.py),
  with finding / AgentSecBench / XBOW adapters, per-case isolated scope, and
  recovery/tool-call/token metrics. It still requires the operator to deploy and
  authorize the targets, and refuses non-loopback addresses without an explicit
  `--allow-private` confirmation; it does **not** download datasets or start
  containers itself.

No external numbers are published here because no external suite has actually been
executed yet — the runner and adapters exist, but a published result requires a real
deployed-and-authorized run. A fabricated or estimated benchmark would defeat the
purpose of publishing one.
