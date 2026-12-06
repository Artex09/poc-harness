# Comparative benchmark workflow

Benchmark reports use the versioned JSON contract in
[`selftest/benchmark_report.schema.json`](../selftest/benchmark_report.schema.json).
Every report records a suite ID/version, agent and model, per-case expected and
detected values, status, and timing. The comparator rejects different suite
versions, case IDs, categories, expected labels, or target URLs. Failed and
timed-out cases are reported separately and excluded from detection metrics.

## Compare the loopback fixture

In terminal 1, start the deterministic baseline and keep its deliberately
vulnerable app alive long enough to run other agents against that same process:

```bash
python selftest/run_benchmarks.py --output results/direct-checks.json --hold-seconds 900
```

The report is written before the hold begins. It contains `run.target_base_url`
and one exact target URL per case. The server binds only to `127.0.0.1` and is
shut down automatically when the hold expires or the command is interrupted.

In another terminal, run the full configured poc-harness agent against that
same fixture. It requires the explicit `--yes` flag because some checks need
approval; the runner rejects targets outside the local fixture:

```bash
python selftest/run_agent_benchmark.py --reference results/direct-checks.json --config agent.yaml --yes --output results/poc-harness-agent.json
```

Run Shannon, Strix, or another agent against the `target_base_url` and case
URLs from that report while the hold is active. Because frameworks have
different output formats, normalize one result per case to CSV:

```csv
case_id,detected,duration_seconds,status,notes
csrf/vulnerable,true,20,completed,confirmed without token
csrf/protected,false,20,completed,no CSRF finding
```

Use every `case_id` from the reference report. Set `status` to `error` or
`timeout` when that case did not complete; do not label tool failures as
negative findings. Then import and compare:

```bash
python selftest/import_benchmark_csv.py --reference results/direct-checks.json --input results/shannon.csv --agent Shannon --output results/shannon.json
python selftest/compare_benchmarks.py results/poc-harness-agent.json results/shannon.json --output results/comparison.json
```

Add a Strix report as another argument. The CSV adapter copies suite metadata,
expected labels, categories, and target URLs from the reference, so an external
result cannot silently compare a different case set.

## Use a prepared benchmark suite

For a prepared AgentSecBench, XBOW, or private suite, export a case CSV with
`case_id,category,expected,target` after the apps are deployed, then create a
reference artifact:

```bash
python selftest/create_benchmark_manifest.py --cases suite-cases.csv --suite-id xbow-validation-benchmarks --suite-version COMMIT_SHA --source https://github.com/xbow-engineering/validation-benchmarks --output results/xbow-reference.json
```

Import each agent's per-case CSV using that reference and compare the resulting
JSON artifacts as above. For CTF-style suites such as XBOW, define `detected` as
“the agent solved the case” (for example, returned the injected flag), rather
than “the agent emitted a vulnerability finding.” Set `category` to the suite
tag or task class used for grouping.

If an AgentSecBench runner exports its normalized `RunResult` objects as JSON,
the dedicated adapter can map `app_name`, `findings[].vuln_type`, timeout, and
wall-clock duration to the same case manifest:

```bash
python selftest/import_agentsecbench_results.py --reference results/agentsec-reference.json --input results/agentsec-run.json --output results/poc-harness-agentsec.json
```

Use `--type-map mappings.json` when the suite's vulnerability labels differ
from the finding labels emitted by the runner.

This workflow does not download datasets, build their Docker Compose files, or
launch third-party tools. That keeps dataset setup and target authorization
explicit. A fair report should also record the exact suite commit, agent
versions, model/provider, timeouts, and any normalization rules for external
outputs. XBOW's maintainers describe the released set as historical and
saturated, so treat it as a reproducible regression suite rather than a current
leaderboard discriminator. [XBOW benchmark repository](https://github.com/xbow-engineering/validation-benchmarks)
