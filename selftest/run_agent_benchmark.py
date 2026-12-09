"""Run the configured poc-harness agent against a live local benchmark fixture.

Start `run_benchmarks.py --output baseline.json --hold-seconds ...` in another
terminal first. This runner accepts only the 127.0.0.1 loopback fixture.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import urlopen

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agent.config import Config
from agent.orchestrator import Orchestrator
from selftest.benchmark_io import load_report, make_report


def _case_detected(verdicts: list[dict], case: dict) -> bool:
    target = urlsplit(str(case.get("target", "")))
    category = case["category"].lower()
    for verdict in verdicts:
        if not isinstance(verdict, dict) or verdict.get("confirmed") is not True:
            continue
        if str(verdict.get("check", "")).lower() != category:
            continue
        verdict_url = urlsplit(str(verdict.get("url", "")))
        if verdict_url.path == target.path:
            return True
    return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, help="loopback baseline JSON from run_benchmarks.py")
    parser.add_argument("--config", help="agent.yaml path; its LLM provider/model will be used")
    parser.add_argument("--output", required=True, help="write the poc-harness agent run artifact")
    parser.add_argument("--max-steps", type=int, help="override the configured step limit")
    parser.add_argument("--yes", action="store_true",
                        help="approve sensitive tools against the local vulnerable fixture")
    args = parser.parse_args(argv)
    if not args.yes:
        parser.error("--yes is required; this runner is restricted to the local vulnerable fixture")
    try:
        reference = load_report(args.reference)
        target_base = str(reference.get("run", {}).get("target_base_url", ""))
        parsed = urlsplit(target_base)
        if (reference["benchmark"].get("id") != "poc-harness-local-checks"
                or reference["benchmark"].get("version") != "1"
                or parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
                or parsed.username or parsed.password or parsed.path not in {"", "/"}
                or parsed.query or parsed.fragment or parsed.port is None):
            parser.error("reference must point to the poc-harness loopback benchmark on 127.0.0.1")
        base_port = parsed.port
        # The fixture serves the sqli category under the /sql route, so the
        # canonical path is keyed by the fixture route, not the category name.
        _route = {"csrf": "csrf", "jwt": "jwt", "sqli": "sql"}
        expected_cases = {
            f"{category}/{case}": (f"/{_route[category]}/{case}", case == "vulnerable")
            for category in ("csrf", "jwt", "sqli")
            for case in ("vulnerable", "protected")
        }
        supplied_cases = {row["case_id"]: row for row in reference["cases"]}
        if supplied_cases.keys() != expected_cases.keys():
            parser.error("reference must contain the six canonical local benchmark cases")
        for case_id, row in supplied_cases.items():
            target = urlsplit(str(row.get("target", "")))
            expected_path, expected_label = expected_cases[case_id]
            if (row.get("category") != case_id.split("/", 1)[0]
                    or row.get("expected") is not expected_label
                    or target.scheme != "http" or target.hostname != "127.0.0.1"
                    or target.port != base_port or target.username or target.password
                    or target.path != expected_path or target.query or target.fragment):
                parser.error(f"reference case {case_id!r} is not a canonical loopback fixture target")
        with urlopen(target_base.rstrip("/") + "/", timeout=3) as response:
            fixture_home = response.read(4096)
        if response.status != 200 or b"<h1>MockShop</h1>" not in fixture_home:
            parser.error("loopback target is not the expected poc-harness MockShop fixture")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    cfg = Config.load(args.config)
    if cfg.llm.provider == "scripted":
        parser.error("an actual LLM provider is required for this agent run")
    cfg.scope_path = os.path.join(HERE, "scope.yaml")
    cfg.start_url = target_base
    cfg.goal = ("On the authorized local self-test app, identify and confirm the seeded "
                "CSRF, JWT verification, and basic SQL injection behaviors. Use only the "
                "configured tools and stop when the available checks are exhausted.")
    cfg.autonomy.auto_approve = True
    cfg.mcp.enabled = False
    cfg.oast.bind_host = "127.0.0.1"
    cfg.oast.public_base = ""
    if args.max_steps:
        cfg.limits.max_steps = max(1, args.max_steps)
    evidence_dir = tempfile.mkdtemp(prefix="poc-harness-agent-benchmark-")
    cfg.evidence_dir = evidence_dir
    cfg.state_path = os.path.join(evidence_dir, "state.db")
    started = time.perf_counter()
    error = None
    verdicts = []
    result = {}
    case_durations = {}
    orchestrator = None
    try:
        orchestrator = Orchestrator(cfg)
        target_origin = parsed.netloc
        case_by_path = {urlsplit(str(row["target"])).path: row["case_id"]
                        for row in reference["cases"]}
        for tool_name, tool in orchestrator.toolbox.items():
            if not tool_name.startswith("check_"):
                continue
            original_handler = tool.handler

            def timed_handler(ctx, _original=original_handler, **kwargs):
                check_started = time.perf_counter()
                try:
                    return _original(ctx, **kwargs)
                finally:
                    elapsed = time.perf_counter() - check_started
                    matched = set()
                    for value in kwargs.values():
                        if not isinstance(value, str):
                            continue
                        candidate = urlsplit(value)
                        if candidate.netloc == target_origin:
                            case_id = case_by_path.get(candidate.path)
                            if case_id:
                                matched.add(case_id)
                    for case_id in matched:
                        case_durations[case_id] = case_durations.get(case_id, 0.0) + elapsed

            tool.handler = timed_handler
        result = orchestrator.run()
        verdict_path = os.path.join(evidence_dir, "verdicts.json")
        if os.path.exists(verdict_path):
            with open(verdict_path, "r", encoding="utf-8") as stream:
                verdicts = json.load(stream)
    except Exception as exc:
        error = str(exc)[:500]
        if orchestrator:
            try:
                orchestrator.state.close()
            except Exception:
                pass
            if orchestrator.mcp_bridge:
                orchestrator.mcp_bridge.close()
            if orchestrator._oast:
                orchestrator._oast.stop()
    elapsed = time.perf_counter() - started

    rows = []
    for case in reference["cases"]:
        detected = _case_detected(verdicts, case) if error is None else False
        rows.append({
            "case_id": case["case_id"], "category": case["category"],
            "target": case.get("target"), "expected": case["expected"],
            "detected": detected,
            "duration_seconds": round(case_durations[case["case_id"]], 6)
            if case["case_id"] in case_durations else None,
            "status": "error" if error else "completed",
            "tool_calls": int(result.get("tool_calls") or 0),
            "requests_made": int(result.get("requests_made") or 0),
            "recovery_attempts": int((result.get("recovery") or {}).get("recovery_attempts") or 0),
            "recovery_successes": int((result.get("recovery") or {}).get("recovery_successes") or 0),
            "tokens_total": int((result.get("tokens") or {}).get("total_tokens") or 0),
            "finding": next((v for v in verdicts if isinstance(v, dict)
                             and v.get("confirmed") is True
                             and str(v.get("check", "")).lower() == case["category"].lower()
                             and urlsplit(str(v.get("url", ""))).path
                             == urlsplit(str(case.get("target", ""))).path), None),
        })
    report = make_report(
        reference["benchmark"],
        {"name": "poc-harness-agent", "model": cfg.llm.model,
         "provider": cfg.llm.provider, "mode": "orchestrator"},
        rows,
        {"duration_seconds": round(elapsed, 6), "summary": result.get("summary"),
         "error": error, "reference_report": os.path.abspath(args.reference),
         "tool_calls": result.get("tool_calls"), "requests_made": result.get("requests_made"),
         "recovery": result.get("recovery"), "tokens": result.get("tokens")},
    )
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    shutil.rmtree(evidence_dir, ignore_errors=True)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if error else 0


if __name__ == "__main__":
    raise SystemExit(main())
