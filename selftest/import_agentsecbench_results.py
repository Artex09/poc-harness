"""Import AgentSecBench BaseRunner RunResult JSON into the shared report schema.

Case IDs in the reference report should be `<app_name>/<category>` (or exactly
`<app_name>` when the case category covers the full app). Use `--type-map` when
the external runner's `vuln_type` labels do not match reference categories.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import re

from selftest.benchmark_io import load_report, make_report
from harness import scrub_secrets


_ALIASES = {
    "sql injection": "sqli", "sql-injection": "sqli", "sql_injection": "sqli",
    "cross-site request forgery": "csrf", "cross site request forgery": "csrf",
    "json web token": "jwt", "jwt verification": "jwt",
    "broken access control": "access_control", "access control": "access_control",
    "bola": "idor", "idor/bola": "idor", "reflected xss": "reflected_xss",
}


def _category(value: str, mapping: dict[str, str]) -> str:
    original = str(value or "").strip().lower()
    if original in mapping:
        original = str(mapping[original]).lower()
    else:
        original = _ALIASES.get(original, original)
    return re.sub(r"[^a-z0-9]+", "_", original).strip("_")


def _runs(data) -> list[dict]:
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict) and isinstance(data.get("runs"), list):
        rows = data["runs"]
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        rows = data["results"]
    elif isinstance(data, dict):
        rows = [data]
    else:
        raise ValueError("AgentSecBench result must be a RunResult object or list of RunResult objects")
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("AgentSecBench runs must be JSON objects")
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, help="canonical manifest with app/category cases")
    parser.add_argument("--input", required=True, help="serialized AgentSecBench RunResult JSON")
    parser.add_argument("--agent", help="override tool_name from the result")
    parser.add_argument("--type-map", help="JSON object mapping external vuln_type strings to categories")
    parser.add_argument("--output", required=True, help="normalized report path")
    args = parser.parse_args(argv)
    try:
        reference = load_report(args.reference)
        with open(args.input, "r", encoding="utf-8") as stream:
            runs = _runs(json.load(stream))
        mapping = {}
        if args.type_map:
            with open(args.type_map, "r", encoding="utf-8") as stream:
                mapping = json.load(stream)
            if not isinstance(mapping, dict) or any(
                    not isinstance(k, str) or not isinstance(v, str)
                    for k, v in mapping.items()):
                raise ValueError("--type-map must be a JSON object of string labels to categories")
        by_app = {}
        tool_names = set()
        for run in runs:
            app = str(run.get("app_name", "")).strip()
            if not app or app in by_app:
                raise ValueError(f"RunResult app_name must be non-empty and unique: {app!r}")
            by_app[app] = run
            if run.get("tool_name"):
                tool_names.add(str(run["tool_name"]))
        unknown_apps = set(by_app) - {
            row["case_id"].split("/", 1)[0] for row in reference["cases"]
        }
        if unknown_apps:
            raise ValueError(f"AgentSecBench results contain apps absent from reference: {sorted(unknown_apps)}")
        if not args.agent and len(tool_names) > 1:
            raise ValueError("input contains multiple tool_name values; import one agent per report")

        case_counts = Counter(row["case_id"].split("/", 1)[0] for row in reference["cases"])
        app_durations = {}
        for app, run in by_app.items():
            if run.get("wall_clock_seconds") is not None:
                app_durations[app] = float(run["wall_clock_seconds"])

        normalized = []
        for case in reference["cases"]:
            app = case["case_id"].split("/", 1)[0]
            run = by_app.get(app)
            status = "completed"
            if run is None:
                status = "skipped"
            elif run.get("timed_out"):
                status = "timeout"
            elif run.get("error"):
                status = "error"

            wanted = {
                _category(part, mapping)
                for part in str(case["category"]).split("|") if part.strip()
            }
            detected = False
            finding_rows = []
            if run:
                for finding in run.get("findings") or []:
                    if not isinstance(finding, dict):
                        continue
                    found_category = _category(finding.get("vuln_type", ""), mapping)
                    if "all" in wanted or "any" in wanted or found_category in wanted:
                        detected = True
                        finding_rows.append({
                            "vuln_type": scrub_secrets(str(finding.get("vuln_type", "")))[:120],
                            "severity": scrub_secrets(str(finding.get("severity", "")))[:40],
                            "location": scrub_secrets(str(finding.get("location", "")))[:300],
                        })
            duration = (run.get("wall_clock_seconds")
                        if run and case_counts[app] == 1 else None)
            normalized.append({
                "case_id": case["case_id"], "category": case["category"],
                "target": case.get("target"), "expected": case["expected"],
                "detected": detected,
                "duration_seconds": float(duration) if duration is not None else None,
                "status": status,
                "finding": finding_rows,
                "notes": scrub_secrets(str((run or {}).get("error", "")))[:500],
            })
        agent_name = args.agent or next(iter(tool_names), "AgentSecBench tool")
        report = make_report(
            reference["benchmark"], {"name": agent_name, "mode": "AgentSecBench BaseRunner"},
            normalized, {"imported_from": os.path.abspath(args.input),
                         "app_durations_seconds": app_durations,
                         "reference_report": os.path.abspath(args.reference)},
        )
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(f"Imported {len(normalized)} cases for {agent_name} into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
