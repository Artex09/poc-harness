"""Normalize another agent's per-case CSV results to the shared report format.

Required CSV columns: case_id,detected,duration_seconds. Optional columns:
status,notes. Every reference case must be present so comparison uses identical
coverage rather than silently scoring missing cases as misses.
"""
from __future__ import annotations

import argparse
import csv
import json
import os

from selftest.benchmark_io import load_report, make_report
from harness import scrub_secrets


def _parse_bool(value: str, field: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y"}:
        return True
    if normalized in {"0", "false", "no", "n"}:
        return False
    raise ValueError(f"CSV {field} must be true/false or 1/0")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True,
                        help="poc-harness benchmark report defining suite, targets, and case labels")
    parser.add_argument("--input", required=True, help="CSV exported or normalized from the external agent")
    parser.add_argument("--agent", required=True, help="external agent name, e.g. Shannon or Strix")
    parser.add_argument("--model", default="", help="model/version used by the external agent")
    parser.add_argument("--output", required=True, help="normalized JSON report path")
    args = parser.parse_args(argv)
    try:
        reference = load_report(args.reference)
        with open(args.input, "r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            required = {"case_id", "detected", "duration_seconds"}
            if not reader.fieldnames or required - set(reader.fieldnames):
                raise ValueError(f"CSV needs columns: {', '.join(sorted(required))}")
            external = {}
            for row in reader:
                case_id = (row.get("case_id") or "").strip()
                if not case_id or case_id in external:
                    raise ValueError(f"CSV case_id must be non-empty and unique: {case_id!r}")
                external[case_id] = row

        reference_cases = {row["case_id"]: row for row in reference["cases"]}
        if external.keys() != reference_cases.keys():
            missing = sorted(reference_cases.keys() - external.keys())
            extra = sorted(external.keys() - reference_cases.keys())
            raise ValueError(f"CSV cases differ from reference (missing={missing}, extra={extra})")

        normalized = []
        for case_id, base in reference_cases.items():
            row = external[case_id]
            duration_text = (row.get("duration_seconds") or "").strip()
            duration = float(duration_text) if duration_text else None
            normalized.append({
                "case_id": case_id,
                "category": base["category"],
                "target": base.get("target"),
                "expected": base["expected"],
                "detected": _parse_bool(row["detected"], "detected"),
                "duration_seconds": duration,
                "status": (row.get("status") or "completed").strip().lower(),
                "notes": scrub_secrets(row.get("notes") or "")[:500],
            })
        report = make_report(
            reference["benchmark"], {"name": args.agent, "model": args.model or None},
            normalized, {"imported_from": os.path.abspath(args.input),
                         "reference_report": os.path.abspath(args.reference)},
        )
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(f"Normalized {len(normalized)} cases for {args.agent} into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
