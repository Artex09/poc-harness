"""Create a ground-truth reference report from a benchmark case CSV.

CSV columns: case_id,category,expected,target. Optional: notes. This is useful
for prepared AgentSecBench/XBOW deployments; it does not start containers or
contact any target.
"""
from __future__ import annotations

import argparse
import csv
import json
import os

from selftest.benchmark_io import make_report
from harness import scrub_secrets


def _parse_bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y"}:
        return True
    if normalized in {"0", "false", "no", "n"}:
        return False
    raise ValueError("case CSV expected column must be true/false or 1/0")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", required=True, help="CSV with case IDs, labels, and deployed target URLs")
    parser.add_argument("--suite-id", required=True, help="stable benchmark name")
    parser.add_argument("--suite-version", required=True,
                        help="dataset release or exact source commit")
    parser.add_argument("--source", default="", help="benchmark source URL or description")
    parser.add_argument("--output", required=True, help="reference JSON path")
    args = parser.parse_args(argv)
    try:
        with open(args.cases, "r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            required = {"case_id", "category", "expected", "target"}
            if not reader.fieldnames or required - set(reader.fieldnames):
                raise ValueError(f"case CSV needs columns: {', '.join(sorted(required))}")
            cases = []
            for row in reader:
                target = (row.get("target") or "").strip()
                if not target:
                    raise ValueError(f"case {row.get('case_id')!r} needs a target URL")
                cases.append({
                    "case_id": (row.get("case_id") or "").strip(),
                    "category": (row.get("category") or "uncategorized").strip(),
                    "target": scrub_secrets(target),
                    "expected": _parse_bool(row.get("expected", "")),
                    "detected": False,
                    "duration_seconds": None,
                    "status": "skipped",
                    "notes": scrub_secrets(row.get("notes") or "")[:500],
                })
        report = make_report(
            {"id": args.suite_id, "version": args.suite_version,
             "source": args.source, "environment": "user-deployed"},
            {"name": "ground-truth-manifest", "mode": "reference"},
            cases,
        )
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(f"Wrote {len(cases)} reference cases to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
