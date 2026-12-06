"""Compare two or more benchmark run artifacts on an identical suite/case set."""
from __future__ import annotations

import argparse
import json
import os

from selftest.benchmark_io import compare_reports, load_report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", help="versioned benchmark JSON result files")
    parser.add_argument("--output", help="also write the comparison JSON to this path")
    args = parser.parse_args(argv)
    try:
        reports = [load_report(path) for path in args.reports]
        comparison = compare_reports(reports)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    rendered = json.dumps(comparison, indent=2, ensure_ascii=False)
    print(rendered)
    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as stream:
            stream.write(rendered + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
