"""Versioned result format and strict comparison helpers for agent benchmarks."""
from __future__ import annotations

import json
import math
import statistics
from datetime import datetime, timezone


SCHEMA_VERSION = 1


def _metrics(rows: list[dict]) -> dict:
    scored = [row for row in rows if row.get("status", "completed") == "completed"]
    tp = sum(row["expected"] and row["detected"] for row in scored)
    tn = sum(not row["expected"] and not row["detected"] for row in scored)
    fp = sum(not row["expected"] and row["detected"] for row in scored)
    fn = sum(row["expected"] and not row["detected"] for row in scored)
    positives = sum(row["expected"] for row in scored)
    negatives = len(scored) - positives
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    times = [float(row["duration_seconds"]) for row in scored
             if row.get("duration_seconds") is not None]
    tool_calls = sum(int(row.get("tool_calls") or 0) for row in rows)
    requests_made = sum(int(row.get("requests_made") or 0) for row in rows)
    rec_attempts = sum(int(row.get("recovery_attempts") or 0) for row in rows)
    rec_successes = sum(int(row.get("recovery_successes") or 0) for row in rows)
    tokens_total = sum(int(row.get("tokens_total") or 0) for row in rows)
    return {
        "cases_total": len(rows), "cases_scored": len(scored),
        "cases_failed": len(rows) - len(scored),
        "completion_rate": round(len(scored) / len(rows), 4) if rows else None,
        "true_positives": tp, "true_negatives": tn,
        "false_positives": fp, "false_negatives": fn,
        "accuracy": round((tp + tn) / len(scored), 4) if scored else None,
        "detection_rate": round(tp / positives, 4) if positives else None,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and precision + recall else None,
        "specificity": round(tn / negatives, 4) if negatives else None,
        "mean_execution_seconds": round(statistics.fmean(times), 6) if times else None,
        "median_execution_seconds": round(statistics.median(times), 6) if times else None,
        "total_tool_calls": tool_calls,
        "total_requests": requests_made,
        "recovery_attempts": rec_attempts,
        "recovery_successes": rec_successes,
        "recovery_success_rate": round(rec_successes / rec_attempts, 4) if rec_attempts else None,
        "total_tokens": tokens_total,
    }


def make_report(suite: dict, agent: dict, cases: list[dict], run: dict | None = None) -> dict:
    """Create a canonical run artifact accepted by `compare_benchmarks.py`."""
    normalized = []
    seen = set()
    for source in cases:
        row = dict(source)
        case_id = str(row.get("case_id", "")).strip()
        if not case_id or case_id in seen:
            raise ValueError(f"benchmark case IDs must be non-empty and unique: {case_id!r}")
        if not isinstance(row.get("expected"), bool):
            raise ValueError(f"case {case_id!r} expected must be a boolean")
        detected = row.get("detected", row.get("confirmed"))
        if not isinstance(detected, bool):
            raise ValueError(f"case {case_id!r} detected must be a boolean")
        duration = row.get("duration_seconds", row.get("seconds"))
        if duration is not None:
            duration = float(duration)
            if not math.isfinite(duration) or duration < 0:
                raise ValueError(f"case {case_id!r} has invalid duration_seconds")
        status = str(row.get("status", "completed")).lower()
        if status not in {"completed", "error", "timeout", "skipped"}:
            raise ValueError(f"case {case_id!r} has invalid status {status!r}")
        normalized_row = {
            "case_id": case_id,
            "category": str(row.get("category", "unknown")),
            "expected": row["expected"],
            "detected": detected,
            "duration_seconds": duration,
            "status": status,
        }
        for key in ("target", "finding", "notes", "tool_calls", "requests_made",
                    "recovery_attempts", "recovery_successes", "tokens_total"):
            if key in row:
                normalized_row[key] = row[key]
        for key in ("check", "case"):
            if key in row:
                normalized_row[key] = row[key]
        normalized_row["confirmed"] = detected
        normalized_row["seconds"] = duration
        normalized.append(normalized_row)
        seen.add(case_id)

    run = dict(run or {})
    run.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    by_category = {}
    for category in sorted({row["category"] for row in normalized}):
        by_category[category] = _metrics([r for r in normalized if r["category"] == category])
    return {
        "schema_version": SCHEMA_VERSION,
        "benchmark": dict(suite),
        "agent": dict(agent),
        "run": run,
        "metrics": {"overall": _metrics(normalized), "by_category": by_category},
        "cases": normalized,
    }


def load_report(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as stream:
        report = json.load(stream)
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: expected poc-harness benchmark schema version {SCHEMA_VERSION}")
    suite = report.get("benchmark")
    agent = report.get("agent")
    cases = report.get("cases")
    if not isinstance(suite, dict) or not suite.get("id") or not suite.get("version"):
        raise ValueError(f"{path}: benchmark id and version are required")
    if not isinstance(agent, dict) or not agent.get("name"):
        raise ValueError(f"{path}: agent name is required")
    if not isinstance(cases, list):
        raise ValueError(f"{path}: cases must be a list")
    # Revalidate imported reports rather than trusting third-party result files.
    normalized = make_report(suite, agent, cases, report.get("run"))
    normalized["source_file"] = path
    return normalized


def compare_reports(reports: list[dict]) -> dict:
    if len(reports) < 2:
        raise ValueError("provide at least two reports to compare")
    first = reports[0]
    suite_key = (first["benchmark"].get("id"), first["benchmark"].get("version"))
    baseline = {row["case_id"]: row for row in first["cases"]}
    if not baseline:
        raise ValueError("benchmark reports must contain at least one case")

    for report in reports[1:]:
        suite = report["benchmark"]
        if (suite.get("id"), suite.get("version")) != suite_key:
            raise ValueError("reports use different benchmark IDs or versions")
        cases = {row["case_id"]: row for row in report["cases"]}
        if cases.keys() != baseline.keys():
            missing = sorted(baseline.keys() - cases.keys())
            extra = sorted(cases.keys() - baseline.keys())
            raise ValueError(f"case sets differ (missing={missing}, extra={extra})")
        for case_id, base in baseline.items():
            candidate = cases[case_id]
            for field in ("expected", "category", "target"):
                if base.get(field) != candidate.get(field):
                    raise ValueError(f"case {case_id!r} differs in {field}; runs are not comparable")

    by_agent = {}
    for report in reports:
        name = str(report["agent"]["name"])
        if name in by_agent:
            raise ValueError(f"agent names must be unique in one comparison: {name!r}")
        by_agent[name] = {
            "model": report["agent"].get("model"),
            "run": report.get("run", {}),
            "metrics": report["metrics"],
            "source_file": report.get("source_file"),
        }

    case_rows = []
    for case_id, base in baseline.items():
        outcomes = {}
        for report in reports:
            row = next(item for item in report["cases"] if item["case_id"] == case_id)
            outcomes[report["agent"]["name"]] = {
                "detected": row["detected"], "status": row["status"],
                "duration_seconds": row["duration_seconds"],
            }
        case_rows.append({
            "case_id": case_id, "category": base["category"],
            "expected": base["expected"], "target": base.get("target"),
            "agents": outcomes,
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "benchmark": first["benchmark"],
        "comparison": {"agents": by_agent, "cases": case_rows},
    }
