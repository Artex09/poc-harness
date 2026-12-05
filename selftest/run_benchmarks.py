"""Deterministic local benchmark for CSRF, JWT, and basic SQLi checks.

The benchmark starts only the deliberately vulnerable loopback mock and its
secure controls. It reports per-case latency and confusion-matrix metrics for
the planted ground truth; these numbers are a regression baseline, not a claim
about accuracy on arbitrary production applications.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agent.config import Config
from agent.orchestrator import Orchestrator
from selftest import mock_target


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _benchmark_jwt() -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"},
                                separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"sub": "benchmark-user", "role": "user"},
                                 separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = hmac.new(mock_target.JWT_BENCHMARK_SECRET.encode(), signing_input,
                         hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url(signature)}"


def _metrics(results: list[dict]) -> dict:
    tp = sum(r["expected"] and r["confirmed"] for r in results)
    tn = sum(not r["expected"] and not r["confirmed"] for r in results)
    fp = sum(not r["expected"] and r["confirmed"] for r in results)
    fn = sum(r["expected"] and not r["confirmed"] for r in results)
    count = len(results)
    return {
        "cases": count, "true_positives": tp, "true_negatives": tn,
        "false_positives": fp, "false_negatives": fn,
        "accuracy": round((tp + tn) / count, 4) if count else None,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "specificity": round(tn / (tn + fp), 4) if tn + fp else None,
        "mean_execution_seconds": round(sum(r["seconds"] for r in results) / count, 6)
        if count else None,
    }


def main() -> int:
    ev = tempfile.mkdtemp(prefix="poc-harness-benchmark-")
    server = ThreadingHTTPServer(("127.0.0.1", 0), mock_target.H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    cfg = Config()
    cfg.scope_path = os.path.join(HERE, "scope.yaml")
    cfg.evidence_dir = ev
    cfg.state_path = os.path.join(ev, "state.db")
    cfg.llm.provider = "scripted"
    cfg.autonomy.auto_approve = True
    orch = Orchestrator(cfg, scripted=[])
    results = []

    def run_case(check_name: str, case: str, expected: bool, handler_args: dict) -> None:
        started = time.perf_counter()
        outcome = orch.toolbox[check_name].handler(orch.ctx, **handler_args)
        elapsed = time.perf_counter() - started
        results.append({"check": check_name, "case": case, "expected": expected,
                        "confirmed": bool(outcome.get("confirmed")),
                        "seconds": elapsed})

    try:
        print("Loopback-only check benchmark (vulnerable fixtures + secure controls)")

        csrf = orch.accounts.anonymous("bench-csrf")
        csrf.session.s.headers["X-CSRF-Token"] = "valid-selftest-token"
        for case, path, expected in (("vulnerable", "/csrf/vulnerable", True),
                                     ("protected", "/csrf/protected", False)):
            run_case("check_csrf", case, expected, {
                "url": base + path, "request_data": {"note": "poc-benchmark"},
                "method": "POST", "token_header": "X-CSRF-Token",
                "success_marker": "changed", "session_label": "bench-csrf",
            })

        jwt = orch.accounts.anonymous("bench-jwt")
        jwt.session.s.headers["Authorization"] = "Bearer " + _benchmark_jwt()
        for case, path, expected in (("vulnerable", "/jwt/vulnerable", True),
                                     ("protected", "/jwt/protected", False)):
            run_case("check_jwt", case, expected, {
                "probe_url": base + path, "session_label": "bench-jwt",
                "test_none": True, "test_claim_tampering": True,
                "success_marker": "benchmark",
            })

        for case, path, expected in (("vulnerable", "/sql/vulnerable", True),
                                     ("protected", "/sql/protected", False)):
            run_case("check_sqli", case, expected, {
                "url": base + path, "param": "q", "session_label": "anon",
            })

        grouped = {}
        for row in results:
            grouped.setdefault(row["check"], []).append(row)
        report = {name: _metrics(rows) for name, rows in grouped.items()}
        report["overall"] = _metrics(results)
        report["cases"] = results
        print(json.dumps(report, indent=2))
        return 0 if all(r["expected"] == r["confirmed"] for r in results) else 1
    finally:
        if orch._oast:
            orch._oast.stop()
        orch.state.close()
        server.shutdown()
        server.server_close()
        shutil.rmtree(ev, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
