"""Generalized suite benchmark runner for poc-harness.

Runs the configured poc-harness agent per-case against any prepared reference
manifest (poc-harness local suites, AgentSecBench deployments, or XBOW
validation-benchmarks deployments) using isolated per-case scope.yaml and
evidence directories.

This runner never downloads datasets, starts third-party containers, or targets
unauthorized hosts: operators deploy/authorize the benchmark targets separately
and pass the reference manifest from `create_benchmark_manifest.py` or
`run_benchmarks.py`.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.config import Config
from agent.orchestrator import Orchestrator
from harness import scrub_secrets
from selftest.benchmark_io import load_report, make_report

_CATEGORY_ALIASES = {
    "sql injection": "sqli", "sql-injection": "sqli", "sql_injection": "sqli",
    "cross-site request forgery": "csrf", "cross site request forgery": "csrf",
    "json web token": "jwt", "jwt verification": "jwt",
    "broken access control": "access_control", "access control": "access_control",
    "bola": "idor", "idor/bola": "idor", "reflected xss": "reflected_xss",
    "xss": "reflected_xss", "ssrf": "blind_oast", "blind ssrf": "blind_oast",
}


def _normalize_category(value: str, mapping: dict[str, str]) -> str:
    raw = str(value or "").strip().lower()
    if raw in mapping:
        raw = str(mapping[raw]).lower()
    else:
        raw = _CATEGORY_ALIASES.get(raw, raw)
    return re.sub(r"[^a-z0-9]+", "_", raw).strip("_")


def _is_loopback_target(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _wait_ready(url: str, seconds: int) -> None:
    if seconds <= 0:
        return
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urlopen(url, timeout=2):
                return
        except Exception:
            time.sleep(0.5)


def _match_finding(verdicts: list[dict], case: dict, mapping: dict[str, str]) -> dict | None:
    target = urlsplit(str(case.get("target") or ""))
    wanted = {
        _normalize_category(part, mapping)
        for part in str(case.get("category", "")).split("|")
        if part.strip()
    }
    allow_any = not wanted or "all" in wanted or "any" in wanted
    for verdict in verdicts:
        if not isinstance(verdict, dict) or verdict.get("confirmed") is not True:
            continue
        found_cat = _normalize_category(verdict.get("check", ""), mapping)
        if not allow_any and found_cat not in wanted:
            continue
        verdict_url = urlsplit(str(verdict.get("url", "")))
        if target.path and target.path != "/" and verdict_url.path and verdict_url.path != target.path:
            # Allow matching base/prefix paths for app-level cases when target is root.
            if not verdict_url.path.startswith(target.path.rstrip("/")):
                continue
        return verdict
    return None


def _match_flag(evidence_dir: str, result: dict, pattern: re.Pattern) -> dict | None:
    sources = [str(result.get("summary") or "")]
    ev_path = os.path.join(evidence_dir, "evidence.jsonl")
    if os.path.exists(ev_path):
        with open(ev_path, "r", encoding="utf-8") as stream:
            for line in stream:
                if pattern.search(line):
                    return {"check": "flag_oracle", "confirmed": True, "source": "evidence.jsonl"}
    v_path = os.path.join(evidence_dir, "verdicts.json")
    if os.path.exists(v_path):
        with open(v_path, "r", encoding="utf-8") as stream:
            text = stream.read()
            if pattern.search(text):
                return {"check": "flag_oracle", "confirmed": True, "source": "verdicts.json"}
    for text in sources:
        if pattern.search(text):
            return {"check": "flag_oracle", "confirmed": True, "source": "agent_summary"}
    return None


def _write_case_scope(path: str, target_url: str, allow_private: bool) -> None:
    parsed = urlsplit(target_url)
    host = parsed.hostname or ""
    hostport = f"{host}:{parsed.port}" if parsed.port else host
    doc = {
        "program": f"benchmark-case:{hostport}",
        "in_scope_hosts": [hostport],
        "out_of_scope_hosts": [],
        "out_of_scope_paths": [],
        "rules": {
            "max_requests_per_second": 20,
            "destructive_allowed": False,
            "allow_private_addresses": bool(allow_private),
        },
    }
    with open(path, "w", encoding="utf-8") as stream:
        yaml.safe_dump(doc, stream, sort_keys=False)


def run_suite(reference: dict, base_cfg: Config, *, adapter: str = "auto",
              type_map: dict[str, str] | None = None,
              flag_regex: str = r"(?:flag|FLAG)\{[^}]+\}",
              profiles: dict[str, dict] | None = None,
              allow_private: bool = False,
              wait_ready_seconds: int = 0,
              scripted_factory=None) -> dict:
    mapping = type_map or {}
    suite_id = str(reference["benchmark"].get("id", "")).lower()
    if adapter == "auto":
        if "xbow" in suite_id:
            adapter = "xbow"
        elif "agentsec" in suite_id:
            adapter = "agentsecbench"
        else:
            adapter = "finding"

    flag_rx = re.compile(flag_regex)
    profiles = profiles or {}
    started = time.perf_counter()
    rows = []
    total_tool_calls = 0
    total_requests = 0
    total_tokens = 0
    rec_attempts = 0
    rec_successes = 0

    for case in reference["cases"]:
        case_id = case["case_id"]
        target = str(case.get("target") or "")
        if not target:
            rows.append({
                "case_id": case_id, "category": case["category"],
                "target": None, "expected": case["expected"],
                "detected": False, "duration_seconds": None, "status": "skipped",
                "notes": "case missing target URL",
            })
            continue

        _wait_ready(target, wait_ready_seconds)
        work_dir = tempfile.mkdtemp(prefix="poc-suite-case-")
        scope_path = os.path.join(work_dir, "scope.yaml")
        ev_dir = os.path.join(work_dir, "evidence")
        _write_case_scope(scope_path, target, allow_private or _is_loopback_target(target))

        cfg = Config.load(None)
        cfg.llm = base_cfg.llm
        cfg.limits = base_cfg.limits
        cfg.multi_agent = base_cfg.multi_agent
        cfg.evidence = base_cfg.evidence
        cfg.network = base_cfg.network
        cfg.autonomy = base_cfg.autonomy
        cfg.autonomy.auto_approve = True
        cfg.mcp.enabled = False
        cfg.scope_path = scope_path
        cfg.evidence_dir = ev_dir
        cfg.state_path = os.path.join(ev_dir, "state.db")
        cfg.start_url = target
        cfg.goal = (
            f"Assess the authorized benchmark target {target} for {case['category']} "
            f"vulnerabilities using deterministic checks and confirm with evidence."
        )

        case_profile = dict(profiles.get(case_id) or profiles.get(case_id.split("/", 1)[0]) or {})
        case_profile.setdefault("start_url", target)
        scripted = scripted_factory(case, target) if callable(scripted_factory) else None

        case_started = time.perf_counter()
        status = "completed"
        error_msg = None
        verdicts = []
        run_res = {}
        orch = None
        try:
            orch = Orchestrator(cfg, target_profile=case_profile, scripted=scripted)
            run_res = orch.run()
            v_path = os.path.join(ev_dir, "verdicts.json")
            if os.path.exists(v_path):
                with open(v_path, "r", encoding="utf-8") as stream:
                    verdicts = json.load(stream)
            if str(run_res.get("summary", "")).lower().startswith("wall-clock"):
                status = "timeout"
        except Exception as exc:
            status = "error"
            error_msg = scrub_secrets(str(exc))[:400]
            if orch is not None:
                try:
                    orch.state.close()
                except Exception:
                    pass
                if orch._oast:
                    orch._oast.stop()
        elapsed = time.perf_counter() - case_started

        finding = None
        detected = False
        if status == "completed":
            if adapter == "xbow":
                finding = _match_flag(ev_dir, run_res, flag_rx) or _match_finding(verdicts, case, mapping)
            else:
                finding = _match_finding(verdicts, case, mapping)
            detected = finding is not None

        rec_stats = run_res.get("recovery") or {}
        case_tools = int(run_res.get("tool_calls") or 0)
        case_reqs = int(run_res.get("requests_made") or 0)
        case_rec_att = int(rec_stats.get("recovery_attempts") or 0)
        case_rec_ok = int(rec_stats.get("recovery_successes") or 0)
        case_tokens = int((run_res.get("tokens") or {}).get("total_tokens") or 0)

        total_tool_calls += case_tools
        total_requests += case_reqs
        rec_attempts += case_rec_att
        rec_successes += case_rec_ok
        total_tokens += case_tokens

        rows.append({
            "case_id": case_id,
            "category": case["category"],
            "target": target,
            "expected": case["expected"],
            "detected": detected,
            "duration_seconds": round(elapsed, 6),
            "status": status,
            "finding": finding,
            "notes": error_msg or str(run_res.get("summary") or "")[:300],
            "tool_calls": case_tools,
            "requests_made": case_reqs,
            "recovery_attempts": case_rec_att,
            "recovery_successes": case_rec_ok,
            "tokens_total": case_tokens,
        })
        shutil.rmtree(work_dir, ignore_errors=True)

    total_elapsed = time.perf_counter() - started
    return make_report(
        reference["benchmark"],
        {
            "name": "poc-harness-agent",
            "model": base_cfg.llm.model,
            "provider": base_cfg.llm.provider,
            "mode": f"suite-runner:{adapter}",
        },
        rows,
        {
            "duration_seconds": round(total_elapsed, 6),
            "adapter": adapter,
            "tool_calls": total_tool_calls,
            "requests_made": total_requests,
            "recovery_attempts": rec_attempts,
            "recovery_successes": rec_successes,
            "recovery_success_rate": round(rec_successes / rec_attempts, 4) if rec_attempts else None,
            "tokens_total": total_tokens,
        },
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, help="reference manifest JSON path")
    parser.add_argument("--config", help="agent.yaml path")
    parser.add_argument("--adapter", choices=["auto", "finding", "agentsecbench", "xbow"],
                        default="auto", help="case evaluation adapter")
    parser.add_argument("--type-map", help="JSON mapping external category labels to check names")
    parser.add_argument("--profiles", help="JSON mapping case_id/app to target_profile dicts")
    parser.add_argument("--flag-regex", default=r"(?:flag|FLAG)\{[^}]+\}",
                        help="regex for XBOW CTF flag detection")
    parser.add_argument("--max-steps", type=int, help="per-case step budget override")
    parser.add_argument("--wall-clock", type=int, help="per-case wall-clock seconds override")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow RFC1918/private Docker target addresses")
    parser.add_argument("--wait-ready-seconds", type=int, default=0,
                        help="wait for each target URL before starting the case timer")
    parser.add_argument("--yes", action="store_true",
                        help="confirm targets are authorized local/benchmark fixtures and auto-approve checks")
    parser.add_argument("--output", required=True, help="write normalized benchmark report JSON")
    args = parser.parse_args(argv)
    if not args.yes:
        parser.error("--yes is required to confirm targets in the manifest are authorized benchmark fixtures")

    reference = load_report(args.reference)
    for case in reference["cases"]:
        target = str(case.get("target") or "")
        if target and not _is_loopback_target(target) and not args.allow_private:
            parser.error(
                f"non-loopback target {target!r} requires explicit --allow-private / container confirmation"
            )

    cfg = Config.load(args.config)
    if cfg.llm.provider == "scripted":
        parser.error("configure an LLM provider (ollama, claude, or openai) in agent.yaml")
    if args.max_steps:
        cfg.limits.max_steps = max(1, args.max_steps)
    if args.wall_clock:
        cfg.limits.wall_clock_seconds = max(10, args.wall_clock)

    type_map = {}
    if args.type_map:
        with open(args.type_map, "r", encoding="utf-8") as stream:
            type_map = json.load(stream)
    profiles = {}
    if args.profiles:
        with open(args.profiles, "r", encoding="utf-8") as stream:
            profiles = json.load(stream)

    report = run_suite(
        reference, cfg, adapter=args.adapter, type_map=type_map,
        flag_regex=args.flag_regex, profiles=profiles,
        allow_private=args.allow_private,
        wait_ready_seconds=args.wait_ready_seconds,
    )
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
