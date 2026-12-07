"""
Turn captured evidence + verdicts into a submission-ready Markdown report.
Usage: python report.py [evidence_dir]
"""
import json
import hashlib
import os
import sqlite3
import sys


def _verify_hash(record: dict, field: str) -> bool:
    claimed = record.get(field)
    if not isinstance(claimed, str) or len(claimed) != 64:
        return False
    payload = {key: value for key, value in record.items() if key != field}
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest() == claimed


def _verify_evidence_chain(events: list[dict]) -> tuple[int, int, bool]:
    verified = 0
    unverifiable = 0
    valid = True
    previous = None
    for event in events:
        if not event.get("evidence_sha256"):
            unverifiable += 1
            valid = False
            continue
        if event.get("previous_evidence_sha256") != previous or not _verify_hash(
                event, "evidence_sha256"):
            valid = False
        else:
            verified += 1
        previous = event.get("evidence_sha256")
    return verified, unverifiable, valid


def _agent_activity(evidence_dir: str) -> tuple[list[dict], list[dict], list[dict]]:
    db_path = os.path.join(evidence_dir, "state.db")
    if not os.path.isfile(db_path):
        return [], [], []
    proposals, reviews, security_events = [], [], []
    try:
        with sqlite3.connect(db_path) as db:
            for step, kind, raw in db.execute(
                    "SELECT step, kind, data FROM events "
                    "WHERE kind IN ('plan','agent_selection','agent_verification',"
                    "'plugin_blocked','mcp_bridge_init_error','observe') ORDER BY id"):
                try:
                    data = json.loads(raw or "{}")
                except (TypeError, ValueError):
                    continue
                if kind in {"plan", "agent_selection"}:
                    proposals.append({"step": step, "kind": kind, "data": data})
                elif kind == "agent_verification":
                    reviews.append({"step": step, "data": data})
                elif kind in {"plugin_blocked", "mcp_bridge_init_error"}:
                    security_events.append({"step": step, "kind": kind, "data": data})
                elif (data.get("result") or {}).get("security_event"):
                    security_events.append({"step": step, "kind": "mcp_runtime", "data": data})
    except sqlite3.Error:
        return [], [], []
    return proposals, reviews, security_events


def build(evidence_dir: str) -> str:
    vpath = os.path.join(evidence_dir, "verdicts.json")
    epath = os.path.join(evidence_dir, "evidence.jsonl")
    if os.path.exists(vpath):
        with open(vpath, encoding="utf-8") as stream:
            verdicts = json.load(stream)
    else:
        verdicts = []
    events = []
    if os.path.exists(epath):
        with open(epath, encoding="utf-8") as stream:
            events = [json.loads(line) for line in stream if line.strip()]
    chain_verified, chain_unverifiable, chain_valid = _verify_evidence_chain(events)
    verdict_hashes_valid = all(
        bool(v.get("evidence_sha256")) and _verify_hash(v, "evidence_sha256")
        for v in verdicts)
    proposals, reviews, security_events = _agent_activity(evidence_dir)
    states = [str(v.get("terminal_state") or
                  ("CONFIRMED" if v.get("confirmed") is True else "UNKNOWN")).upper()
              for v in verdicts]
    out = ["# PoC Validation Report\n"]
    out.append(
        f"- Checks: **{len(verdicts)}** | Confirmed: **{states.count('CONFIRMED')}** | "
        f"Disproven: **{states.count('DISPROVEN')}** | Unknown: **{states.count('UNKNOWN')}**\n")
    integrity = "VERIFIED" if chain_valid and verdict_hashes_valid else "FAILED/INCOMPLETE"
    out.append(f"- Evidence integrity: **{integrity}** — {chain_verified} chained records verified, "
               f"{chain_unverifiable} legacy records without hashes; verdict hashes "
               f"{'verified' if verdict_hashes_valid else 'failed'}\n")

    out.append("\n## Agent proposals (not findings)\n")
    if not proposals:
        out.append("No agent proposals were recorded.\n")
    for item in proposals:
        data = item["data"]
        if item["kind"] == "plan":
            out.append(f"- Step {item['step']}: proposed action `{data.get('action', '?')}`")
        else:
            selected = data.get("selected_action")
            checker = data.get("selected_checker")
            out.append(f"- Step {item['step']}: council selected `{selected or '?'}`"
                       + (f" (checker `{checker}`)" if checker else ""))

    if reviews:
        out.append("\n## LLM verifier reviews (advisory only)\n")
        for item in reviews:
            data = item["data"]
            review = data.get("review") or {}
            out.append(f"- Step {item['step']}: {data.get('tool', '?')} — "
                       f"{review.get('assessment', 'unknown')}; {str(review.get('reason', ''))[:240]}")

    if security_events:
        out.append("\n## Integration safety notices\n")
        for item in security_events:
            data = item["data"]
            detail = data.get("error") or (data.get("result") or {}).get("error", "")
            event = (data.get("result") or {}).get("security_event") or item["kind"]
            out.append(f"- Step {item['step']}: **{event}** — {str(detail)[:300]}")

    out.append("\n## Deterministic check oracle results\n")
    for index, verdict in enumerate(verdicts):
        state = states[index]
        flag = {"CONFIRMED": "✅ CONFIRMED", "DISPROVEN": "❌ DISPROVEN"}.get(
            state, "❔ UNKNOWN — insufficient evidence")
        out.append(f"\n### {verdict.get('check', '?').upper()} — {flag}")
        out.append(f"- **Target:** `{verdict.get('url', '')}`")
        out.append("- **Authority:** deterministic check; the LLM proposal/review does not set this state.")
        if verdict.get("severity_hint"):
            out.append(f"- **Severity hint:** {verdict['severity_hint']}")
        out.append(f"- **Result:** {verdict.get('reason', '')}")
        oracle = verdict.get("oracle") or {}
        if oracle.get("last_evidence_sha256"):
            out.append(f"- **Linked traffic record SHA-256:** `{oracle['last_evidence_sha256']}`")
        if verdict.get("evidence_sha256"):
            out.append(f"- **Verdict SHA-256:** `{verdict['evidence_sha256']}`")
        for key in ("attacker_status", "victim_status", "status",
                    "special_chars_survived", "reflection_context",
                    "unauthenticated_also_works"):
            if key in verdict and verdict[key] is not None:
                out.append(f"- {key}: `{verdict[key]}`")

    out.append("\n---\n## Captured request/response evidence\n")
    for i, event in enumerate(events, 1):
        out.append(f"\n### [{i}] {event.get('label', 'request')}: "
                   f"{event.get('method', '?')} {event.get('url', '')}  →  {event.get('status', '?')}")
        out.append("```http")
        out.append(f"{event.get('method', '?')} {event.get('url', '')}")
        for key, value in (event.get("req_headers") or {}).items():
            out.append(f"{key}: {value}")
        if event.get("req_body"):
            out.append(f"\n{event['req_body']}")
        out.append("```")
        truncated = " (truncated)" if event.get("resp_truncated") else ""
        out.append(f"Response {event.get('status', '?')} ({event.get('resp_len', '?')} bytes){truncated}, snippet:")
        out.append("```")
        out.append(str(event.get("resp_snippet", ""))[:800])
        out.append("```")
        if event.get("resp_sha256"):
            out.append(f"Captured response body SHA-256: `{event['resp_sha256']}`")
        if event.get("evidence_sha256"):
            out.append(f"Record SHA-256: `{event['evidence_sha256']}`")

    out.append("\n---\n*Evidence is secret-scrubbed and size-capped. Hashes detect changes to the "
               "stored artifacts but are not externally signed; they do not prove target behavior "
               "or replace authorization.*")
    return "\n".join(out)


if __name__ == "__main__":
    ev = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "evidence")
    md = build(ev)
    path = os.path.join(ev, "report.md")
    open(path, "w", encoding="utf-8").write(md)
    print(f"Wrote {path} ({len(md)} chars)")
