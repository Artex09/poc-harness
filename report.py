"""
Turn captured evidence + verdicts into a submission-ready Markdown report.
Usage: python report.py [evidence_dir]
"""
import json
import os
import sys


def build(evidence_dir: str) -> str:
    vpath = os.path.join(evidence_dir, "verdicts.json")
    epath = os.path.join(evidence_dir, "evidence.jsonl")
    verdicts = json.load(open(vpath, encoding="utf-8")) if os.path.exists(vpath) else []
    events = []
    if os.path.exists(epath):
        events = [json.loads(l) for l in open(epath, encoding="utf-8") if l.strip()]

    confirmed = [v for v in verdicts if v.get("confirmed")]
    out = []
    out.append("# PoC Validation Report\n")
    out.append(f"- Checks run: **{len(verdicts)}**  |  Confirmed vulnerable: **{len(confirmed)}**\n")

    for v in verdicts:
        flag = "✅ CONFIRMED" if v.get("confirmed") else "⬜ not confirmed"
        out.append(f"\n## {v.get('check','?').upper()} — {flag}")
        out.append(f"- **Target:** `{v.get('url','')}`")
        if v.get("severity_hint"):
            out.append(f"- **Severity hint:** {v['severity_hint']}")
        out.append(f"- **Result:** {v.get('reason','')}")
        for k in ("attacker_status", "victim_status", "status",
                  "special_chars_survived", "reflection_context",
                  "unauthenticated_also_works"):
            if k in v and v[k] is not None:
                out.append(f"- {k}: `{v[k]}`")

    out.append("\n---\n## Raw request/response evidence\n")
    for i, e in enumerate(events, 1):
        out.append(f"\n### [{i}] {e['label']}: {e['method']} {e['url']}  →  {e['status']}")
        out.append("```http")
        out.append(f"{e['method']} {e['url']}")
        for k, val in e["req_headers"].items():
            out.append(f"{k}: {val}")
        if e.get("req_body"):
            out.append(f"\n{e['req_body']}")
        out.append("```")
        out.append(f"Response {e['status']} ({e['resp_len']} bytes), snippet:")
        out.append("```")
        out.append(e["resp_snippet"][:800])
        out.append("```")

    out.append("\n---\n*Evidence auto-captured by poc-harness. Session tokens redacted.*")
    return "\n".join(out)


if __name__ == "__main__":
    ev = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "evidence")
    md = build(ev)
    path = os.path.join(ev, "report.md")
    open(path, "w", encoding="utf-8").write(md)
    print(f"Wrote {path} ({len(md)} chars)")
