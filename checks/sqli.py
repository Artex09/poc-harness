"""Small, GET-only SQL injection probe using differential response comparison."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agent.diffing import compare
from harness import record_verdict


_SQL_ERRORS = re.compile(
    r"(?i)(SQLSTATE|SQL syntax|sqlite(?:3)?\.OperationalError|mysql server version|"
    r"PostgreSQL.*ERROR|ORA-\d{4,5}|unterminated quoted string|unclosed quotation|"
    r"syntax error at or near|You have an error in your SQL syntax)"
)
_QUOTES = (("single_quote", "'"), ("double_quote", '"'))


def _with_query_value(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(key, old) for key, old in parse_qsl(parts.query, keep_blank_values=True)
             if key != name]
    query.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def run(guard, evidence_dir, target, sess):
    url = target["url"]
    param = str(target["param"])
    base_value = str(target.get("baseline_value", "poc-harness-probe"))
    baseline = sess.get(_with_query_value(url, param, base_value))
    content_type = baseline.headers.get("Content-Type", "")
    probes = []
    signals = []
    for name, quote in _QUOTES:
        probe = sess.get(_with_query_value(url, param, base_value + quote))
        body = probe.text[:10000]
        error = bool(_SQL_ERRORS.search(body))
        difference = compare(baseline.text, probe.text, content_type)
        status_changed = probe.status_code != baseline.status_code
        severe_failure = probe.status_code >= 500 and difference["similarity"] < 0.9
        if error:
            signals.append("database_error_message")
        probes.append({"payload": name, "status": probe.status_code,
                       "similarity": difference["similarity"],
                       "status_changed": status_changed,
                       "database_error": error,
                       "structural_anomaly": bool(status_changed or severe_failure)})

    confirmed = "database_error_message" in signals
    anomaly = any(p["structural_anomaly"] for p in probes)
    reason = ("A quote probe produced a recognizable database error."
              if confirmed else
              "A response changed structurally; inspect the differential evidence." if anomaly else
              "No database error or material response anomaly was observed.")
    record_verdict(evidence_dir, {
        "check": "sqli", "url": url, "parameter": param,
        "confirmed": confirmed, "anomaly_observed": anomaly,
        "baseline_status": baseline.status_code, "probes": probes,
        "signals": signals, "reason": reason,
    })
    return {"confirmed": confirmed, "anomaly": anomaly,
            "baseline_status": baseline.status_code, "probes": probes}


def _tool_handler(ctx, url: str, param: str, baseline_value: str = "poc-harness-probe",
                  session_label: str = "anon") -> dict:
    ident = ctx.accounts.get(session_label) or ctx.accounts.anonymous(session_label)
    result = run(ctx.guard, ctx.evidence_dir,
                 {"url": url, "param": param, "baseline_value": baseline_value}, ident.session)
    ctx.state.add_finding("sqli", url, result["confirmed"],
                          severity="High" if result["confirmed"] else "")
    return {"ok": True, "confirmed": result["confirmed"], "anomaly": result["anomaly"],
            "url": url, "probes": result["probes"]}


TOOL_PLUGIN = {
    "name": "check_sqli",
    "description": "Compare one baseline GET with single- and double-quote probes for a selected parameter; confirms only recognizable database errors.",
    "args": {
        "url": "in-scope GET endpoint without the selected parameter value",
        "param": "one query parameter to test",
        "baseline_value": "harmless baseline text; defaults to poc-harness-probe",
        "session_label": "identity label; defaults to anon",
    },
    "handler": _tool_handler,
}
