"""
Broken access control — an endpoint that should require auth returns
sensitive data to a session that shouldn't have it (or to nobody at all).

target = {
  "url": "https://api.ibotta.com/v1/admin/users",
  "sensitive_marker": "\"email\"",   # a field that proves data leaked
  "expected_when_secure": [401, 403]
}
"""
from harness import CheckOutcome, finalize_verdict


def run(guard, evidence_dir, target, sess_low_priv):
    url = target["url"]
    marker = target["sensitive_marker"]
    expected = target.get("expected_when_secure", [401, 403])

    r = sess_low_priv.get(url)
    marker_present = marker in r.text
    leaked = r.status_code == 200 and marker_present

    # Three-state oracle:
    #   CONFIRMED - low-priv session got the sensitive data.
    #   DISPROVEN - the endpoint actively enforced the control it was supposed to
    #               (a documented deny status, or 404 not-exposed): a real negative
    #               control, not merely a probe that failed to fire.
    #   UNKNOWN   - anything else (200 without the marker, 5xx, 429, 3xx): the
    #               endpoint neither leaked nor cleanly denied, so this is not a
    #               safety claim.
    if leaked:
        state = CheckOutcome.CONFIRMED
        reason = (f"Low-privilege/anon session received 200 with sensitive data "
                  f"('{marker}'). Endpoint should have returned {expected}.")
        severity = "High"
    elif r.status_code in expected or r.status_code == 404:
        state = CheckOutcome.DISPROVEN
        reason = (f"Endpoint returned {r.status_code} (expected secure response "
                  f"{expected if r.status_code in expected else '/404'}) to the "
                  f"low-privilege session — the access-control boundary enforced.")
        severity = "n/a"
    else:
        state = CheckOutcome.UNKNOWN
        reason = (f"Endpoint returned {r.status_code}"
                  + (" without the sensitive marker" if r.status_code == 200 else "")
                  + " — neither a leak nor a clean denial; evidence is inconclusive.")
        severity = "n/a"

    return finalize_verdict(evidence_dir, {
        "check": "access_control",
        "url": url,
        "status": r.status_code,
        "expected_when_secure": expected,
        "sensitive_marker_present": marker_present,
        "severity_hint": severity,
        "reason": reason,
    }, state)
