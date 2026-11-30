"""
Broken access control — an endpoint that should require auth returns
sensitive data to a session that shouldn't have it (or to nobody at all).

target = {
  "url": "https://api.ibotta.com/v1/admin/users",
  "sensitive_marker": "\"email\"",   # a field that proves data leaked
  "expected_when_secure": [401, 403]
}
"""
from harness import GuardedSession, record_verdict


def run(guard, evidence_dir, target, sess_low_priv):
    url = target["url"]
    marker = target["sensitive_marker"]
    expected = target.get("expected_when_secure", [401, 403])

    r = sess_low_priv.get(url)
    leaked = r.status_code == 200 and marker in r.text

    verdict = {
        "check": "access_control",
        "url": url,
        "confirmed": bool(leaked),
        "status": r.status_code,
        "expected_when_secure": expected,
        "sensitive_marker_present": marker in r.text,
        "severity_hint": "High" if leaked else "n/a",
        "reason": (f"Low-privilege/anon session received 200 with sensitive data "
                   f"('{marker}'). Endpoint should have returned {expected}." if leaked
                   else f"Endpoint returned {r.status_code} — access control appears intact."),
    }
    record_verdict(evidence_dir, verdict)
    return bool(leaked)
