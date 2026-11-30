"""
Blind vulnerability proof via OAST callback.

Plant a unique canary URL (from oast.OASTListener) into a parameter, send the
request to the TARGET, then watch the listener. A hit = the target fetched our
canary = the injection fired (Blind SSRF / Blind XSS / blind command-exec / XXE).

The request to the target still goes through the GuardedSession (scope-checked);
the canary is just a parameter value, so scope is never left. The callback the
target makes is out-of-band and lands on the listener.

target = {
  "url_template": "https://site/webhook?url={oast}",  # {oast} is replaced by the canary
  "method": "GET",
  "wait": 20,                                          # seconds to wait for a hit
}
"""
from harness import record_verdict


def run(guard, evidence_dir, target, sess, listener, label=""):
    token, canary = listener.new_token(label or "blind")
    url = target["url_template"].replace("{oast}", canary)
    method = target.get("method", "GET").upper()

    sess.request(method, url)                       # fire the injection at the target
    hits = listener.wait(token, timeout=float(target.get("wait", 20)))
    confirmed = len(hits) > 0

    record_verdict(evidence_dir, {
        "check": "blind_oast",
        "url": url,
        "canary": canary,
        "confirmed": bool(confirmed),
        "callback_count": len(hits),
        "callbacks": hits[:5],
        "severity_hint": "High" if confirmed else "n/a",
        "reason": (f"Target called back to our canary {len(hits)}x — blind injection confirmed "
                   f"(out-of-band interaction)." if confirmed else
                   "No callback within the wait window — no out-of-band interaction observed."),
    })
    return bool(confirmed)
