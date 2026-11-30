"""
Insecure deserialization / object injection — blind detection via OAST.

Sends serialized payloads (Python pickle / PHP object / JSON) that each embed a
unique callback canary into a sink, then watches the OAST listener. A hit means
the sink deserialized or fetched our payload = the vulnerability fired, even with
no visible response.

target = {
  "url": "https://site/api/import",
  "method": "POST",
  "as": "body",          # "body" (raw) or a form field name to carry the payload
}
"""
from harness import record_verdict
from agent import payloads


def run(guard, evidence_dir, target, sess, listener, wait: float = 8,
        formats=("python_pickle", "php_object", "json")):
    url = target["url"]
    method = target.get("method", "POST").upper()
    carry = target.get("as", "body")
    gens = payloads.generators()

    fired = []
    for fmt in formats:
        token, canary = listener.new_token(f"deser-{fmt}")
        payload = gens[fmt](canary)
        if carry == "body":
            sess.request(method, url, data=payload)
        else:
            sess.request(method, url, data={carry: payload})
        if listener.wait(token, timeout=wait / len(formats) + 2):
            fired.append(fmt)

    confirmed = bool(fired)
    record_verdict(evidence_dir, {
        "check": "deserialization", "url": url,
        "confirmed": confirmed,
        "formats_that_called_back": fired,
        "severity_hint": "Critical" if confirmed else "n/a",
        "reason": (f"Sink processed attacker-controlled serialized data and called back "
                   f"({', '.join(fired)}) — insecure deserialization / object injection."
                   if confirmed else
                   "No out-of-band callback from any serialized payload — sink looks safe."),
    })
    return confirmed
