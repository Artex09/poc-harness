"""
Business-logic testing — abuse the WORKFLOW, not random payloads.

Logic flaws don't show up in a fuzzer: negative quantities, tampered prices,
skipped checkout steps, re-used one-time actions. This check compares a normal
("good") request to an abusive ("bad") one and flags when the server accepts the
abuse (e.g. a negative total it should have rejected).

target = {
  "good_url": "https://shop/buy?qty=1&price=10",
  "bad_url":  "https://shop/buy?qty=-5&price=10",
  "numeric_field": "total",      # a JSON field that should never go negative
  "label": "negative-quantity",
}
"""
from harness import record_verdict


def run(guard, evidence_dir, target, sess):
    rg = sess.get(target["good_url"])
    rb = sess.get(target["bad_url"])
    field = target.get("numeric_field")
    accepted = rb.status_code == 200
    detail, anomaly = {}, False

    if field:
        try:
            gv, bv = rg.json().get(field), rb.json().get(field)
            detail = {"good_" + field: gv, "bad_" + field: bv}
            anomaly = isinstance(bv, (int, float)) and bv < 0
        except Exception:
            pass

    confirmed = accepted and (anomaly if field else ("error" not in rb.text.lower()))
    record_verdict(evidence_dir, {
        "check": "business_logic", "url": target["bad_url"],
        "label": target.get("label", "workflow-abuse"),
        "confirmed": bool(confirmed), "bad_status": rb.status_code, "values": detail,
        "severity_hint": "High" if confirmed else "n/a",
        "reason": (f"Server accepted an abusive request ({target.get('label','abuse')}): {detail} "
                   f"— business-logic flaw." if confirmed else
                   "Abusive request was rejected or produced no anomaly — logic held."),
    })
    return bool(confirmed)
