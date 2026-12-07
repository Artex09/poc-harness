"""
IDOR / Broken Object-Level Authorization — the safe, gold-standard proof.

We prove that attacker account A can read an object that belongs to victim
account B, where BOTH accounts are yours. No real user's data is ever touched.

Logic:
  1. As B, fetch B's object  -> establishes ground truth (200 + B's marker).
  2. As A, fetch the SAME object id -> if 200 + B's marker, access control
     is broken: A read B's data.
  3. As anon (no auth), fetch it -> bonus severity signal if that also works.

target = {
  "url_template":     "https://api.ibotta.com/v1/orders/{id}",
  "victim_object_id": "8675309",            # an object owned by B
  "ownership_marker": "victimB@example.com" # a string only B's object contains
}
"""
from harness import CheckOutcome, finalize_verdict


def run(guard, evidence_dir, target, sess_attacker, sess_victim, sess_anon=None):
    url = target["url_template"].format(id=target["victim_object_id"])
    marker = target["ownership_marker"]

    # 1. Ground truth / origin baseline: victim can see own object. Without this,
    #    the differential has no baseline, so the result is UNKNOWN (the check
    #    could not run) rather than a false "access control held".
    r_victim = sess_victim.get(url)
    truth = r_victim.status_code == 200 and marker in r_victim.text
    if not truth:
        return finalize_verdict(evidence_dir, {
            "check": "idor", "url": url,
            "victim_status": r_victim.status_code,
            "reason": f"Ground truth failed: victim B got {r_victim.status_code} "
                      f"or marker not present. Fix victim_object_id/marker first.",
        }, CheckOutcome.UNKNOWN)

    # 2. The exploit (test request): attacker requests victim's object.
    r_attacker = sess_attacker.get(url)
    idor = r_attacker.status_code == 200 and marker in r_attacker.text

    # 3. Negative control: a fully unauthenticated read of the same object.
    anon = None
    if sess_anon is not None:
        r_anon = sess_anon.get(url)
        anon = r_anon.status_code == 200 and marker in r_anon.text

    # Three-state oracle. A clean attacker denial (auth boundary, not-found, or a
    # normal 200 that does NOT contain B's marker) disproves cross-account access,
    # but only when the public negative control also held. Ambiguous responses
    # (5xx, 429, 3xx) stay UNKNOWN.
    attacker_denied = (r_attacker.status_code in (401, 403, 404)
                       or (r_attacker.status_code == 200 and marker not in r_attacker.text))
    if idor:
        state = CheckOutcome.CONFIRMED
        reason = ("Attacker account A read victim account B's object across the "
                  "authorization boundary.")
    elif attacker_denied and not anon:
        state = CheckOutcome.DISPROVEN
        reason = (f"Victim saw the object (200 + marker) but the attacker got "
                  f"{r_attacker.status_code} without B's data, and the object is not "
                  f"anonymously exposed — the authorization boundary held.")
    else:
        state = CheckOutcome.UNKNOWN
        reason = (f"Attacker returned {r_attacker.status_code} without B's marker; "
                  + ("the object is also exposed anonymously, so this needs a human look"
                     if anon else "the response was ambiguous")
                  + " — not a clean disproof.")

    return finalize_verdict(evidence_dir, {
        "check": "idor",
        "url": url,
        "victim_status": r_victim.status_code,
        "attacker_status": r_attacker.status_code,
        "attacker_saw_victim_marker": bool(idor),
        "unauthenticated_also_works": anon,
        "severity_hint": "High/Critical" if (idor and anon) else ("High" if idor else "n/a"),
        "reason": reason,
    }, state)
