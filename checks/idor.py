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
from harness import GuardedSession, record_verdict


def run(guard, evidence_dir, target, sess_attacker, sess_victim, sess_anon=None):
    url = target["url_template"].format(id=target["victim_object_id"])
    marker = target["ownership_marker"]

    # 1. Ground truth: victim can see own object.
    r_victim = sess_victim.get(url)
    truth = r_victim.status_code == 200 and marker in r_victim.text
    if not truth:
        record_verdict(evidence_dir, {
            "check": "idor", "url": url, "confirmed": False,
            "reason": f"Ground truth failed: victim B got {r_victim.status_code} "
                      f"or marker not present. Fix victim_object_id/marker first.",
        })
        return False

    # 2. The exploit: attacker requests victim's object.
    r_attacker = sess_attacker.get(url)
    idor = r_attacker.status_code == 200 and marker in r_attacker.text

    # 3. Bonus: fully unauthenticated read.
    anon = None
    if sess_anon is not None:
        r_anon = sess_anon.get(url)
        anon = r_anon.status_code == 200 and marker in r_anon.text

    verdict = {
        "check": "idor",
        "url": url,
        "confirmed": bool(idor),
        "victim_status": r_victim.status_code,
        "attacker_status": r_attacker.status_code,
        "attacker_saw_victim_marker": bool(idor),
        "unauthenticated_also_works": anon,
        "severity_hint": "High/Critical" if anon else ("High" if idor else "n/a"),
        "reason": ("Attacker account A read victim account B's object across the "
                   "authorization boundary." if idor else
                   "Attacker got a non-200 or did not see B's data — access control held."),
    }
    record_verdict(evidence_dir, verdict)
    return bool(idor)
