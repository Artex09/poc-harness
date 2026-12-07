"""
IDOR / BOLA proven by DIFFERENTIAL RESPONSE — no hand-picked marker needed.

Classic checks/idor.py needs you to know a unique string in the victim object.
Often you don't. This variant proves the bug structurally:

  1. Victim B fetches B's own object      -> the ground-truth response.
  2. Attacker A fetches the SAME object    -> if A's response ~= B's response
     (after noise-cancelling timestamps/tokens), A read B's private data.
  3. Anonymous fetches it too              -> tells IDOR apart from public data:
       - anon ALSO matches  => data is simply public/unauth-exposed (report that)
       - anon does NOT match => genuine cross-account IDOR (auth works for wrong user)

Similarity comes from agent/diffing.py, so dynamic fields don't cause false
positives. Still read-only, still uses accounts you own.

target = {"url": "https://api.site/v1/orders/1002", "strip_keys": ["id"]}
"""
from harness import CheckOutcome, finalize_verdict
from agent import diffing


def run(guard, evidence_dir, target, sess_attacker, sess_victim, sess_anon=None,
        threshold: float = 0.95):
    url = target["url"]
    strip_keys = target.get("strip_keys")

    # Origin baseline: victim must be able to see its own object, or there is
    # no differential to reason about -> UNKNOWN (the check could not run).
    r_victim = sess_victim.get(url)
    if r_victim.status_code != 200:
        return finalize_verdict(evidence_dir, {
            "check": "idor_semantic", "url": url,
            "attacker_status": None,
            "reason": f"Ground truth failed: victim got {r_victim.status_code}. "
                      f"Point at an object the victim account actually owns."},
            CheckOutcome.UNKNOWN)

    r_attacker = sess_attacker.get(url)
    ctype = r_victim.headers.get("Content-Type", "")
    av = diffing.compare(r_attacker.text, r_victim.text, ctype, strip_keys, threshold)

    anon_match = None
    if sess_anon is not None:
        r_anon = sess_anon.get(url)
        if r_anon.status_code == 200:
            anon_match = diffing.compare(r_anon.text, r_victim.text, ctype, strip_keys,
                                         threshold)["equal"]

    attacker_matches = r_attacker.status_code == 200 and av["equal"]
    public = bool(anon_match)                       # anyone, even logged-out, sees it
    idor = attacker_matches and not public          # wrong *user* sees it, auth present

    # Three-state oracle. A clean attacker denial (auth boundary / not-found, or a
    # normal 200 whose body diverges from the victim's) disproves cross-account
    # access. Ambiguous responses (5xx, 429, 3xx) stay UNKNOWN.
    attacker_denied = (r_attacker.status_code in (401, 403, 404)
                       or (r_attacker.status_code == 200 and not av["equal"]))
    if idor:
        state = CheckOutcome.CONFIRMED
        reason = (f"Attacker A's response is {av['similarity']*100:.1f}% identical to "
                  f"victim B's (dynamic fields neutralised) — A read B's private object.")
        severity = "High"
    elif attacker_matches and public:
        state = CheckOutcome.CONFIRMED
        reason = (f"Object is exposed to UNAUTHENTICATED requests too "
                  f"({av['similarity']*100:.1f}% match) — public data exposure, not per-user IDOR.")
        severity = "Medium/High"
    elif attacker_denied:
        state = CheckOutcome.DISPROVEN
        reason = (f"Attacker response diverged from victim's "
                  f"(similarity {av['similarity']*100:.1f}%, status {r_attacker.status_code}) "
                  f"and the object is not anonymously exposed — access control held.")
        severity = "n/a"
    else:
        state = CheckOutcome.UNKNOWN
        reason = (f"Attacker returned status {r_attacker.status_code} "
                  f"(similarity {av['similarity']*100:.1f}%) — inconclusive, not a clean disproof.")
        severity = "n/a"

    return finalize_verdict(evidence_dir, {
        "check": "idor_semantic", "url": url,
        "idor_cross_account": bool(idor),
        "public_exposure": bool(attacker_matches and public),
        "similarity_attacker_vs_victim": av["similarity"],
        "attacker_status": r_attacker.status_code,
        "anon_also_matches": anon_match,
        "severity_hint": severity,
        "reason": reason,
    }, state)
