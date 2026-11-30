"""
Reflected XSS — confirm reflection AND dangerous context WITHOUT firing script
at anyone. We inject a unique canary containing the four characters that matter
( < > " ' ) and inspect which survived unencoded and in what HTML context.

That is enough to *prove* the injection is real and exploitable. You then
demonstrate execution manually in your own browser for the report screenshot —
we don't spray executing payloads at live infrastructure.

target = {
  "url_template": "https://www.ibotta.com/search?q={payload}",
}
"""
import html
import re

from harness import GuardedSession, record_verdict

CANARY = "zqpoc"  # unique, unlikely to collide with page content


def _context(body: str, idx: int) -> str:
    """Classify where the reflection landed, using the text just before it."""
    before = body[max(0, idx - 120):idx].lower()
    last_open = before.rfind("<")
    last_close = before.rfind(">")
    if "<script" in before and "</script" not in before:
        return "inside <script> block (JS context)"
    if last_open > last_close:
        return "inside an HTML tag / attribute"
    return "HTML text/body context"


def run(guard, evidence_dir, target, sess):
    marker = f"{CANARY}<>\"'{CANARY}"
    url = target["url_template"].format(payload=marker)
    r = sess.get(url)
    body = r.text

    idx = body.find(marker)
    raw_reflected = idx != -1

    # Which special chars came back literally vs HTML-encoded?
    survived = {c: (c in body[idx:idx + len(marker)]) for c in "<>\"'"} if raw_reflected else {}
    encoded_present = html.escape(marker) in body

    dangerous = raw_reflected and (survived.get("<") and survived.get(">"))
    context = _context(body, idx) if raw_reflected else "not reflected"

    verdict = {
        "check": "reflected_xss",
        "url": url,
        "confirmed": bool(dangerous),
        "raw_reflection": raw_reflected,
        "special_chars_survived": survived,
        "html_encoded_version_seen": encoded_present,
        "reflection_context": context,
        "severity_hint": "Medium/High" if dangerous else "n/a",
        "reason": (f"Canary reflected unencoded ({context}); < and > survived, so a "
                   f"script/attribute breakout is possible." if dangerous else
                   "No dangerous unencoded reflection — output looks encoded/filtered."),
    }
    record_verdict(evidence_dir, verdict)
    return bool(dangerous)
