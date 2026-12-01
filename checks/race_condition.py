"""
Race-condition testing — fire many identical requests concurrently.

A single-use action (redeem a coupon, withdraw a balance, accept an invite) that
isn't properly locked can be exercised more than once if requests arrive in the
same instant. We send a burst with asyncio + httpx and count how many "succeeded".
More successes than should be possible = a TOCTOU / locking flaw.

This burst deliberately bypasses the normal 1-rps politeness (that's the whole
point of a race test), so it is gated behind approval and capped. Scope is still
enforced: the target URL is checked against the Scope Guard before firing.

target = {
  "url": "https://site/redeem?code=ONCE",
  "method": "POST",
  "success_marker": "redeemed",   # a string that marks a successful action
  "expected_max": 1,              # how many successes SHOULD be possible
}
"""
import asyncio

import httpx

from harness import record_verdict, http_evidence_entry, write_evidence


async def _burst(method, url, n, cookies, headers):
    async with httpx.AsyncClient(cookies=cookies, headers=headers, timeout=15) as c:
        rs = await asyncio.gather(*[c.request(method, url) for _ in range(n)],
                                  return_exceptions=True)
    statuses, bodies = [], []
    for r in rs:
        if isinstance(r, Exception):
            statuses.append(-1); bodies.append("")
        else:
            statuses.append(r.status_code); bodies.append(r.text)
    return statuses, bodies


def run(guard, evidence_dir, target, concurrency=30, cookies=None, headers=None):
    url = target["url"]
    method = target.get("method", "POST").upper()
    guard.check(url, method)                       # scope gate before the burst
    n = min(int(concurrency), 100)
    guard.gate(n, throttle=False)                  # reserve the burst against the per-target budget
    statuses, bodies = asyncio.run(_burst(method, url, n, cookies or {}, headers or {}))

    # Record every burst request as evidence too — not just the budget count — so the
    # PoC log shows exactly what was fired (redacted per the guard's EvidencePolicy).
    policy = getattr(guard, "evidence", None)
    for i, (st, body) in enumerate(zip(statuses, bodies)):
        write_evidence(evidence_dir, http_evidence_entry(
            policy, f"race[{i + 1}/{n}]", method, url,
            st if st >= 0 else "error", req_headers=headers or {}, resp_text=body))

    marker = target.get("success_marker", "")
    successes = (sum(1 for b in bodies if marker and marker in b) if marker
                 else sum(1 for s in statuses if s == 200))
    expected = int(target.get("expected_max", 1))
    confirmed = successes > expected

    record_verdict(evidence_dir, {
        "check": "race_condition", "url": url,
        "confirmed": bool(confirmed),
        "requests_sent": n, "successes": successes, "expected_max": expected,
        "status_distribution": {s: statuses.count(s) for s in set(statuses)},
        "severity_hint": "High" if confirmed else "n/a",
        "reason": (f"{successes} successes from {n} concurrent requests (expected ≤ {expected}) "
                   f"— a single-use action was exercised multiple times (race condition)."
                   if confirmed else
                   f"{successes} success(es) — within the expected limit; no race observed."),
    })
    return bool(confirmed)
