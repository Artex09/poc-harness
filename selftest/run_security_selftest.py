"""
Offline proof for the security-hardening track — pure logic, no server.

Covers:
  1. Secret scrubbing      (harness.scrub_secrets / EvidencePolicy)
  2. Port-scoped matching   (ScopeGuard honours host:port patterns)
  3. Path exclusions        (out_of_scope_paths blocks sensitive paths)
  4. Shared request budget  (max_requests enforced across the guard)
  5. Credential redaction   (State doesn't persist plaintext creds by default)
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import ScopeGuard, ScopeViolation, scrub_secrets, EvidencePolicy
from agent.state import State

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


def denied(guard, url, method="GET"):
    try:
        guard.check(url, method)
        return False
    except ScopeViolation:
        return True


def main():
    # 1. SECRET SCRUBBING --------------------------------------------------- #
    print("1) Secret scrubbing")
    s = scrub_secrets('{"user":"bob","password":"hunter2","token":"abc123"} '
                      'url=/x?api_key=SEKRIT eyJhbG.payLOAD.sig Bearer zzz')
    check("password value redacted", "hunter2" not in s)
    check("token value redacted", '"token":"<redacted>"' in s)
    check("api_key query redacted", "SEKRIT" not in s)
    check("JWT redacted", "payLOAD" not in s)
    check("bearer redacted", "Bearer <redacted>" in s)
    check("non-secret preserved", '"user":"bob"' in s)
    pol = EvidencePolicy(log_bodies=False)
    check("log_bodies=False omits body", pol.body("anything") == "<omitted>")

    # 2. PORT-SCOPED MATCHING ---------------------------------------------- #
    print("2) Port-scoped matching")
    g = ScopeGuard({"program": "t", "in_scope_hosts": ["app.example.com:8443"],
                    "rules": {"max_requests_per_second": 1000}})
    check("correct port allowed", not denied(g, "https://app.example.com:8443/x"))
    check("wrong port denied", denied(g, "https://app.example.com:443/x"))
    check("no port denied (port-specific scope)", denied(g, "https://app.example.com/x"))

    # 3. PATH EXCLUSIONS --------------------------------------------------- #
    print("3) Path exclusions")
    g2 = ScopeGuard({"program": "t", "in_scope_hosts": ["example.com"],
                     "out_of_scope_paths": ["/admin/*", "/internal*"],
                     "rules": {"max_requests_per_second": 1000}})
    check("out-of-scope path denied", denied(g2, "https://example.com/admin/users"))
    check("in-scope path allowed", not denied(g2, "https://example.com/account"))

    # 4. SHARED REQUEST BUDGET --------------------------------------------- #
    print("4) Shared request budget")
    g3 = ScopeGuard({"program": "t", "in_scope_hosts": ["x"],
                     "rules": {"max_requests_per_second": 1000, "max_requests": 3}})
    for _ in range(3):
        g3.gate()
    budget_hit = False
    try:
        g3.gate()
    except ScopeViolation:
        budget_hit = True
    check("budget enforced at max_requests", budget_hit)
    check("count tracked", g3.requests_made == 3)

    # 5. CREDENTIAL REDACTION ---------------------------------------------- #
    print("5) Credential redaction in state DB")
    tmp = tempfile.mkdtemp()
    st = State(os.path.join(tmp, "s.db"), persist_credentials=False)
    st.add_identity("A", email="a@x.com", password="supersecret")
    st.set_session("A", "A", {"session": "cookieval"}, {"Authorization": "Bearer t"})
    row = st.db.execute("SELECT password FROM identities WHERE label='A'").fetchone()
    sess = st.db.execute("SELECT cookies FROM sessions WHERE label='A'").fetchone()
    check("password not stored plaintext", row["password"] == "<redacted>")
    check("session cookies not stored plaintext", "cookieval" not in sess["cookies"])
    st.close()
    st2 = State(os.path.join(tmp, "s2.db"), persist_credentials=True)
    st2.add_identity("B", password="keepme")
    row2 = st2.db.execute("SELECT password FROM identities WHERE label='B'").fetchone()
    check("persist_credentials=True keeps it (opt-in)", row2["password"] == "keepme")
    st2.close()

    # 6. BROWSER REQUEST SCOPING ------------------------------------------- #
    # The browser's route interceptor gates EVERY request — documents,
    # subresources, XHR/fetch, and redirect targets — through this same decision.
    print("6) Browser request scoping (subresources / XHR / redirects)")
    from recon.browser import scope_allows_request
    gb = ScopeGuard({"program": "t", "in_scope_hosts": ["app.example.com"],
                     "rules": {"max_requests_per_second": 1000}})
    check("in-scope subresource allowed",
          scope_allows_request(gb, "https://app.example.com/static/app.js")[0])
    check("off-host CDN subresource blocked",
          not scope_allows_request(gb, "https://cdn.evil.com/track.js")[0])
    check("off-host XHR/fetch blocked",
          not scope_allows_request(gb, "https://api.evil.com/collect", "POST")[0])
    check("off-host redirect target blocked",
          not scope_allows_request(gb, "https://evil.com/next", "GET")[0])
    check("app's own non-GET to in-scope host not aborted",
          scope_allows_request(gb, "https://app.example.com/logout", "DELETE")[0])
    check("our own destructive verb still blocked by GuardedSession gate",
          denied(gb, "https://app.example.com/x", "DELETE"))

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} — {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
