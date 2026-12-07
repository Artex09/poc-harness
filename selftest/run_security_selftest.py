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
import json
import hashlib
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import (ScopeGuard, ScopeViolation, scrub_secrets, EvidencePolicy,
                     redact_cloud_prompt, record_verdict, write_evidence)
import harness as harness_module
from harness import GuardedSession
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
    cloud = redact_cloud_prompt(
        "url=http://127.0.0.1:8096 and http://10.2.3.4/path [::1] localhost, "
        "api_key=SECRET Bearer topsecret; public 1.1.1.1")
    check("cloud prompt redacts local host, private IPs, and credentials",
          "<local-host>" in cloud and cloud.count("<private-ip>") >= 2
          and "SECRET" not in cloud and "topsecret" not in cloud)
    check("cloud prompt keeps public IP context", "1.1.1.1" in cloud)

    # 2. PORT-SCOPED MATCHING ---------------------------------------------- #
    print("2) Port-scoped matching")
    g = ScopeGuard({"program": "t", "in_scope_hosts": ["app.example.com:8443"],
                    "rules": {"max_requests_per_second": 1000}})
    check("correct port allowed", not denied(g, "https://app.example.com:8443/x"))
    check("wrong port denied", denied(g, "https://app.example.com:443/x"))
    check("no port denied (port-specific scope)", denied(g, "https://app.example.com/x"))

    # 2b. IP LITERALS, DNS ANSWERS, AND REBINDING --------------------------- #
    print("2b) IP and DNS scope validation")
    no_private = ScopeGuard({"program": "t", "in_scope_hosts": ["127.0.0.1", "::1"]})
    check("private IPv4 literal denied by default", denied(no_private, "http://127.0.0.1/"))
    check("private IPv6 loopback denied by default", denied(no_private, "http://[::1]/"))
    local_scope = ScopeGuard({"program": "local", "in_scope_hosts": ["127.0.0.1"],
                              "rules": {"allow_private_addresses": True}})
    check("explicit local scope permits loopback", local_scope.resolve_url("http://127.0.0.1/", "GET")
          == ["127.0.0.1"])
    mixed_scope = ScopeGuard({"program": "t", "in_scope_hosts": ["dual.test"]})
    original_getaddrinfo = harness_module.socket.getaddrinfo
    def mixed_answers(host, port, *args, **kwargs):
        if host == "dual.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port))]
        return original_getaddrinfo(host, port, *args, **kwargs)
    harness_module.socket.getaddrinfo = mixed_answers
    mixed_rejected = False
    try:
        mixed_scope.resolve_url("https://dual.test/")
    except ScopeViolation:
        mixed_rejected = True
    finally:
        harness_module.socket.getaddrinfo = original_getaddrinfo
    check("mixed public/private DNS answers rejected together", mixed_rejected)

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

    # 7. PINNED TRANSPORT, REDIRECTS, PROXY, AND BODY LIMIT ----------------- #
    print("7) Pinned HTTP transport and bounded evidence")
    class LocalHandler(BaseHTTPRequestHandler):
        hits = []
        def do_GET(self):
            self.__class__.hits.append(self.path)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"x" * 4096
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass
        def log_message(self, fmt, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    old_proxy = os.environ.get("HTTP_PROXY")
    old_proxy_lower = os.environ.get("http_proxy")
    os.environ["HTTP_PROXY"] = "http://127.0.0.1:1"
    os.environ["http_proxy"] = "http://127.0.0.1:1"
    evidence_dir = tempfile.mkdtemp(prefix="poc-scope-security-")
    local_guard = ScopeGuard({"program": "local", "in_scope_hosts": ["127.0.0.1"],
                              "rules": {"allow_private_addresses": True,
                                        "max_response_bytes": 1024,
                                        "max_requests_per_second": 1000}})
    session = GuardedSession(local_guard, evidence_dir)
    try:
        response = session.get(f"http://127.0.0.1:{server.server_address[1]}/large")
        check("ambient proxy ignored", session.s.trust_env is False and response.status_code == 200)
        check("large response capped", len(response.content) == 1024
              and response._poc_body_truncated is True)
        try:
            session.get(f"http://127.0.0.1:{server.server_address[1]}/redirect",
                        allow_redirects=True)
            automatic_redirect_blocked = False
        except ScopeViolation:
            automatic_redirect_blocked = True
        check("automatic redirect following blocked", automatic_redirect_blocked)
        redirect = session.get(f"http://127.0.0.1:{server.server_address[1]}/redirect")
        check("redirect response returned without following Location", redirect.status_code == 302
              and "/latest/meta-data/" not in LocalHandler.hits)
        with open(os.path.join(evidence_dir, "evidence.jsonl"), encoding="utf-8") as stream:
            records = [json.loads(line) for line in stream if line.strip()]
        first = records[0]
        check("captured response hash and truncation recorded",
              first["resp_sha256"] == hashlib.sha256(b"x" * 1024).hexdigest()
              and first["resp_truncated"] is True and first["resp_len"] == 4096)

        # Simulate a hostname that changes from public at preflight to loopback at
        # connect time. The pinned adapter must reject it before the HTTP server sees it.
        count = {"n": 0}
        def rebinding_answers(host, port, *args, **kwargs):
            if host == "rebind.test":
                count["n"] += 1
                address = "1.1.1.1" if count["n"] % 2 else "127.0.0.1"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]
            return original_getaddrinfo(host, port, *args, **kwargs)
        harness_module.socket.getaddrinfo = rebinding_answers
        rebind_guard = ScopeGuard({"program": "rebind", "in_scope_hosts": ["rebind.test"],
                                  "rules": {"max_requests_per_second": 1000}})
        rebind_session = GuardedSession(rebind_guard, evidence_dir)
        rebind_denied = False
        try:
            rebind_session.get(f"http://rebind.test:{server.server_address[1]}/rebind")
        except requests.exceptions.RequestException:
            rebind_denied = True
        finally:
            harness_module.socket.getaddrinfo = original_getaddrinfo
            rebind_session.s.close()
        check("DNS rebinding to loopback blocked at connect time",
              rebind_denied and "/rebind" not in LocalHandler.hits)
    finally:
        session.s.close()
        server.shutdown()
        server.server_close()
        if old_proxy is None:
            os.environ.pop("HTTP_PROXY", None)
        else:
            os.environ["HTTP_PROXY"] = old_proxy
        if old_proxy_lower is None:
            os.environ.pop("http_proxy", None)
        else:
            os.environ["http_proxy"] = old_proxy_lower

    # 8. VERDICT STATES + EVIDENCE INTEGRITY ------------------------------- #
    print("8) Finding states and evidence hashes")
    hashed_dir = tempfile.mkdtemp(prefix="poc-evidence-integrity-")
    write_evidence(hashed_dir, {"label": "test", "method": "GET", "url": "http://example.test/",
                                "status": 200, "resp_snippet": "body"})
    record_verdict(hashed_dir, {"check": "test", "url": "http://example.test/",
                                "confirmed": False,
                                "reason": "Probe did not produce enough evidence."})
    import report
    markdown = report.build(hashed_dir)
    check("negative check result is UNKNOWN, not DISPROVEN", "UNKNOWN — insufficient evidence" in markdown)
    check("hash chain and verdict hash verify", "Evidence integrity: **VERIFIED**" in markdown)
    evidence_path = os.path.join(hashed_dir, "evidence.jsonl")
    with open(evidence_path, encoding="utf-8") as stream:
        original = stream.read()
    with open(evidence_path, "w", encoding="utf-8") as stream:
        stream.write(original.replace('"resp_snippet":"body"', '"resp_snippet":"tampered"'))
    check("evidence edits are detected", "Evidence integrity: **FAILED/INCOMPLETE**"
          in report.build(hashed_dir))

    # 9. THREE-STATE DIFFERENTIAL ORACLE (CONFIRMED / DISPROVEN / UNKNOWN) -- #
    # Differential checks have a real baseline + negative control, so they can
    # actively DISPROVE a hypothesis — unlike single probes, whose non-firing
    # result stays UNKNOWN (section 8).
    print("9) Three-state differential check oracle")
    from checks import access_control, idor

    class _Resp:
        def __init__(self, status, text=""):
            self.status_code = status
            self.text = text
            self.headers = {"Content-Type": "application/json"}

    class _Sess:
        def __init__(self, *responses):
            self._responses = list(responses) or [_Resp(0)]
        def get(self, url, **kw):
            return self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]

    three_dir = tempfile.mkdtemp(prefix="poc-three-state-")
    ac_target = {"url": "http://t/admin/users", "sensitive_marker": "email"}
    ac_leak = access_control.run(None, three_dir, ac_target,
                                 _Sess(_Resp(200, '{"email":"x@y"}')))
    check("access_control leak => CONFIRMED", bool(ac_leak) and ac_leak.state == "CONFIRMED")
    ac_denied = access_control.run(None, three_dir, ac_target, _Sess(_Resp(403)))
    check("access_control clean 403 => DISPROVEN (not confirmed)",
          ac_denied.state == "DISPROVEN" and not ac_denied)
    ac_amb = access_control.run(None, three_dir, ac_target, _Sess(_Resp(200, "{}")))
    check("access_control 200-without-marker => UNKNOWN", ac_amb.state == "UNKNOWN")

    idor_target = {"url_template": "http://t/orders/{id}", "victim_object_id": "1",
                   "ownership_marker": "secretB"}
    idor_disp = idor.run(None, three_dir, idor_target,
                         _Sess(_Resp(403)), _Sess(_Resp(200, "secretB")), _Sess(_Resp(401)))
    check("idor baseline-holds + attacker-denied => DISPROVEN", idor_disp.state == "DISPROVEN")
    idor_unknown = idor.run(None, three_dir, idor_target,
                            _Sess(_Resp(403)), _Sess(_Resp(404)), None)
    check("idor ground-truth failure => UNKNOWN (not a false 'secure')",
          idor_unknown.state == "UNKNOWN")
    idor_confirmed = idor.run(None, three_dir, idor_target,
                              _Sess(_Resp(200, "secretB")), _Sess(_Resp(200, "secretB")), _Sess(_Resp(401)))
    check("idor attacker reads victim object => CONFIRMED",
          bool(idor_confirmed) and idor_confirmed.state == "CONFIRMED")

    import report
    three_md = report.build(three_dir)
    check("report renders an actively DISPROVEN finding", "❌ DISPROVEN" in three_md)
    check("report still distinguishes UNKNOWN from DISPROVEN",
          "❔ UNKNOWN — insufficient evidence" in three_md)

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} — {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
