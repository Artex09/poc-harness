"""
Offline proof for the Phase-2 features — no live target, no API key, no browser.

Covers:
  1. Differential Response Engine  (agent/diffing.py): dynamic fields ignored.
  2. Semantic IDOR                 (checks/idor_semantic.py): true cross-account
                                    vs mere public exposure, marker-free.
  3. Blind OAST                    (oast/ + checks/blind_oast.py): server-side
                                    SSRF callback caught on a local listener.
  4. Browser->API handoff logic    (recon/browser.py): cookie/JWT injection into
                                    a GuardedSession (tested without Playwright).
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import threading
from http.server import HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import load_scope, GuardedSession
from agent import diffing
from checks import idor_semantic, blind_oast
from oast import OASTListener
from recon import browser

spec = importlib.util.spec_from_file_location("mock_target", os.path.join(HERE, "mock_target.py"))
mock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock)

BASE = "http://127.0.0.1:8899"
EV = os.path.join(os.environ.get("POCH_SELFTEST_EVIDENCE")
                  or os.path.join(tempfile.gettempdir(), "poch_selftest"), "features_evidence")
results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


def main():
    if os.path.exists(EV):
        shutil.rmtree(EV)
    os.makedirs(EV, exist_ok=True)
    guard = load_scope(os.path.join(HERE, "scope.yaml"))

    server = HTTPServer(("127.0.0.1", 8899), mock.H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # 1. DIFFING ------------------------------------------------------- #
        a = '{"user":"B","email":"b@x.com","created_at":"2024-01-01T00:00:00Z","nonce":"aaa"}'
        b = '{"user":"B","email":"b@x.com","created_at":"2025-09-09T12:34:56Z","nonce":"zzz"}'
        c = '{"user":"C","email":"c@x.com","created_at":"2024-01-01T00:00:00Z","nonce":"aaa"}'
        print("1) Differential Response Engine")
        check("identical-data-different-timestamps => equal", diffing.compare(a, b, "json")["equal"])
        check("different-data => not equal", not diffing.compare(a, c, "json")["equal"])

        # 2. SEMANTIC IDOR ------------------------------------------------- #
        print("2) Semantic IDOR (marker-free)")
        atk = GuardedSession(guard, EV, label="A"); atk.s.cookies.set("session", "aaa", domain="127.0.0.1")
        vic = GuardedSession(guard, EV, label="B"); vic.s.cookies.set("session", "bbb", domain="127.0.0.1")
        anon = GuardedSession(guard, EV, label="anon")
        # /v2 requires a session but leaks any order => TRUE per-user IDOR
        idor_true = idor_semantic.run(guard, EV, {"url": BASE + "/v2/orders/1002"}, atk, vic, anon)
        check("true cross-account IDOR on /v2 confirmed", idor_true)
        # /v1 leaks to everyone incl anon => classified as public exposure, not per-user IDOR
        import json as _j
        idor_semantic.run(guard, EV, {"url": BASE + "/v1/orders/1002"}, atk, vic, anon)
        verdicts = _j.load(open(os.path.join(EV, "verdicts.json"), encoding="utf-8"))
        v1 = [v for v in verdicts if v["url"].endswith("/v1/orders/1002")][-1]
        check("public exposure on /v1 flagged (not per-user IDOR)",
              v1.get("public_exposure") and not v1.get("idor_cross_account"))

        # 3. BLIND OAST ---------------------------------------------------- #
        print("3) Blind OAST callback")
        listener = OASTListener("127.0.0.1", 0).start()
        try:
            oast_sess = GuardedSession(guard, EV, label="oast")
            hit = blind_oast.run(guard, EV, {"url_template": BASE + "/fetch?url={oast}", "wait": 8},
                                 oast_sess, listener)
            check("blind SSRF callback caught", hit)
        finally:
            listener.stop()

        # 4. BROWSER -> API HANDOFF LOGIC (no Playwright needed) ------------ #
        print("4) Browser->API handoff logic")
        hs = GuardedSession(guard, EV, label="handoff")
        summ = browser.apply_to_session(
            hs, "http://127.0.0.1",
            cookies=[{"name": "sid", "value": "xyz", "domain": "127.0.0.1", "path": "/"}],
            local_storage={"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJ1IjoiQiJ9.sig"})
        check("cookie transferred to GuardedSession", hs.s.cookies.get("sid") == "xyz")
        check("JWT from localStorage => Authorization header",
              hs.s.headers.get("Authorization", "").startswith("Bearer eyJ"))
        check("playwright import-safe (module loads without it)", hasattr(browser, "PLAYWRIGHT_AVAILABLE"))
    finally:
        server.shutdown()

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} — {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
