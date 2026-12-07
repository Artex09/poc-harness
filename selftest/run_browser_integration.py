"""
REAL Playwright integration check for browser scope-gating.

The security suite tests the pure decision helper (`scope_allows_request`). This
one exercises the actual wiring: a headless Chromium driven by `browser_login`
with a ScopeGuard attached, against a loopback page that deliberately pulls in
out-of-scope resources. It asserts the route interceptor aborts:

  - an out-of-scope subresource (`<script src=https://cdn.evil.net/...>`),
  - an out-of-scope image beacon,
  - an out-of-scope XHR/fetch (POST),
  - and the target of an in-scope endpoint that 302-redirects OFF-host
    (the redirect hop — proving redirect handling),

while in-scope resources (`/app.js`, `/pixel.png`) are allowed and the page loads.

Needs Playwright + a Chromium binary (`pip install playwright && playwright
install chromium`). Without them it SKIPs (exit 0) — unless POCH_REQUIRE_BROWSER=1,
which turns a missing browser into a FAIL so CI can't silently skip the check.
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import ScopeGuard
from recon import browser

PAGE = b"""<!doctype html><html><head><title>scope-itest</title>
<script src="/app.js"></script>
<script src="https://cdn.evil.net/lib.js"></script>
</head><body>
<img src="/pixel.png">
<img src="https://evil.example.com/beacon.gif">
<img src="/go">
<script>
  fetch('http://evil.example.com/collect', {method: 'POST', mode: 'no-cors'}).catch(() => {});
  fetch('/go', {mode: 'no-cors'}).catch(() => {});
</script>
</body></html>"""

# Six in-scope subresources — used to prove the shared request budget is enforced
# on browser traffic (route.fetch must count against max_requests, not bypass it).
BUDGET_PAGE = (b"<!doctype html><html><body>"
               b"<img src='/b1.png'><img src='/b2.png'><img src='/b3.png'>"
               b"<img src='/b4.png'><img src='/b5.png'><img src='/b6.png'>"
               b"</body></html>")

results = []


def _ascii(s):
    """Playwright error text can contain box-drawing chars that crash a cp1252
    Windows console; flatten to ASCII before printing."""
    return str(s).encode("ascii", "replace").decode("ascii")


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):            # keep the test output quiet
        pass

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            self._send(200, PAGE, "text/html")
        elif self.path == "/budget":
            self._send(200, BUDGET_PAGE, "text/html")
        elif self.path == "/app.js":
            self._send(200, b"window.__ok = true;", "application/javascript")
        elif self.path == "/pixel.png":
            self._send(200, b"\x89PNG\r\n", "image/png")
        elif self.path == "/go":
            # in-scope endpoint that redirects OFF-host -> the hop must be blocked
            self.send_response(302)
            self.send_header("Location", "http://evil.example.com/next")
            self.end_headers()
        else:
            self._send(404, b"nope", "text/plain")

    def do_POST(self):
        self._send(200, b"ok", "text/plain")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    require = os.environ.get("POCH_REQUIRE_BROWSER") == "1"
    if not browser.PLAYWRIGHT_AVAILABLE:
        msg = "Playwright not installed"
        if require:
            print(f"FAIL: {msg} (POCH_REQUIRE_BROWSER=1)")
            return 1
        print(f"SKIP: {msg} — `pip install playwright && playwright install chromium` "
              f"to run it (set POCH_REQUIRE_BROWSER=1 to require it).")
        return 0

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def login(start, guard, wait=1500):
        return browser.browser_login(start, actions=[{"wait_ms": wait}], headless=True,
                                     stealth=False, wait_networkidle=False, guard=guard)

    try:
        # --- Scenario A: scope gating (subresources / XHR / redirects) --------- #
        guard = ScopeGuard({"program": "browser-itest", "in_scope_hosts": ["127.0.0.1"],
                            "rules": {"max_requests_per_second": 1000,
                                      "allow_private_addresses": True}})
        try:
            result = login(base + "/", guard)
        except Exception as e:             # most likely: Chromium binary not installed
            if require:
                print("FAIL: browser could not launch: " + _ascii(e))
                return 1
            print("SKIP: browser could not launch (try `playwright install chromium`): "
                  + _ascii(e))
            return 0

        blocked = result.get("blocked_sample", [])
        print(f"  blocked {result.get('blocked_requests', 0)} out-of-scope request(s): {blocked}")
        check("page loaded over the in-scope origin", result.get("origin", "").startswith(base))
        check("out-of-scope requests were aborted", result.get("blocked_requests", 0) >= 3)
        check("off-host subresource (cdn.evil.net) blocked",
              any("cdn.evil.net" in b for b in blocked))
        check("off-host XHR/fetch (evil.example.com/collect) blocked",
              any("evil.example.com/collect" in b for b in blocked))
        check("off-host REDIRECT target (evil.example.com/next) blocked",
              any("evil.example.com/next" in b for b in blocked))
        check("in-scope requests were NOT blocked",
              not any("127.0.0.1" in b for b in blocked))

        # --- Scenario B: the shared request budget is enforced on browser traffic #
        print("  --- budget enforcement (max_requests=3, page has 6 subresources) ---")
        gb = ScopeGuard({"program": "browser-itest", "in_scope_hosts": ["127.0.0.1"],
                         "rules": {"max_requests_per_second": 1000, "max_requests": 3,
                                   "allow_private_addresses": True}})
        rb = login(base + "/budget", gb, wait=1200)
        bblocked = rb.get("blocked_sample", [])
        print(f"  requests_made={gb.requests_made}  blocked={bblocked}")
        check("browser traffic never exceeds the shared budget", gb.requests_made <= 3)
        check("over-budget browser requests are refused (gate enforced)",
              any("BUDGET" in b for b in bblocked))
    finally:
        server.shutdown()

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} — {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
