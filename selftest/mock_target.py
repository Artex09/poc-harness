"""A deliberately-vulnerable target on 127.0.0.1 for proving the harness + agent work.
Loopback only — nothing leaves the machine.

Planted surface:
  GET  /                      home page (links + a search form) -> crawlable
  GET  /search?q=...          reflects q with NO encoding            (BUG: reflected XSS)
  GET  /v1/orders/{id}        returns ANY order, ignoring who asks   (BUG: IDOR / BOLA)
  POST /register             creates an account, sets a session cookie
  POST /login                logs in, sets a session cookie

The orders endpoint ignores the session entirely — that IS the IDOR. Registration
exists so the agent's identity layer has a real flow to exercise."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
import threading
import urllib.request
import uuid

ORDERS = {
    "1001": '{"id":"1001","owner":"A","email":"attackerA@example.com","total":12}',
    "1002": '{"id":"1002","owner":"B","email":"victimB@example.com","total":99}',
}

HOME = """<!doctype html><html><head><title>MockShop</title></head><body>
<h1>MockShop</h1>
<form action="/search" method="GET"><input name="q" placeholder="search"><button>Go</button></form>
<ul>
  <li><a href="/search?q=hello">search demo</a></li>
  <li><a href="/v1/orders/1001">my order</a></li>
  <li><a href="/account">account</a></li>
</ul></body></html>"""

ACCOUNT = """<!doctype html><html><head><title>Account</title></head><body>
<h1>Your account</h1><p>Signed-in area.</p></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):   # quiet
        pass

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            return self._send(200, HOME, "text/html")
        if u.path == "/account":
            return self._send(200, ACCOUNT, "text/html")
        # BUG 1 (IDOR): returns any order regardless of which account asks.
        if u.path.startswith("/v1/orders/"):
            oid = u.path.rsplit("/", 1)[-1]
            if oid in ORDERS:
                return self._send(200, ORDERS[oid], "application/json")
            return self._send(404, '{"error":"not found"}', "application/json")
        # BUG 1b (TRUE per-user IDOR): requires a session, but hands ANY order to
        # ANY logged-in user — so anon gets 401, but attacker reads victim's order.
        if u.path.startswith("/v2/orders/"):
            if "session=" not in self.headers.get("Cookie", ""):
                return self._send(401, '{"error":"login required"}', "application/json")
            oid = u.path.rsplit("/", 1)[-1]
            if oid in ORDERS:
                return self._send(200, ORDERS[oid], "application/json")
            return self._send(404, '{"error":"not found"}', "application/json")
        # BUG 3 (Blind SSRF): fetches any url server-side, no response shown to caller.
        if u.path == "/fetch":
            tgt = parse_qs(u.query).get("url", [""])[0]
            if tgt:
                threading.Thread(target=self._ssrf, args=(tgt,), daemon=True).start()
            return self._send(200, '{"status":"queued"}', "application/json")
        # BUG 2 (reflected XSS): reflects q with no encoding.
        if u.path == "/search":
            q = parse_qs(u.query).get("q", [""])[0]
            return self._send(200, f"<html><body>Results for: {q}</body></html>", "text/html")
        return self._send(404, "nope", "text/plain")

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length", 0) or 0)
        _ = self.rfile.read(n)  # body ignored by the mock; a real app would validate it
        if u.path in ("/register", "/login"):
            sid = uuid.uuid4().hex
            b = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"session={sid}; Path=/")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            return self.wfile.write(b)
        return self._send(404, "nope", "text/plain")

    def _ssrf(self, tgt):
        try:
            urllib.request.urlopen(tgt, timeout=3).read()
        except Exception:
            pass

    def _send(self, code, body, ctype):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8899), H).serve_forever()
