"""A deliberately-vulnerable target on 127.0.0.1 for proving the harness + agent work.
Loopback only — nothing leaves the machine. Threaded so race conditions manifest.

Planted surface:
  GET  /                      home page (links + search form) -> crawlable
  GET  /search?q=...          reflects q with NO encoding            (reflected XSS)
  GET  /v1/orders/{id}        returns any order, no auth             (IDOR / public exposure)
  GET  /v2/orders/{id}        any order to any logged-in user        (true per-user IDOR)
  POST /register /login      create/auth account, sets session cookie
  GET  /fetch?url=...         server-side fetch of any url            (blind SSRF)
  GET  /token                 leaks an API token in the body         (chain step 1)
  GET  /admin                 needs X-Auth: <token> (or ?token=)      (chain step 2/3)
  GET  /waf?bypass=1          403 unless bypass=1                     (WAF -> self-healing)
  GET  /buy?qty=&price=       total = qty*price, accepts negatives    (business-logic flaw)
  POST /redeem?code=...       single-use with a race window          (race condition)
  POST /import  (body)        'deserializes' body; fetches any url it finds (blind deser)
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import base64
import hashlib
import hmac
import json
import re
import threading
import time
import urllib.request
import uuid

ORDERS = {
    "1001": '{"id":"1001","owner":"A","email":"attackerA@example.com","total":12}',
    "1002": '{"id":"1002","owner":"B","email":"victimB@example.com","total":99}',
}
TOKEN = "SECRET-TOKEN-abc123"
JWT_BENCHMARK_SECRET = "benchmark-secret-only-for-loopback-fixture"
REDEEMED: set[str] = set()                 # intentionally no proper lock -> race window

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
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/jwt/vulnerable", "/jwt/protected"):
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            valid = _valid_benchmark_jwt(token, allow_none=u.path == "/jwt/vulnerable")
            return self._json('{"ok":true,"user":"benchmark"}' if valid
                              else '{"error":"unauthorized"}', 200 if valid else 401)
        if u.path in ("/sql/vulnerable", "/sql/protected"):
            value = q.get("q", [""])[0]
            if u.path == "/sql/vulnerable" and any(char in value for char in "'\""):
                return self._send(500, "SQLite3.OperationalError: SQL syntax error near quote", "text/plain")
            return self._json(json.dumps({"matches": [value]}))
        if u.path == "/":
            return self._send(200, HOME, "text/html")
        if u.path == "/account":
            return self._send(200, ACCOUNT, "text/html")
        # IDOR: returns any order regardless of who asks.
        if u.path.startswith("/v1/orders/"):
            oid = u.path.rsplit("/", 1)[-1]
            return self._json(ORDERS.get(oid, '{"error":"not found"}'), 200 if oid in ORDERS else 404)
        # TRUE per-user IDOR: needs a session, but hands any order to any user.
        if u.path.startswith("/v2/orders/"):
            if "session=" not in self.headers.get("Cookie", ""):
                return self._json('{"error":"login required"}', 401)
            oid = u.path.rsplit("/", 1)[-1]
            return self._json(ORDERS.get(oid, '{"error":"not found"}'), 200 if oid in ORDERS else 404)
        # Reflected XSS.
        if u.path == "/search":
            return self._send(200, f"<html><body>Results for: {q.get('q',[''])[0]}</body></html>", "text/html")
        # Blind SSRF.
        if u.path == "/fetch":
            tgt = q.get("url", [""])[0]
            if tgt:
                threading.Thread(target=self._ssrf, args=(tgt,), daemon=True).start()
            return self._json('{"status":"queued"}')
        # Chain step 1: leaks a token.
        if u.path == "/token":
            return self._json(f'{{"token":"{TOKEN}"}}')
        # Chain step 2/3: privileged area, token-gated.
        if u.path == "/admin":
            tok = self.headers.get("X-Auth", "") or q.get("token", [""])[0]
            if tok == TOKEN:
                return self._json('{"role":"admin","secret":"chain-complete"}')
            return self._json('{"error":"forbidden"}', 403)
        # WAF simulation -> self-healing loop.
        if u.path == "/waf":
            if q.get("bypass", [""])[0] == "1":
                return self._json('{"data":"secret-behind-waf"}')
            return self._json('{"error":"request blocked by WAF"}', 403)
        # Business-logic flaw: accepts negative quantities.
        if u.path == "/buy":
            try:
                qty = int(q.get("qty", ["1"])[0]); price = int(q.get("price", ["10"])[0])
            except ValueError:
                return self._json('{"error":"bad input"}', 400)
            return self._json(f'{{"qty":{qty},"price":{price},"total":{qty*price}}}')
        return self._send(404, "nope", "text/plain")

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if u.path in ("/csrf/vulnerable", "/csrf/protected"):
            token = self.headers.get("X-CSRF-Token", "")
            if u.path == "/csrf/protected" and token != "valid-selftest-token":
                return self._json('{"error":"invalid csrf token"}', 403)
            return self._json('{"changed":true}')
        if u.path in ("/register", "/login"):
            sid = uuid.uuid4().hex
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"session={sid}; Path=/")
            b = b'{"ok":true}'
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            return self.wfile.write(b)
        # Race condition: single-use code, but check-then-act with a window.
        if u.path == "/redeem":
            code = q.get("code", [""])[0]
            if code in REDEEMED:
                return self._json('{"status":"already used"}', 409)
            time.sleep(0.05)                       # the race window
            REDEEMED.add(code)
            return self._json('{"status":"redeemed","value":5}')
        # Blind deserialization sink: 'processes' the body; fetches any URL inside it.
        if u.path == "/import":
            m = re.search(r"https?://[^\s\"'<>]+", body)
            if m:
                threading.Thread(target=self._ssrf, args=(m.group(0),), daemon=True).start()
            return self._json('{"status":"processing"}')
        return self._send(404, "nope", "text/plain")

    def _ssrf(self, tgt):
        try:
            urllib.request.urlopen(tgt, timeout=3).read()
        except Exception:
            pass

    def _json(self, body, code=200):
        return self._send(code, body, "application/json")

    def _send(self, code, body, ctype):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _valid_benchmark_jwt(token: str, allow_none: bool) -> bool:
    try:
        header_part, payload_part, signature_part = token.split(".")
        decode = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        header = json.loads(decode(header_part))
        json.loads(decode(payload_part))
        if header.get("alg") == "none":
            return allow_none and not signature_part
        if header.get("alg") != "HS256":
            return False
        signing_input = f"{header_part}.{payload_part}".encode("ascii")
        expected = _b64url(hmac.new(JWT_BENCHMARK_SECRET.encode(), signing_input,
                                    hashlib.sha256).digest())
        return hmac.compare_digest(signature_part, expected)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return False


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8899), H).serve_forever()
