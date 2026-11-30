"""
Out-of-Band (OAST) callback listener for BLIND vulnerabilities.

Some bugs produce no response you can see: Blind SSRF, Blind XSS, blind command
injection, XXE exfil. You prove them by making the target call back to a server
YOU control, and watching for the hit.

This is a tiny, dependency-free local listener. You mint a unique canary URL,
plant it in a parameter, and wait. A hit on that canary = the target reached out
= the injection fired. The canary token ties the hit to the exact injection point.

REACHABILITY — the honest caveat
--------------------------------
A remote target cannot reach http://127.0.0.1. For blind bugs on an EXTERNAL
target you need a publicly reachable address. Two supported ways:
  1. Tunnel localhost (ngrok/cloudflared) and set public_base to the public URL;
     hits still land here. For a LOCAL/loopback target, no tunnel is needed.
  2. Use an external collaborator (interact.sh, Burp Collaborator) and feed its
     URL in as public_base — this class still records any hit that reaches it.
The canary handed to the target always uses `base_url`; the listener always
records what actually arrives.
"""
from __future__ import annotations

import datetime as dt
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


class OASTListener:
    def __init__(self, bind_host: str = "127.0.0.1", port: int = 0,
                 public_base: str | None = None):
        self.bind_host = bind_host
        self.public_base = public_base.rstrip("/") if public_base else None
        self._hits: dict[str, list] = {}
        self._tokens: set[str] = set()
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer((bind_host, port), self._handler())
        self.port = self._server.server_address[1]
        self._thread: threading.Thread | None = None

    # -- lifecycle --------------------------------------------------------- #
    def start(self) -> "OASTListener":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()

    # -- canary tokens ----------------------------------------------------- #
    @property
    def base_url(self) -> str:
        return self.public_base or f"http://{self.bind_host}:{self.port}"

    def new_token(self, label: str = "") -> tuple[str, str]:
        """Return (token, canary_url). Plant the URL in the parameter under test."""
        token = secrets.token_hex(8)
        with self._lock:
            self._tokens.add(token)
            self._hits[token] = []
        tag = f"{token}{('-' + label) if label else ''}"
        return token, f"{self.base_url}/{tag}"

    # -- observation ------------------------------------------------------- #
    def hits(self, token: str) -> list:
        with self._lock:
            return list(self._hits.get(token, []))

    def wait(self, token: str, timeout: float = 20, interval: float = 0.5) -> list:
        import time
        deadline = time.time() + timeout
        while time.time() < deadline:
            h = self.hits(token)
            if h:
                return h
            time.sleep(interval)
        return self.hits(token)

    def _record(self, token, hit):
        with self._lock:
            self._hits.setdefault(token, []).append(hit)

    # -- request handler --------------------------------------------------- #
    def _handler(self):
        listener = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                raw = self.path + " " + " ".join(f"{k}:{v}" for k, v in self.headers.items())
                matched = [t for t in list(listener._tokens) if t in raw]
                hit = {
                    "ts": _now(), "method": self.command, "path": self.path,
                    "from": self.client_address[0],
                    "user_agent": self.headers.get("User-Agent", ""),
                    "host": self.headers.get("Host", ""),
                }
                for t in matched:
                    listener._record(t, hit)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = do_POST = do_PUT = do_HEAD = _any

        return H
