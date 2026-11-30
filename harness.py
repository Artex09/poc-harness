"""
PoC validation harness for AUTHORIZED bug-bounty testing.

Design rule #1 (non-negotiable): every outbound request passes through
ScopeGuard.check() first. If the host is not explicitly in scope for the
loaded program, the request is refused before it leaves this machine.
That single gate is what keeps a proof-of-concept from ever touching a
third party or an out-of-scope asset.

Design rule #2: default to non-destructive. DELETE/PUT/PATCH are blocked
unless you deliberately enable them in scope.yaml for a specific test.

Design rule #3: capture everything, leak nothing. Full request/response
pairs are logged as evidence, but your own Cookie/Authorization values are
redacted so you never paste a live session token into a report.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
import os
import time
from urllib.parse import urlparse

import requests
import yaml

REDACT_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "set-cookie"}


class ScopeViolation(Exception):
    """Raised when a request would leave authorized scope."""


def load_scope(path: str) -> "ScopeGuard":
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    return ScopeGuard(cfg)


class ScopeGuard:
    def __init__(self, cfg: dict):
        self.program = cfg.get("program", "UNKNOWN PROGRAM")
        self.in_scope = [h.lower() for h in (cfg.get("in_scope_hosts") or [])]
        self.out_scope = [h.lower() for h in (cfg.get("out_of_scope_hosts") or [])]
        rules = cfg.get("rules") or {}
        self.max_rps = float(rules.get("max_requests_per_second", 2))
        self.destructive_allowed = bool(rules.get("destructive_allowed", False))
        if not self.in_scope:
            raise ScopeViolation("scope.yaml lists no in_scope_hosts — refusing to run.")

    def check(self, url: str, method: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            raise ScopeViolation(f"Could not parse a host from URL: {url!r}")
        for pat in self.out_scope:
            if fnmatch.fnmatch(host, pat):
                raise ScopeViolation(
                    f"BLOCKED: {host} matches OUT-OF-SCOPE pattern '{pat}' for {self.program}."
                )
        if not any(fnmatch.fnmatch(host, pat) for pat in self.in_scope):
            raise ScopeViolation(
                f"BLOCKED: {host} is not in scope for {self.program}. "
                f"Add it to scope.yaml only if the program authorizes it."
            )
        if method.upper() in ("DELETE", "PUT", "PATCH") and not self.destructive_allowed:
            raise ScopeViolation(
                f"BLOCKED: {method} is destructive and destructive_allowed is false. "
                f"Prove the bug read-only, or enable it deliberately in scope.yaml."
            )


def _redact(headers: dict) -> dict:
    out = {}
    for k, v in headers.items():
        out[k] = "<redacted>" if k.lower() in REDACT_HEADERS else v
    return out


def _safe_body(body) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        try:
            body = body.decode("utf-8", "replace")
        except Exception:
            return "<binary body>"
    return body[:2000]


class GuardedSession:
    """A requests.Session that cannot leave scope and records everything it does."""

    def __init__(self, guard: ScopeGuard, evidence_dir: str, label: str = "session"):
        self.guard = guard
        self.evidence_dir = evidence_dir
        self.label = label
        self.s = requests.Session()
        self._last = 0.0
        os.makedirs(evidence_dir, exist_ok=True)

    def _throttle(self) -> None:
        gap = 1.0 / self.guard.max_rps
        wait = gap - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()

    def request(self, method: str, url: str, **kw) -> requests.Response:
        self.guard.check(url, method)          # scope gate FIRST
        self._throttle()
        kw.setdefault("timeout", 30)
        kw.setdefault("allow_redirects", False)
        resp = self.s.request(method, url, **kw)
        self._log(resp)
        return resp

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)

    def _log(self, resp: requests.Response) -> None:
        req = resp.request
        entry = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "label": self.label,
            "method": req.method,
            "url": req.url,
            "req_headers": _redact(dict(req.headers)),
            "req_body": _safe_body(req.body),
            "status": resp.status_code,
            "resp_headers": _redact(dict(resp.headers)),
            "resp_len": len(resp.content),
            "resp_snippet": resp.text[:2000],
        }
        with open(os.path.join(self.evidence_dir, "evidence.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


def record_verdict(evidence_dir: str, verdict: dict) -> None:
    """Append a check's structured verdict for the report generator."""
    verdict = dict(verdict)
    verdict.setdefault("ts", dt.datetime.now(dt.timezone.utc).isoformat())
    path = os.path.join(evidence_dir, "verdicts.json")
    data = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    data.append(verdict)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


if __name__ == "__main__":
    # Self-test of the scope gate — no network, just proves the guard works.
    g = load_scope(os.path.join(os.path.dirname(__file__), "scope.yaml"))
    print(f"Loaded program: {g.program}")
    for url, method in [
        ("https://api.ibotta.com/v1/users/1", "GET"),
        ("https://blog.ibotta.com/", "GET"),
        ("https://example.com/", "GET"),
        ("https://api.ibotta.com/v1/users/1", "DELETE"),
    ]:
        try:
            g.check(url, method)
            print(f"  ALLOW  {method} {url}")
        except ScopeViolation as e:
            print(f"  DENY   {method} {url}\n         -> {e}")
