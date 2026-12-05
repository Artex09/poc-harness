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
import email.utils
import fnmatch
import json
import os
import re
import threading
import time
from urllib.parse import urlparse

import requests
import yaml
from lxml import html as lxml_html

REDACT_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "set-cookie"}

# Keys whose VALUES are secrets — scrubbed from logged bodies/URLs when enabled.
_SECRET_KEY = (r"pass(?:word|wd)?|pwd|token|secret|api[_-]?key|access[_-]?token|"
               r"refresh[_-]?token|auth|authorization|session|sid|otp|client[_-]?secret|"
               r"signature|private[_-]?key")
_KV_QUERY = re.compile(rf"(?i)\b({_SECRET_KEY})=([^&\s\"']+)")
_KV_JSON = re.compile(rf"(?i)(\"(?:{_SECRET_KEY})\"\s*:\s*)\"[^\"]*\"")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+")


def scrub_secrets(text: str) -> str:
    """Replace secret-looking values (passwords, tokens, JWTs) with <redacted>,
    leaving the rest of the body/URL intact so the evidence is still useful."""
    if not text:
        return text
    text = _KV_QUERY.sub(r"\1=<redacted>", text)
    text = _KV_JSON.sub(r'\1"<redacted>"', text)
    text = _JWT.sub("<redacted-jwt>", text)
    text = _BEARER.sub("Bearer <redacted>", text)
    return text


class EvidencePolicy:
    """Controls what the evidence logger keeps. Defaults are safe-but-useful:
    secrets scrubbed, bodies kept (so the PoC is reproducible), snippet capped."""
    def __init__(self, scrub_secrets: bool = True, log_bodies: bool = True,
                 max_snippet: int = 2000):
        self.scrub_secrets = scrub_secrets
        self.log_bodies = log_bodies
        self.max_snippet = max_snippet

    def body(self, text: str) -> str:
        if not self.log_bodies:
            return "<omitted>"
        text = (text or "")[: self.max_snippet]
        return scrub_secrets(text) if self.scrub_secrets else text

    def url(self, u: str) -> str:
        return scrub_secrets(u) if self.scrub_secrets else u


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
        self.out_paths = list(cfg.get("out_of_scope_paths") or [])   # fnmatch on URL path
        # Headers applied to EVERY request from every session on this target.
        # Programs often mandate a researcher-ID header (e.g. HackerOne's
        # X-HackerOne-Research); missing it can forfeit a bounty.
        self.request_headers = dict(cfg.get("request_headers") or {})
        rules = cfg.get("rules") or {}
        self.max_rps = float(rules.get("max_requests_per_second", 2))
        self.destructive_allowed = bool(rules.get("destructive_allowed", False))
        # Retries are bounded and GuardedSession applies them only to safe,
        # idempotent methods. Each attempt consumes the normal request budget.
        self.retry_attempts = 2
        self.retry_backoff_seconds = 0.25
        self.retry_max_backoff_seconds = 2.0
        self.retry_max_after_seconds = 3.0
        self.retry_status_codes = {429, 502, 503, 504}
        # Shared, per-TARGET budget/throttle across every GuardedSession using this guard.
        self.max_requests = int(rules.get("max_requests", 0))        # 0 = unlimited; set from config
        self._rlock = threading.Lock()
        self._last_req = 0.0
        self._count = 0
        self.evidence = EvidencePolicy()                             # overridden from config at run time
        if not self.in_scope:
            raise ScopeViolation("scope.yaml lists no in_scope_hosts — refusing to run.")

    def _host_match(self, host, hostport, patterns):
        return any(fnmatch.fnmatch(host, p) or fnmatch.fnmatch(hostport, p) for p in patterns)

    def check(self, url: str, method: str, enforce_method: bool = True) -> None:
        """Gate a URL against scope: host, host:port, and out-of-scope paths.

        enforce_method=True also blocks destructive verbs (DELETE/PUT/PATCH)
        unless deliberately enabled. Pass enforce_method=False when scope-gating
        traffic the app itself issues (browser subresources/XHR/redirects): there
        the question is only "is this host/path in scope", and aborting the app's
        own non-GET request would just break the page mid-load.
        """
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            raise ScopeViolation(f"Could not parse a host from URL: {url!r}")
        hostport = f"{host}:{parsed.port}" if parsed.port else host
        path = parsed.path or "/"

        if self._host_match(host, hostport, self.out_scope):
            raise ScopeViolation(f"BLOCKED: {hostport} is OUT-OF-SCOPE for {self.program}.")
        for pat in self.out_paths:
            if fnmatch.fnmatch(path, pat):
                raise ScopeViolation(
                    f"BLOCKED: path {path!r} matches out-of-scope pattern '{pat}'.")
        if not self._host_match(host, hostport, self.in_scope):
            raise ScopeViolation(
                f"BLOCKED: {hostport} is not in scope for {self.program}. "
                f"Add it to scope.yaml only if the program authorizes it.")
        if enforce_method and method.upper() in ("DELETE", "PUT", "PATCH") and not self.destructive_allowed:
            raise ScopeViolation(
                f"BLOCKED: {method} is destructive and destructive_allowed is false. "
                f"Prove the bug read-only, or enable it deliberately in scope.yaml.")

    def gate(self, n: int = 1, throttle: bool = True) -> None:
        """Shared rate-limit + request-budget across ALL sessions on this target.
        Call once per request (n=1) or reserve a burst (n>1, throttle=False)."""
        with self._rlock:
            if self.max_requests and self._count + n > self.max_requests:
                raise ScopeViolation(
                    f"BLOCKED: per-target request budget of {self.max_requests} reached "
                    f"({self._count} sent). Raise `max_requests` deliberately if needed.")
            self._count += n
            if throttle and self.max_rps:
                wait = (1.0 / self.max_rps) - (time.time() - self._last_req)
                if wait > 0:
                    time.sleep(wait)
                self._last_req = time.time()

    @property
    def requests_made(self) -> int:
        return self._count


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


def http_evidence_entry(policy, label, method, url, status,
                        req_headers=None, req_body=None,
                        resp_headers=None, resp_text="", resp_len=None) -> dict:
    """Build one evidence.jsonl record from raw HTTP parts, applying an
    EvidencePolicy (secret scrubbing, body caps, header redaction).

    Shared so requests made outside GuardedSession — e.g. the concurrent
    race-condition burst (httpx) — land in the same evidence log, redacted the
    same way, instead of leaving no trace of what was actually sent."""
    pol = policy or EvidencePolicy()
    return {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
        "label": label,
        "method": method,
        "url": pol.url(url),
        "req_headers": _redact(dict(req_headers or {})),
        "req_body": pol.body(_safe_body(req_body)),
        "status": status,
        "resp_headers": _redact(dict(resp_headers or {})),
        "resp_len": resp_len if resp_len is not None else len(resp_text or ""),
        "resp_snippet": pol.body(resp_text or ""),
    }


def write_evidence(evidence_dir: str, entry: dict) -> None:
    """Append one record to evidence.jsonl (the raw traffic log)."""
    os.makedirs(evidence_dir, exist_ok=True)
    with open(os.path.join(evidence_dir, "evidence.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


class GuardedSession:
    """A requests.Session that cannot leave scope and records everything it does."""

    def __init__(self, guard: ScopeGuard, evidence_dir: str, label: str = "session"):
        self.guard = guard
        self.evidence_dir = evidence_dir
        self.label = label
        self.s = requests.Session()
        # Program-mandated default headers (e.g. X-HackerOne-Research) on every request.
        self.s.headers.update(getattr(guard, "request_headers", {}) or {})
        self._last = 0.0
        os.makedirs(evidence_dir, exist_ok=True)

    def request(self, method: str, url: str, **kw) -> requests.Response:
        method = method.upper()
        kw.setdefault("timeout", 30)
        kw.setdefault("allow_redirects", False)
        retry_safe = method in {"GET", "HEAD", "OPTIONS"}
        attempts = max(0, int(getattr(self.guard, "retry_attempts", 0))) if retry_safe else 0
        retry_statuses = set(getattr(self.guard, "retry_status_codes", {429, 502, 503, 504}))

        for attempt in range(attempts + 1):
            self.guard.check(url, method)      # scope gate before every attempt
            self.guard.gate()                  # retries consume the shared budget
            try:
                resp = self.s.request(method, url, **kw)
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
                if attempt >= attempts:
                    raise
                time.sleep(self._retry_delay(attempt))
                continue

            self._log(resp)
            if resp.status_code not in retry_statuses or attempt >= attempts:
                return resp
            delay = self._retry_delay(attempt, resp)
            resp.close()
            time.sleep(delay)

        raise RuntimeError("request retry loop exited unexpectedly")

    def _retry_delay(self, attempt: int, response=None) -> float:
        base = max(0.0, float(getattr(self.guard, "retry_backoff_seconds", 0.25)))
        cap = max(0.0, float(getattr(self.guard, "retry_max_backoff_seconds", 2.0)))
        delay = min(base * (2 ** attempt), cap)
        if response is not None:
            retry_after = response.headers.get("Retry-After", "")
            max_after = max(0.0, float(getattr(self.guard, "retry_max_after_seconds", 3.0)))
            try:
                delay = min(max(0.0, float(retry_after)), max_after)
            except (TypeError, ValueError):
                try:
                    when = email.utils.parsedate_to_datetime(retry_after)
                    delay = min(max(0.0, when.timestamp() - time.time()), max_after)
                except (AttributeError, TypeError, ValueError, OverflowError):
                    pass
        return delay

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)

    def _log(self, resp: requests.Response) -> None:
        req = resp.request
        pol = getattr(self.guard, "evidence", None)
        entry = http_evidence_entry(
            pol, self.label, req.method, req.url, resp.status_code,
            req_headers=dict(req.headers), req_body=req.body,
            resp_headers=dict(resp.headers), resp_text=resp.text, resp_len=len(resp.content))
        write_evidence(self.evidence_dir, entry)


def summarize_response(text: str, content_type: str = "", max_chars: int = 3000) -> dict:
    """Return a bounded, secret-scrubbed representation suitable for an LLM.

    HTML is reduced to visible text plus a small form/link outline. JSON is
    compacted. The raw response remains available to local checks and the
    evidence policy, while agent observations avoid carrying large assets.
    """
    raw = text or ""
    lower_type = (content_type or "").lower()
    summary = raw
    if "json" in lower_type or raw.lstrip().startswith(("{", "[")):
        try:
            summary = json.dumps(json.loads(raw), ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            pass
    elif "html" in lower_type or re.search(r"(?is)<(?:html|body|form|div|main|p|h[1-6])\b", raw[:4096]):
        try:
            root = lxml_html.fromstring(raw)
            for node in root.xpath("//script|//style|//noscript|//svg|//canvas|//template|//iframe"):
                node.drop_tree()
            title = " ".join(root.xpath("//title//text()"))[:200]
            visible = " ".join(" ".join(root.itertext()).split())
            forms = []
            for form in root.xpath("//form")[:12]:
                fields = []
                for field in form.xpath(".//input|.//select|.//textarea|.//button")[:24]:
                    name = field.get("name") or field.get("id") or ""
                    if name:
                        fields.append({"name": name[:100], "type": field.get("type", field.tag)[:40]})
                forms.append({"method": (form.get("method") or "GET").upper(),
                              "action": (form.get("action") or "")[:300], "fields": fields})
            links = []
            for link in root.xpath("//a[@href]")[:12]:
                links.append({"text": " ".join(" ".join(link.itertext()).split())[:120],
                              "href": link.get("href", "")[:300]})
            summary = json.dumps({"title": title, "text": visible[:2400],
                                  "forms": forms, "links": links},
                                 ensure_ascii=False, separators=(",", ":"))
        except Exception:
            summary = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", raw)
            summary = re.sub(r"(?s)<[^>]+>", " ", summary)
            summary = " ".join(summary.split())

    summary = scrub_secrets(summary)
    return {"summary": summary[:max_chars], "truncated": len(summary) > max_chars,
            "original_length": len(raw)}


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
