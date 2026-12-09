"""
PoC validation harness for AUTHORIZED bug-bounty testing.

Design rule #1: every built-in HTTP request passes through the ScopeGuard,
which checks host/port/path, resolves and validates every address, and dials
the exact validated IP. Browser and MCP traffic have separate documented
limits because their network stacks run outside GuardedSession.

Design rule #2: default to non-destructive. DELETE/PUT/PATCH are blocked
unless you deliberately enable them in scope.yaml for a specific test.

Design rule #3: capture bounded, secret-scrubbed request/response evidence.
Response bodies are capped and hash-chained records make ordinary edits
detectable; hashes do not prove who created an artifact.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
from urllib.parse import urlparse

import requests
import yaml
from lxml import html as lxml_html

REDACT_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "set-cookie", "proxy-authorization"}

# Keys whose VALUES are secrets — scrubbed from logged bodies/URLs when enabled.
_SECRET_KEY = (r"pass(?:word|wd)?|pwd|token|secret|api[_-]?key|access[_-]?token|"
               r"refresh[_-]?token|auth|authorization|session|sid|otp|client[_-]?secret|"
               r"signature|private[_-]?key")
_KV_QUERY = re.compile(rf"(?i)\b({_SECRET_KEY})=([^&\s\"']+)")
_KV_JSON = re.compile(rf"(?i)(\"(?:{_SECRET_KEY})\"\s*:\s*)\"[^\"]*\"")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+")
_BASIC_AUTH = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}")
_PROVIDER_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"
)
_PEM_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_EMAIL_ADDR = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IP_LITERAL = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|"
    r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


def scrub_secrets(text: str) -> str:
    """Replace secret-looking values (passwords, tokens, JWTs, API keys) with <redacted>,
    leaving the rest of the body/URL intact so the evidence is still useful."""
    if not text:
        return text
    text = _PEM_KEY.sub("<redacted-private-key>", text)
    text = _KV_QUERY.sub(r"\1=<redacted>", text)
    text = _KV_JSON.sub(r'\1"<redacted>"', text)
    text = _JWT.sub("<redacted-jwt>", text)
    text = _BEARER.sub("Bearer <redacted>", text)
    text = _BASIC_AUTH.sub("Basic <redacted>", text)
    text = _PROVIDER_TOKEN.sub("<redacted-token>", text)
    return text


def redact_cloud_prompt(text: str, *, redact_pii: bool = False) -> str:
    """Locally scrub credentials and non-public IP literals before cloud LLM calls.

    This reduces sensitive disclosure, but is not complete anonymization: public
    target semantics or business context may still identify the system.
    """
    value = scrub_secrets(text or "")

    def redact_ip(match):
        candidate = match.group(0).strip("[]")
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            return match.group(0)
        effective = (address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address)
                     and address.ipv4_mapped else address)
        return "<private-ip>" if not effective.is_global else match.group(0)

    value = _IP_LITERAL.sub(redact_ip, value)
    value = re.sub(r"(?i)(?<![\w.-])localhost(?![\w.-])", "<local-host>", value)
    value = re.sub(r"(?i)(?<![\w.-])([a-z0-9-]+\.(?:local|internal|lan))(?![\w.-])",
                   "<local-host>", value)
    if redact_pii:
        value = _EMAIL_ADDR.sub("<redacted-email>", value)
    return value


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


def _scope_pattern(value: str) -> str:
    """Canonicalize IDNs/IP literals in an in-scope host or host:port pattern."""
    raw = str(value).strip().lower()
    wildcard = raw.startswith("*.")
    if wildcard:
        raw = raw[2:]
    port = ""
    bracketed = raw.startswith("[")
    if raw.startswith("[") and "]" in raw:
        closing = raw.index("]")
        host = raw[1:closing]
        suffix = raw[closing + 1:]
        port = suffix[1:] if suffix.startswith(":") else ""
    elif raw.count(":") > 1:
        host = raw
    elif ":" in raw and raw.rsplit(":", 1)[1].isdigit():
        host, port = raw.rsplit(":", 1)
    else:
        host = raw
    try:
        canonical = ipaddress.ip_address(host).compressed.lower()
    except ValueError:
        try:
            canonical = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            canonical = host.rstrip(".").lower()
    if ":" in canonical and (port or bracketed):
        canonical = f"[{canonical}]"
    if port:
        canonical += f":{port}"
    return ("*." if wildcard else "") + canonical


class ScopeGuard:
    def __init__(self, cfg: dict):
        self.program = cfg.get("program", "UNKNOWN PROGRAM")
        self.in_scope = [_scope_pattern(h) for h in (cfg.get("in_scope_hosts") or [])]
        self.out_scope = [_scope_pattern(h) for h in (cfg.get("out_of_scope_hosts") or [])]
        # Passive read-only browser subresource/SSO allowlist; never authorizes active checks.
        self.browser_allowed_assets = [
            _scope_pattern(h) for h in (cfg.get("browser_allowed_assets") or [])
        ]
        self.out_paths = list(cfg.get("out_of_scope_paths") or [])   # fnmatch on URL path
        # Headers applied to EVERY request from every session on this target.
        # Programs often mandate a researcher-ID header (e.g. HackerOne's
        # X-HackerOne-Research); missing it can forfeit a bounty.
        self.request_headers = dict(cfg.get("request_headers") or {})
        rules = cfg.get("rules") or {}
        self.max_rps = float(rules.get("max_requests_per_second", 2))
        self.read_only = bool(rules.get("read_only", False))
        self.destructive_allowed = bool(rules.get("destructive_allowed", False))
        # Private destinations are denied unless the program scope explicitly
        # describes an operator-owned local/private test environment.
        self.allow_private_addresses = bool(rules.get("allow_private_addresses", False))
        # Retries are bounded and GuardedSession applies them only to safe,
        # idempotent methods. Each attempt consumes the normal request budget.
        self.retry_attempts = 2
        self.retry_backoff_seconds = 0.25
        self.retry_max_backoff_seconds = 2.0
        self.retry_max_after_seconds = 3.0
        self.retry_status_codes = {429, 502, 503, 504}
        self.max_response_bytes = max(1024, min(
            50_000_000, int(rules.get("max_response_bytes", 5_000_000))))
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

    def _parse_url(self, url: str):
        try:
            parsed = urlparse(url)
            port = parsed.port
        except (TypeError, ValueError) as exc:
            raise ScopeViolation(f"BLOCKED: malformed target URL: {exc}") from exc
        if port == 0:
            raise ScopeViolation("BLOCKED: target URL port must be between 1 and 65535.")
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeViolation("BLOCKED: only http and https targets are permitted.")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("BLOCKED: target URLs must not contain embedded credentials.")
        raw_host = parsed.hostname
        if not raw_host or "%" in raw_host:
            raise ScopeViolation("BLOCKED: target URL has no valid host or uses an IPv6 zone ID.")
        try:
            address = ipaddress.ip_address(raw_host)
            host = address.compressed.lower()
        except ValueError:
            try:
                host = raw_host.rstrip(".").encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ScopeViolation("BLOCKED: target hostname is not valid IDNA.") from exc
            labels = host.split(".")
            if (len(host) > 253 or any(
                    not label or len(label) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                    for label in labels)):
                raise ScopeViolation("BLOCKED: target hostname contains invalid characters.")
        hostport = (f"[{host}]:{port}" if ":" in host and port
                    else f"[{host}]" if ":" in host
                    else f"{host}:{port}" if port else host)
        return parsed, host, hostport, port or (443 if parsed.scheme.lower() == "https" else 80)

    def _validate_address(self, address: str) -> str:
        ip = ipaddress.ip_address(address)
        effective = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
        if (effective.is_unspecified or effective.is_multicast or effective.is_link_local
                or effective.is_reserved):
            raise ScopeViolation(f"BLOCKED: target resolves to a non-routable address ({ip}).")
        if not effective.is_global:
            if not self.allow_private_addresses or not (effective.is_private or effective.is_loopback):
                raise ScopeViolation(
                    f"BLOCKED: target resolves to private/non-public address ({ip}); "
                    "private testing requires rules.allow_private_addresses: true.")
        return ip.compressed

    def resolve_host(self, host: str, port: int) -> list[str]:
        """Resolve and validate every address; return the exact IPs safe to dial."""
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            try:
                records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ScopeViolation(f"BLOCKED: could not resolve target hostname {host!r}.") from exc
            candidates = sorted({record[4][0] for record in records})
        else:
            candidates = [literal.compressed]
        if not candidates:
            raise ScopeViolation(f"BLOCKED: target hostname {host!r} resolved to no addresses.")
        # Reject mixed public/private answers as a whole. Never filter the private
        # result and silently continue with a public address.
        return [self._validate_address(item) for item in candidates]

    def resolve_url(self, url: str, method: str = "GET", enforce_method: bool = True,
                    allow_browser_assets: bool = False) -> list[str]:
        """Scope-check and resolve a URL immediately before network dispatch."""
        self.check(url, method, enforce_method=enforce_method,
                   allow_browser_assets=allow_browser_assets)
        _, host, _, port = self._parse_url(url)
        return self.resolve_host(host, port)

    def check(self, url: str, method: str, enforce_method: bool = True,
              allow_browser_assets: bool = False) -> None:
        """Gate a URL against scope: host, host:port, and out-of-scope paths.

        enforce_method=True also blocks destructive verbs (DELETE/PUT/PATCH)
        unless deliberately enabled, and blocks non-read-only verbs when
        rules.read_only is true. Pass enforce_method=False when scope-gating
        traffic the app itself issues (browser subresources/XHR/redirects).
        allow_browser_assets=True additionally permits GET/HEAD requests to hosts
        listed in browser_allowed_assets (only for browser page rendering/SSO).
        """
        parsed, host, hostport, _ = self._parse_url(url)
        path = parsed.path or "/"
        upper_method = method.upper()

        if self._host_match(host, hostport, self.out_scope):
            raise ScopeViolation(f"BLOCKED: {hostport} is OUT-OF-SCOPE for {self.program}.")
        for pat in self.out_paths:
            if fnmatch.fnmatch(path, pat):
                raise ScopeViolation(
                    f"BLOCKED: path {path!r} matches out-of-scope pattern '{pat}'.")
        in_target_scope = self._host_match(host, hostport, self.in_scope)
        in_browser_assets = (
            allow_browser_assets
            and not enforce_method
            and upper_method in ("GET", "HEAD")
            and self._host_match(host, hostport, self.browser_allowed_assets)
        )
        if not in_target_scope and not in_browser_assets:
            raise ScopeViolation(
                f"BLOCKED: {hostport} is not in scope for {self.program}. "
                f"Add it to scope.yaml only if the program authorizes it.")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            self._validate_address(literal.compressed)
        if enforce_method and self.read_only and upper_method not in ("GET", "HEAD", "OPTIONS"):
            raise ScopeViolation(
                f"BLOCKED: {upper_method} is not permitted in read_only mode "
                f"(only GET/HEAD/OPTIONS are allowed).")
        if enforce_method and upper_method in ("DELETE", "PUT", "PATCH") and not self.destructive_allowed:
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


def _pinned_pool_manager_class(guard):
    """Build urllib3 pools that dial the IP they just validated, retaining TLS SNI."""
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import NewConnectionError
    from urllib3.poolmanager import PoolManager, pool_classes_by_scheme as _pool_classes_by_scheme
    from urllib3.util.connection import create_connection

    class PinnedMixin:
        _scope_guard = guard

        def _new_conn(self):
            try:
                addresses = self._scope_guard.resolve_host(self.host, self.port)
            except Exception as exc:
                raise NewConnectionError(self, f"scope DNS validation failed: {exc}") from exc
            last_error = None
            for address in addresses:
                try:
                    # Connect to the IP literal returned by the validated lookup.
                    # HTTPSConnection.connect still uses self.host for SNI and cert checks.
                    return create_connection(
                        (address, self.port), timeout=self.timeout,
                        source_address=self.source_address,
                        socket_options=self.socket_options,
                    )
                except OSError as exc:
                    last_error = exc
            raise NewConnectionError(self, f"could not connect to validated target IPs: {last_error}")

    class PinnedHTTPConnection(PinnedMixin, HTTPConnection):
        pass

    class PinnedHTTPSConnection(PinnedMixin, HTTPSConnection):
        pass

    class PinnedHTTPPool(HTTPConnectionPool):
        ConnectionCls = PinnedHTTPConnection

    class PinnedHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = PinnedHTTPSConnection

    class PinnedPoolManager(PoolManager):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            # urllib3 assigns the module-level mapping on each instance, so a
            # subclass class attribute alone does not override its pool factory.
            self.pool_classes_by_scheme = {
                **_pool_classes_by_scheme,
                "http": PinnedHTTPPool,
                "https": PinnedHTTPSPool,
            }

    return PinnedPoolManager


class _PinnedHTTPAdapter(requests.adapters.HTTPAdapter):
    def __init__(self, guard):
        self._manager_class = _pinned_pool_manager_class(guard)
        super().__init__(max_retries=0)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = self._manager_class(
            num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        raise ScopeViolation("BLOCKED: proxy transport is disabled for scoped target requests.")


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
                        resp_headers=None, resp_text="", resp_len=None,
                        resp_sha256=None, resp_truncated=False) -> dict:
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
        "resp_sha256": resp_sha256 or hashlib.sha256(
            (resp_text or "").encode("utf-8", "replace")).hexdigest(),
        "resp_truncated": bool(resp_truncated),
        "resp_snippet": pol.body(resp_text or ""),
    }


_EVIDENCE_LOCKS: dict[str, threading.Lock] = {}
_EVIDENCE_LOCKS_GUARD = threading.Lock()


def _evidence_lock(path: str) -> threading.Lock:
    key = os.path.abspath(path)
    with _EVIDENCE_LOCKS_GUARD:
        return _EVIDENCE_LOCKS.setdefault(key, threading.Lock())


def write_evidence(evidence_dir: str, entry: dict) -> None:
    """Append a secret-scrubbed, hash-chained record to evidence.jsonl."""
    os.makedirs(evidence_dir, exist_ok=True)
    path = os.path.join(evidence_dir, "evidence.jsonl")
    with _evidence_lock(path):
        previous = ""
        if os.path.isfile(path) and os.path.getsize(path):
            last_line = ""
            with open(path, "r", encoding="utf-8") as existing:
                for line in existing:
                    if line.strip():
                        last_line = line
            if last_line:
                try:
                    previous = str(json.loads(last_line).get("evidence_sha256", ""))
                except (TypeError, ValueError) as exc:
                    raise ValueError("cannot append to malformed evidence.jsonl") from exc
        record = dict(entry)
        record["previous_evidence_sha256"] = previous or None
        canonical = json.dumps(record, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":"))
        record["evidence_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")


class GuardedSession:
    """A requests.Session that cannot leave scope and records everything it does."""

    def __init__(self, guard: ScopeGuard, evidence_dir: str, label: str = "session",
                 enforce_method: bool = True, allow_browser_assets: bool = False):
        self.guard = guard
        self.evidence_dir = evidence_dir
        self.label = label
        self._enforce_method = bool(enforce_method)
        self._allow_browser_assets = bool(allow_browser_assets)
        self.s = requests.Session()
        # Do not inherit HTTP_PROXY/HTTPS_PROXY or .netrc credentials; target traffic
        # must use the validated direct socket path below.
        self.s.trust_env = False
        self.s.mount("http://", _PinnedHTTPAdapter(guard))
        self.s.mount("https://", _PinnedHTTPAdapter(guard))
        # Program-mandated default headers (e.g. X-HackerOne-Research) on every request.
        self.s.headers.update(getattr(guard, "request_headers", {}) or {})
        self._last = 0.0
        os.makedirs(evidence_dir, exist_ok=True)

    def request(self, method: str, url: str, **kw) -> requests.Response:
        method = method.upper()
        kw.setdefault("timeout", 30)
        if kw.pop("allow_redirects", False):
            raise ScopeViolation(
                "BLOCKED: automatic redirects are disabled; inspect and scope-check each Location first.")
        if kw.get("proxies") or self.s.proxies:
            raise ScopeViolation("BLOCKED: proxy transport is disabled for scoped target requests.")
        kw.pop("proxies", None)
        kw["allow_redirects"] = False
        kw["stream"] = True  # bounded read below; callers cannot force an unbounded body
        retry_safe = method in {"GET", "HEAD", "OPTIONS"}
        attempts = max(0, int(getattr(self.guard, "retry_attempts", 0))) if retry_safe else 0
        retry_statuses = set(getattr(self.guard, "retry_status_codes", {429, 502, 503, 504}))

        for attempt in range(attempts + 1):
            self.guard.resolve_url(
                url, method,
                enforce_method=self._enforce_method,
                allow_browser_assets=self._allow_browser_assets,
            )  # scope + DNS gate before every attempt
            self.guard.gate()                  # retries consume the shared budget
            resp = None
            try:
                resp = self.s.request(method, url, **kw)
                self._consume_bounded(resp)
            except requests.exceptions.RequestException:
                if resp is not None:
                    resp.close()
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

    def _consume_bounded(self, resp: requests.Response) -> None:
        limit = int(getattr(self.guard, "max_response_bytes", 5_000_000))
        chunks = []
        captured = 0
        truncated = False
        for chunk in resp.iter_content(chunk_size=64 * 1024):
            if not chunk:
                continue
            remaining = limit - captured
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                captured += remaining
                truncated = True
                break
            chunks.append(chunk)
            captured += len(chunk)
        body = b"".join(chunks)
        resp._content = body
        resp._content_consumed = True
        resp._poc_body_truncated = truncated
        resp._poc_body_sha256 = hashlib.sha256(body).hexdigest()
        if truncated:
            # The unread response is closed instead of being allowed to consume
            # unbounded memory or bandwidth in this process.
            resp.close()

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
            resp_headers=dict(resp.headers), resp_text=resp.text,
            resp_len=(int(resp.headers["Content-Length"])
                      if resp.headers.get("Content-Length", "").isdigit()
                      else len(resp.content)),
            resp_sha256=getattr(resp, "_poc_body_sha256", None),
            resp_truncated=getattr(resp, "_poc_body_truncated", False))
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


class CheckOutcome:
    """Three-state result from a deterministic check oracle.

    The spec's verification model has exactly three terminal states:
      CONFIRMED  - the oracle produced positive evidence of the issue.
      DISPROVEN  - a negative control actively showed the issue is absent
                   (only differential checks with a working baseline can reach this).
      UNKNOWN    - insufficient evidence; the probe could not run, or the
                   result was ambiguous. This is NOT a safety claim.

    bool(outcome) is True only for CONFIRMED, so existing callers that treat the
    return value as "is it vulnerable?" keep working unchanged.
    """

    CONFIRMED = "CONFIRMED"
    DISPROVEN = "DISPROVEN"
    UNKNOWN = "UNKNOWN"
    _STATES = (CONFIRMED, DISPROVEN, UNKNOWN)

    __slots__ = ("state", "verdict")

    def __init__(self, state: str, verdict: dict | None = None):
        if state not in self._STATES:
            raise ValueError(f"invalid check state: {state!r}")
        self.state = state
        self.verdict = verdict or {}

    @property
    def confirmed(self) -> bool:
        return self.state == self.CONFIRMED

    @property
    def disproven(self) -> bool:
        return self.state == self.DISPROVEN

    @property
    def unknown(self) -> bool:
        return self.state == self.UNKNOWN

    def __bool__(self) -> bool:
        return self.state == self.CONFIRMED

    def __str__(self) -> str:
        return self.state

    def __repr__(self) -> str:
        return f"CheckOutcome({self.state})"


def finalize_verdict(evidence_dir: str, verdict: dict, state: str) -> "CheckOutcome":
    """Stamp a verdict with its terminal state, persist it, and return a CheckOutcome.

    Checks call this instead of setting `confirmed`/`disproven` by hand so the
    three-state model stays consistent between the verdict log and the tool result.
    """
    if state not in CheckOutcome._STATES:
        raise ValueError(f"invalid check state: {state!r}")
    verdict = dict(verdict)
    verdict["confirmed"] = state == CheckOutcome.CONFIRMED
    # Only a real negative control disproves; absence of evidence stays UNKNOWN.
    verdict["disproven"] = state == CheckOutcome.DISPROVEN
    record_verdict(evidence_dir, verdict)
    return CheckOutcome(state, verdict)


def record_verdict(evidence_dir: str, verdict: dict) -> None:
    """Append deterministic-oracle state and a hash for each check verdict."""
    verdict = dict(verdict)
    verdict.setdefault("ts", dt.datetime.now(dt.timezone.utc).isoformat())
    terminal = ("CONFIRMED" if verdict.get("confirmed") is True else
                "DISPROVEN" if verdict.get("disproven") is True else "UNKNOWN")
    verdict["terminal_state"] = terminal
    verdict["oracle"] = {
        "authority": "deterministic_check",
        "check": verdict.get("check", "unknown"),
        "state": terminal,
    }
    evidence_path = os.path.join(evidence_dir, "evidence.jsonl")
    with _evidence_lock(evidence_path):
        has_evidence = os.path.isfile(evidence_path) and os.path.getsize(evidence_path)
        last_line = ""
        if has_evidence:
            with open(evidence_path, "r", encoding="utf-8") as stream:
                for line in stream:
                    if line.strip():
                        last_line = line
        if last_line:
            try:
                verdict["oracle"]["last_evidence_sha256"] = json.loads(last_line).get("evidence_sha256")
            except (TypeError, ValueError):
                pass
    canonical = json.dumps(verdict, sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"))
    verdict["evidence_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    path = os.path.join(evidence_dir, "verdicts.json")
    with _evidence_lock(path):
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
