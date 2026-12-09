"""Structured failure classification, loop prevention, and autonomous recovery.

Deterministic recovery sits alongside the LLM orchestrator:
  1. Classify every tool/argument/auth/network failure.
  2. Prevent infinite retry cycles via bounded per-(tool, target) counters.
  3. Attempt safe deterministic remediation when available (e.g. re-auth of
     an expired test session using a stored login_spec).
  4. Provide explicit, actionable next-step suggestions for the LLM when a
     prerequisite is missing or an alternative check should be tried.
"""
from __future__ import annotations

from urllib.parse import urlsplit


class FailureKind:
    PARSE_ERROR = "parse_error"
    UNKNOWN_TOOL = "unknown_tool"
    INVALID_ARGS = "invalid_args"
    MISSING_PREREQUISITE = "missing_prerequisite"
    AUTH_REQUIRED = "auth_required"
    SESSION_EXPIRED = "session_expired"
    RATE_LIMITED = "rate_limited"
    SCOPE_BLOCKED = "scope_blocked"
    TRANSIENT_NETWORK = "transient_network"
    PERMANENT_ERROR = "permanent_error"


def _target_key(args: dict | None) -> str:
    if not isinstance(args, dict):
        return ""
    for key in ("url", "probe_url", "url_template", "start_url", "target"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            parts = urlsplit(val.strip())
            return f"{parts.netloc}{parts.path}" or val.strip()[:120]
    return str(args.get("label") or "")[:80]


def classify_failure(tool_name: str, error_text: str, result: dict | None = None) -> str:
    msg = (error_text or "").lower()
    status = (result or {}).get("status")
    if "could not parse" in msg or "json object" in msg:
        return FailureKind.PARSE_ERROR
    if "unknown tool" in msg:
        return FailureKind.UNKNOWN_TOOL
    if any(tok in msg for tok in (
        "no jwt found", "need identities", "no register_spec", "no login_spec",
        "no start_url", "missing prerequisite", "no discovered",
    )):
        return FailureKind.MISSING_PREREQUISITE
    if "session-expired" in msg or "session expired" in msg:
        return FailureKind.SESSION_EXPIRED
    if status == 401 or any(tok in msg for tok in ("unauthorized", "login required", "auth required")):
        return FailureKind.AUTH_REQUIRED
    if status == 429 or "rate limit" in msg or "too many requests" in msg:
        return FailureKind.RATE_LIMITED
    if "blocked:" in msg or "scope" in msg or "denied by governance" in msg or "read_only mode" in msg:
        return FailureKind.SCOPE_BLOCKED
    if any(tok in msg for tok in ("bad args", "unexpected keyword", "required", "must be", "invalid")):
        return FailureKind.INVALID_ARGS
    if status in (502, 503, 504) or any(tok in msg for tok in ("timeout", "timed out", "connection")):
        return FailureKind.TRANSIENT_NETWORK
    return FailureKind.PERMANENT_ERROR


class RecoveryController:
    """Tracks failures, prevents loops, and recommends/executes safe recovery."""

    def __init__(self, max_failures_per_key: int = 3):
        self.max_failures_per_key = max(1, int(max_failures_per_key))
        self._counts: dict[tuple[str, str, str], int] = {}
        self._blocked: dict[tuple[str, str], str] = {}
        self._recent_had_failure: bool = False
        self.recovery_attempts: int = 0
        self.recovery_successes: int = 0

    def is_blocked(self, tool_name: str, args: dict | None) -> tuple[bool, str]:
        key = (tool_name, _target_key(args))
        reason = self._blocked.get(key)
        if reason:
            return True, reason
        return False, ""

    def record_success(self, tool_name: str, args: dict | None) -> None:
        tkey = _target_key(args)
        for k in list(self._counts):
            if k[0] == tool_name and k[1] == tkey:
                del self._counts[k]
        if self._recent_had_failure:
            self.recovery_successes += 1
            self._recent_had_failure = False

    def record_failure(self, step: int, tool_name: str, args: dict | None,
                       error_text: str, result: dict | None = None,
                       ctx=None) -> dict:
        args = args or {}
        kind = classify_failure(tool_name, error_text, result)
        tkey = _target_key(args)
        ckey = (tool_name, tkey, kind)
        count = self._counts.get(ckey, 0) + 1
        self._counts[ckey] = count
        self.recovery_attempts += 1
        self._recent_had_failure = True

        blocked = count >= self.max_failures_per_key
        if blocked:
            self._blocked[(tool_name, tkey)] = (
                f"{tool_name} failed {count} times on {tkey or 'target'} ({kind}); choose a different tool or target."
            )

        reauth_result = None
        suggestion = self._suggest(tool_name, kind, args, error_text, ctx)
        retry_safe = (
            not blocked
            and kind in {
                FailureKind.PARSE_ERROR,
                FailureKind.INVALID_ARGS,
                FailureKind.MISSING_PREREQUISITE,
                FailureKind.AUTH_REQUIRED,
                FailureKind.SESSION_EXPIRED,
                FailureKind.RATE_LIMITED,
                FailureKind.TRANSIENT_NETWORK,
            }
        )

        # Safe deterministic re-auth when an existing test session expired.
        if kind in {FailureKind.AUTH_REQUIRED, FailureKind.SESSION_EXPIRED} and ctx is not None:
            label = str(args.get("session_label") or args.get("attacker_label") or "")
            accounts = getattr(ctx, "accounts", None)
            if label and accounts is not None:
                ident = accounts.get(label)
                if ident and getattr(ident, "login_spec", None):
                    reauth_result = accounts.reauthenticate(label)
                    if reauth_result.get("ok"):
                        suggestion = (
                            f"Re-authenticated session '{label}'. Retry {tool_name} once if safe."
                        )

        return {
            "step": step,
            "kind": kind,
            "attempts": count,
            "blocked": blocked,
            "retry_safe": retry_safe,
            "reauthenticated": reauth_result,
            "suggestion": suggestion,
        }

    def _suggest(self, tool_name: str, kind: str, args: dict, error_text: str, ctx) -> str:
        if kind == FailureKind.MISSING_PREREQUISITE:
            msg = error_text.lower()
            if "jwt" in msg:
                return (
                    "No session holds a JWT yet. Run recon_crawl or authenticate via "
                    "login_identity / create_identity / http_request first, or test non-JWT "
                    "endpoints (check_sqli, check_csrf, check_reflected_xss, check_idor)."
                )
            if "identit" in msg:
                return "Create test identities (e.g. create_identity label='A' and 'B') before running cross-account checks."
            if "start_url" in msg:
                return "Provide start_url explicitly to recon_crawl."
            return "Satisfy missing prerequisite first or select a check that fits the current surface."
        if kind == FailureKind.AUTH_REQUIRED or kind == FailureKind.SESSION_EXPIRED:
            return "Endpoint requires authentication. Run login_identity / create_identity / browser_handoff first."
        if kind == FailureKind.INVALID_ARGS:
            return f"Fix arguments for {tool_name} using the exact schema names in AVAILABLE TOOLS."
        if kind == FailureKind.SCOPE_BLOCKED:
            return "Action blocked by ScopeGuard or Governance policy. Do not retry this host/method; pick an allowed in-scope target."
        if kind == FailureKind.RATE_LIMITED:
            return "Rate limit or budget constraint encountered. Reduce frequency or move to higher-value checks."
        if kind == FailureKind.TRANSIENT_NETWORK:
            return "Transient network error; retry once or move to another endpoint."
        return "Choose an alternative check or target endpoint from the discovered surface."

    def stats(self) -> dict:
        rate = (round(self.recovery_successes / self.recovery_attempts, 4)
                if self.recovery_attempts else None)
        return {
            "recovery_attempts": self.recovery_attempts,
            "recovery_successes": self.recovery_successes,
            "recovery_success_rate": rate,
            "blocked_pairs": len(self._blocked),
        }
