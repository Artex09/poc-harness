"""
Governance & Safety Controls.

The Scope Guard (in harness.py) enforces host/port/path, DNS pinning, and
HTTP-method restrictions at the network boundary. This layer adds decision
controls ABOVE the network:

  Risk classification read_only | auth | state_changing | destructive
  PermissionManager   which tools may run autonomously vs. need a human 'yes'
  Human-in-the-loop   an approval prompt explaining risk + potential impact
  Audit               every authorize() decision is written to the event log

Approval resolution order:
  read_only mode & mutating action     -> deny-safe (blocked)
  tool in never_auto_approve           -> always require interactive human 'yes'
  auto_approve or tool in allowlist    -> allow
  tool not in require_approval_for     -> allow
  sensitive tool                       -> ask the human (stdin). No TTY -> deny-safe.
"""
from __future__ import annotations

import json
import sys
from urllib.parse import urlsplit, urlunsplit

from harness import scrub_secrets


RISK_READ_ONLY = "read_only"
RISK_AUTH = "auth"
RISK_STATE_CHANGING = "state_changing"
RISK_DESTRUCTIVE = "destructive"

_DEFAULT_RISK_BY_TOOL = {
    "recon_crawl": RISK_READ_ONLY,
    "list_surface": RISK_READ_ONLY,
    "record_note": RISK_READ_ONLY,
    "finish": RISK_READ_ONLY,
    "check_idor": RISK_READ_ONLY,
    "check_idor_semantic": RISK_READ_ONLY,
    "check_access_control": RISK_READ_ONLY,
    "check_reflected_xss": RISK_READ_ONLY,
    "check_sqli": RISK_READ_ONLY,
    "check_jwt": RISK_READ_ONLY,
    "check_blind_oast": RISK_READ_ONLY,
    "verify_session": RISK_READ_ONLY,
    "create_identity": RISK_AUTH,
    "login_identity": RISK_AUTH,
    "browser_handoff": RISK_AUTH,
    "check_csrf": RISK_STATE_CHANGING,
    "check_business_logic": RISK_STATE_CHANGING,
    "check_race_condition": RISK_STATE_CHANGING,
    "check_deserialization": RISK_STATE_CHANGING,
    "run_attack_chain": RISK_STATE_CHANGING,
    "http_request": RISK_STATE_CHANGING,
}

_IMPACT_NOTES = {
    RISK_READ_ONLY: "Sends bounded read-only probe(s) (GET/HEAD) to inspect behavior without mutating target state.",
    RISK_AUTH: "May create or authenticate a test account/session on the target.",
    RISK_STATE_CHANGING: "May send state-changing requests (POST, concurrent burst, or custom payloads) to the target.",
    RISK_DESTRUCTIVE: "May send destructive HTTP methods (DELETE/PUT/PATCH) that modify or delete target data.",
}


def classify_action_risk(tool_name: str, args: dict | None = None, tool_obj=None) -> str:
    """Return the effective risk tier for a proposed tool call."""
    args = args or {}
    if tool_name == "http_request":
        method = str(args.get("method", "GET")).upper()
        if method in ("DELETE", "PUT", "PATCH"):
            return RISK_DESTRUCTIVE
        if method in ("GET", "HEAD", "OPTIONS"):
            return RISK_READ_ONLY
        return RISK_STATE_CHANGING
    if tool_name == "check_csrf":
        method = str(args.get("method", "POST")).upper()
        return RISK_READ_ONLY if method in ("GET", "HEAD") else RISK_STATE_CHANGING
    if tool_name == "check_blind_oast":
        method = str(args.get("method", "GET")).upper()
        return RISK_READ_ONLY if method in ("GET", "HEAD") else RISK_STATE_CHANGING
    if tool_name.startswith("mcp_"):
        return RISK_STATE_CHANGING
    if tool_obj is not None and getattr(tool_obj, "risk_level", None):
        return str(tool_obj.risk_level)
    return _DEFAULT_RISK_BY_TOOL.get(tool_name, RISK_STATE_CHANGING)


_HIDDEN_ARG_NAMES = {
    "actions", "authorization", "body", "cookie", "cookies", "data", "fields", "request_data",
    "headers", "json_body", "nodes", "params", "password", "payload",
    "register_spec", "request_body", "secret", "token",
}
_URL_ARG_NAMES = {"url", "url_template", "start_url", "target", "host"}


def _safe_url(value):
    """Redact secret query values and any userinfo before showing a target."""
    value = scrub_secrets(str(value))
    parsed = urlsplit(value)
    if parsed.netloc and "@" in parsed.netloc:
        parsed = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[1])
    return urlunsplit(parsed)


def _approval_view(value, key=""):
    """Keep approval prompts readable without echoing request credentials/bodies."""
    if key.lower() in _HIDDEN_ARG_NAMES:
        return "<hidden>"
    if key.lower() in _URL_ARG_NAMES:
        if isinstance(value, (list, tuple)):
            return [_safe_url(item) for item in value[:8]]
        return _safe_url(value)
    if isinstance(value, dict):
        return {k: _approval_view(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = [_approval_view(v) for v in value[:8]]
        if len(value) > 8:
            items.append(f"... {len(value) - 8} more")
        return items
    if isinstance(value, str) and len(value) > 180:
        return value[:177] + "..."
    return value


class PermissionManager:
    def __init__(self, autonomy_cfg, state, toolbox: dict | None = None):
        self.cfg = autonomy_cfg
        self.state = state
        self.toolbox = toolbox or {}

    def authorize(self, step: int, tool: str, args: dict) -> tuple[bool, str]:
        tool_obj = self.toolbox.get(tool)
        risk = classify_action_risk(tool, args, tool_obj)

        if getattr(self.cfg, "read_only", False) and risk in (
                RISK_AUTH, RISK_STATE_CHANGING, RISK_DESTRUCTIVE):
            return self._log(
                step, tool, args, False,
                f"read_only mode blocks {risk} action ({tool})", risk=risk)

        never = set(getattr(self.cfg, "never_auto_approve", []) or [])
        allow_list = set(getattr(self.cfg, "auto_approve_tools", []) or [])
        require_set = set(getattr(self.cfg, "require_approval_for", []) or [])

        if tool not in never:
            if getattr(self.cfg, "auto_approve", False):
                return self._log(step, tool, args, True, "auto_approve", risk=risk)
            if tool in allow_list:
                return self._log(step, tool, args, True, "auto_approve_tools", risk=risk)
            if tool not in require_set and not tool.startswith("mcp_") and risk == RISK_READ_ONLY:
                return self._log(step, tool, args, True, "not-sensitive", risk=risk)
            if tool not in require_set and not tool.startswith("mcp_") and risk == RISK_AUTH:
                return self._log(step, tool, args, True, "not-sensitive", risk=risk)

        # Sensitive / mutating / never_auto_approve tool -> ask the operator.
        if not sys.stdin or not sys.stdin.isatty():
            return self._log(step, tool, args, False,
                             f"sensitive tool ({risk}) needs approval but no interactive terminal",
                             risk=risk)
        print(f"\n  SENSITIVE ACTION [{risk.upper()}] - approval required")
        print(f"  Step {step}: {tool}")
        impact = _IMPACT_NOTES.get(risk, _IMPACT_NOTES[RISK_STATE_CHANGING])
        if tool == "check_race_condition":
            impact = (f"Fires a concurrent burst of up to {args.get('concurrency', 30)} "
                      f"{args.get('method', 'POST')} requests (skips polite throttle).")
        print(f"  Impact: {impact}")
        target = args.get("url") or args.get("url_template") or args.get("start_url")
        if target:
            print(f"  Target: {args.get('method', 'GET')} {_safe_url(target)}")
        details = _approval_view(args)
        print("  Details: " + json.dumps(details, default=str))
        print("  Review carefully; No is the default.")
        try:
            ans = input("  Continue? [y/N]: ").strip().lower()
        except EOFError:
            ans = ""
        ok = ans in ("y", "yes")
        return self._log(step, tool, args, ok, "human:" + ("yes" if ok else "no"), risk=risk)

    def _log(self, step, tool, args, ok, reason, risk: str = RISK_READ_ONLY):
        self.state.record_event(
            step, "authorize",
            {"tool": tool, "risk": risk, "args": args, "allowed": ok, "reason": reason})
        return ok, reason
