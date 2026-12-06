"""
Governance & Safety Controls.

The Scope Guard (in harness.py) already makes it physically impossible to send
a request off-target or to run a destructive method. This layer adds the
*decision* controls from the spec that sit ABOVE the network:

  PermissionManager  which tools may run autonomously vs. need a human 'yes'
  Human-in-the-loop  an approval prompt for sensitive actions
  Audit              every authorize() decision is written to the event log

Approval resolution order:
  auto_approve == True            -> allow everything (offline tests / full-auto)
  tool not in require_approval_for -> allow
  tool in require_approval_for     -> ask the human (stdin). No TTY -> deny-safe.
"""
from __future__ import annotations

import json
import sys
from urllib.parse import urlsplit, urlunsplit

from harness import scrub_secrets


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
    def __init__(self, autonomy_cfg, state):
        self.cfg = autonomy_cfg
        self.state = state

    def authorize(self, step: int, tool: str, args: dict) -> tuple[bool, str]:
        if self.cfg.auto_approve:
            return self._log(step, tool, args, True, "auto_approve")
        if tool not in self.cfg.require_approval_for and not tool.startswith("mcp_"):
            return self._log(step, tool, args, True, "not-sensitive")

        # Sensitive tool -> ask the operator.
        if not sys.stdin or not sys.stdin.isatty():
            return self._log(step, tool, args, False,
                             "sensitive tool needs approval but no interactive terminal")
        print(f"\n  SENSITIVE ACTION - approval required")
        print(f"  Step {step}: {tool}")
        target = args.get("url") or args.get("url_template") or args.get("start_url")
        if target:
            print(f"  Target: {args.get('method', 'GET')} {_safe_url(target)}")
        details = _approval_view(args)
        print("  Details: " + json.dumps(details, default=str))
        print("  This can send requests to the configured target. Review the action; No is the default.")
        try:
            ans = input("  Continue? [y/N]: ").strip().lower()
        except EOFError:
            ans = ""
        ok = ans in ("y", "yes")
        return self._log(step, tool, args, ok, "human:" + ("yes" if ok else "no"))

    def _log(self, step, tool, args, ok, reason):
        self.state.record_event(step, "authorize",
                                {"tool": tool, "args": args, "allowed": ok, "reason": reason})
        return ok, reason
