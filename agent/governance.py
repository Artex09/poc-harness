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

import sys


class PermissionManager:
    def __init__(self, autonomy_cfg, state):
        self.cfg = autonomy_cfg
        self.state = state

    def authorize(self, step: int, tool: str, args: dict) -> tuple[bool, str]:
        if self.cfg.auto_approve:
            return self._log(step, tool, args, True, "auto_approve")
        if tool not in self.cfg.require_approval_for:
            return self._log(step, tool, args, True, "not-sensitive")

        # Sensitive tool -> ask the operator.
        if not sys.stdin or not sys.stdin.isatty():
            return self._log(step, tool, args, False,
                             "sensitive tool needs approval but no interactive terminal")
        print(f"\n  [APPROVAL NEEDED] step {step}: {tool}({args})")
        ans = input("  Allow this action? [y/N] ").strip().lower()
        ok = ans in ("y", "yes")
        return self._log(step, tool, args, ok, "human:" + ("yes" if ok else "no"))

    def _log(self, step, tool, args, ok, reason):
        self.state.record_event(step, "authorize",
                                {"tool": tool, "args": args, "allowed": ok, "reason": reason})
        return ok, reason
