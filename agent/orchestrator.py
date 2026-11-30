"""
The Orchestrator — the agent's main loop.

    plan  (LLM picks the next tool)
      -> authorize (governance / human-in-the-loop)
      -> act  (run the tool, through the Scope Guard)
      -> observe (summarize the result)
      -> record (state + audit log)
    repeat until finish() or a budget is hit.

It is deliberately small: all capability lives in tools.py, all judgment in the
LLM, all safety in governance.py + harness.ScopeGuard. This file just turns the
crank and keeps the books.
"""
from __future__ import annotations

import json
import time

from harness import load_scope, GuardedSession
from .config import Config
from .state import State
from .llm import build_llm, extract_json
from .governance import PermissionManager
from .tools import build_toolbox, catalog_text, Context
from identity.accounts import AccountManager
from identity.tempmail import MailTmProvider, MockEmailProvider

SYSTEM_PROMPT = """You are an autonomous black-box web penetration-testing agent operating under
EXPLICIT written authorization for a bug-bounty program. You test ONLY the target in scope.

Absolute rules (the harness enforces scope and non-destructiveness; you still must respect them):
- Stay on the authorized target. Never try to reach third parties or out-of-scope hosts.
- Non-destructive only. Prove issues read-only, using test accounts you own.
- Evidence-based. A vulnerability counts only when a check CONFIRMS it; never claim otherwise.
- One action per step. Think, then choose exactly one tool.

You must respond with ONLY a single JSON object, no prose, in this exact shape:
{"thought": "<brief reasoning>", "action": "<tool name>", "args": {<tool args>}}

Choose "finish" when the goal is met, when every lead is exhausted, or when no safe action remains."""


def _user_prompt(cfg, guard, toolbox, state, last_obs, step, max_steps) -> str:
    return f"""GOAL: {cfg.goal}

AUTHORIZED PROGRAM: {guard.program}
IN-SCOPE HOSTS: {', '.join(guard.in_scope)}
START URL: {cfg.start_url or '(none set — recon_crawl needs a start_url)'}

AVAILABLE TOOLS:
{catalog_text(toolbox)}

CURRENT KNOWLEDGE (from memory):
{state.surface_summary()}

LAST OBSERVATION:
{json.dumps(last_obs, default=str)[:1500]}

STEP {step}/{max_steps}. A typical plan: recon_crawl -> list_surface -> create_identity (x2) ->
check_idor / check_access_control / check_reflected_xss on promising endpoints -> finish.
Respond with ONE JSON action."""


class Orchestrator:
    def __init__(self, config: Config, target_profile: dict | None = None, scripted=None):
        self.cfg = config
        self.guard = load_scope(config.scope_path)
        self.state = State(config.state_path)
        self.llm = build_llm(config.llm, scripted=scripted)
        self.toolbox = build_toolbox()
        self.perms = PermissionManager(config.autonomy, self.state)
        self.profile = target_profile or {}

        provider = (self.profile.get("email_provider") or "mock").lower()
        email = (MailTmProvider(config.services.tempmail_api) if provider == "mailtm"
                 else MockEmailProvider())
        self.accounts = AccountManager(self.guard, config.evidence_dir, self.state, email)
        self.ctx = Context(self.guard, self.state, config.evidence_dir,
                           self.accounts, self.profile, config)

    def run(self) -> dict:
        start = time.time()
        last_obs = {"note": "run starting; no actions taken yet"}
        parse_fails = 0
        self.state.record_event(0, "run_start",
                                {"program": self.guard.program, "goal": self.cfg.goal,
                                 "llm": self.llm.name, "model": self.cfg.llm.model})

        for step in range(1, self.cfg.limits.max_steps + 1):
            if time.time() - start > self.cfg.limits.wall_clock_seconds:
                last_obs = {"note": "wall-clock budget exhausted"}
                break

            user = _user_prompt(self.cfg, self.guard, self.toolbox, self.state,
                                last_obs, step, self.cfg.limits.max_steps)
            try:
                raw = self.llm.decide(SYSTEM_PROMPT, user)
                action = extract_json(raw)
            except Exception as e:
                parse_fails += 1
                last_obs = {"ok": False, "error": f"could not parse an action: {e}. "
                            f"Reply with ONLY a JSON object {{thought, action, args}}."}
                self.state.record_event(step, "parse_error", {"error": str(e), "raw": str(raw)[:400]})
                if parse_fails >= 4:
                    break
                continue
            parse_fails = 0

            name = action.get("action", "")
            args = action.get("args", {}) or {}
            thought = action.get("thought", "")
            self.state.record_event(step, "plan", {"thought": thought, "action": name, "args": args})
            print(f"  step {step}: {name}  — {thought[:80]}")

            if name not in self.toolbox:
                last_obs = {"ok": False, "error": f"unknown tool {name!r}. "
                            f"Valid: {', '.join(self.toolbox)}"}
                continue

            allowed, reason = self.perms.authorize(step, name, args)
            if not allowed:
                last_obs = {"ok": False, "error": f"action denied by governance: {reason}"}
                continue

            tool = self.toolbox[name]
            try:
                result = tool.handler(self.ctx, **args)
            except TypeError as e:
                last_obs = {"ok": False, "error": f"bad args for {name}: {e}. Expected: {list(tool.args)}"}
                self.state.record_event(step, "tool_error", {"tool": name, "error": str(e)})
                continue
            except Exception as e:
                last_obs = {"ok": False, "error": f"{name} failed: {e}"}
                self.state.record_event(step, "tool_error", {"tool": name, "error": str(e)})
                continue

            last_obs = result
            self.state.record_event(step, "observe", {"tool": name, "result": result})

            if name == "finish" or result.get("finished"):
                self.state.record_event(step, "run_end", {"summary": result.get("summary", "")})
                return self._finalize(step, result.get("summary", ""))

        return self._finalize(self.cfg.limits.max_steps, "stopped on budget/limit")

    def _finalize(self, steps, summary) -> dict:
        import report
        md = report.build(self.cfg.evidence_dir)
        import os
        rpath = os.path.join(self.cfg.evidence_dir, "report.md")
        with open(rpath, "w", encoding="utf-8") as f:
            f.write(md)
        counts = self.state.counts()
        self.state.close()
        return {"steps": steps, "summary": summary, "counts": counts, "report": rpath}
