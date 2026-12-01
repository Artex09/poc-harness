"""
Offline proof for the Phase-3 capabilities — no live target, no API key, no browser.

Covers:
  1. Self-healing loop        (agent/healing.py): a WAF 403 is auto-corrected to 200.
  2. Multi-step attack chain  (agent/planner.py + chain.py): leak token -> use it to
                              reach /admin, passing the captured value forward.
  3. Business-logic flaw      (checks/business_logic.py): negative quantity accepted.
  4. Race condition           (checks/race_condition.py): single-use code redeemed
                              many times via a concurrent burst.
  5. Blind deserialization    (checks/deserialization.py + payloads): OAST callback.
  6. Browser stealth          (recon/browser.py): automation indicators masked.
  7. Plan graph               (agent/planner.py): cycle detection.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from harness import load_scope, GuardedSession
from agent.config import Config
from agent.orchestrator import Orchestrator
from agent.llm import ScriptedLLM
from agent.healing import request_with_healing
from agent.planner import PlanGraph
from agent.chain import run_chain, Blackboard
from recon import browser

spec = importlib.util.spec_from_file_location("mock_target", os.path.join(HERE, "mock_target.py"))
mock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock)

BASE = "http://127.0.0.1:8899"
EV = os.path.join(os.environ.get("POCH_SELFTEST_EVIDENCE")
                  or os.path.join(tempfile.gettempdir(), "poch_selftest"), "advanced_evidence")
results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


def main():
    if os.path.exists(EV):
        shutil.rmtree(EV)
    os.makedirs(EV, exist_ok=True)
    guard = load_scope(os.path.join(HERE, "scope.yaml"))

    server = ThreadingHTTPServer(("127.0.0.1", 8899), mock.H)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    cfg = Config()
    cfg.scope_path = os.path.join(HERE, "scope.yaml")
    cfg.evidence_dir = EV
    cfg.state_path = os.path.join(EV, "state.db")
    cfg.llm.provider = "scripted"
    cfg.autonomy.auto_approve = True
    orch = Orchestrator(cfg, scripted=[])

    try:
        # 1. SELF-HEALING -------------------------------------------------- #
        print("1) Self-healing loop (WAF 403 -> repair -> 200)")
        heal_llm = ScriptedLLM([{"thought": "WAF blocked; add bypass param", "params": {"bypass": "1"}}])
        hs = GuardedSession(guard, EV, label="heal")
        resp, attempts = request_with_healing(hs, heal_llm, "GET", BASE + "/waf", max_retries=3)
        check("WAF 403 self-healed to 200", resp.status_code == 200 and len(attempts) >= 2)

        # 2. MULTI-STEP CHAIN ---------------------------------------------- #
        print("2) Multi-step attack chain (leak token -> reach admin)")
        graph = PlanGraph.from_dicts([
            {"id": "leak", "tool": "http_request", "description": "exfiltrate a token",
             "args": {"url": BASE + "/token", "method": "GET"}, "capture": {"tok": "json.token"}},
            {"id": "use", "tool": "http_request", "description": "use token on admin area",
             "args": {"url": BASE + "/admin", "method": "GET", "headers": {"X-Auth": "${tok}"}},
             "capture": {"role": "json.role"}, "depends_on": ["leak"]},
        ])
        summary = run_chain(graph, orch.toolbox, orch.ctx, Blackboard())
        check("chain leaked the token", summary["vars"].get("tok") == "SECRET-TOKEN-abc123")
        check("chain used token to reach admin", summary["vars"].get("role") == "admin")

        # 3. BUSINESS LOGIC ------------------------------------------------ #
        print("3) Business-logic flaw (negative quantity)")
        r = orch.toolbox["check_business_logic"].handler(
            orch.ctx, url_template=BASE + "/buy?qty={value}&price=10",
            good_value=1, bad_value=-5, numeric_field="total", label="negative-quantity")
        check("negative quantity accepted (negative total)", r["confirmed"])

        # 4. RACE CONDITION ------------------------------------------------ #
        print("4) Race condition (single-use code redeemed many times)")
        r = orch.toolbox["check_race_condition"].handler(
            orch.ctx, url=BASE + "/redeem?code=ONCE", method="POST",
            concurrency=30, success_marker="redeemed", expected_max=1)
        check("race: single-use action exercised >1x", r["confirmed"])

        # the burst must leave a trace: recorded as evidence AND counted in the budget
        ev_path = os.path.join(EV, "evidence.jsonl")
        ev = [json.loads(l) for l in open(ev_path, encoding="utf-8")] if os.path.exists(ev_path) else []
        race_ev = [e for e in ev if str(e.get("label", "")).startswith("race")]
        check("race requests recorded as evidence", len(race_ev) >= 10)
        check("race requests counted against the shared budget",
              orch.guard.requests_made >= len(race_ev))

        # 5. BLIND DESERIALIZATION ----------------------------------------- #
        print("5) Blind deserialization (OAST callback)")
        r = orch.toolbox["check_deserialization"].handler(
            orch.ctx, url=BASE + "/import", method="POST", wait=6)
        check("serialized payload triggered out-of-band callback", r["confirmed"])

        # 6. BROWSER STEALTH ----------------------------------------------- #
        print("6) Browser stealth")
        js = browser.stealth_script()
        check("masks navigator.webdriver", "webdriver" in js and "defineProperty" in js)
        check("spoofs WebGL vendor", "getParameter" in js)
        check("browser module import-safe without Playwright", hasattr(browser, "PLAYWRIGHT_AVAILABLE"))

        # 7. PLAN GRAPH VALIDATION ----------------------------------------- #
        print("7) Plan graph")
        try:
            PlanGraph.from_dicts([{"id": "a", "tool": "x", "depends_on": ["b"]},
                                  {"id": "b", "tool": "y", "depends_on": ["a"]}]).topo_order()
            cyclic = False
        except ValueError:
            cyclic = True
        check("cycle detection works", cyclic)
    finally:
        if orch._oast:
            orch._oast.stop()
        server.shutdown()

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{'ALL PASS' if passed == len(results) else 'SOME FAILED'} — {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
