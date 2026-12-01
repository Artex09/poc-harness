"""
End-to-end OFFLINE proof that the whole agent loop works — no live target, no
API key, no model required. It:

  1. starts the deliberately-vulnerable mock on 127.0.0.1:8899 (in-process),
  2. runs the real Orchestrator with a ScriptedLLM (deterministic action plan),
  3. asserts the agent recon'd, created identities, CONFIRMED the IDOR + XSS,
     and wrote a report.

The ScriptedLLM stands in for the reasoning engine so this test proves the
*wiring* (scope guard -> recon -> identity -> checks -> evidence -> report)
independent of any model's quality. Swap in --provider ollama for a real run.
"""
import os
import shutil
import sys
import tempfile
import threading
from http.server import HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agent.config import Config
from agent.orchestrator import Orchestrator
import importlib.util

# load the mock target module by path
spec = importlib.util.spec_from_file_location("mock_target", os.path.join(HERE, "mock_target.py"))
mock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mock)

BASE = "http://127.0.0.1:8899"
# Write evidence to a writable temp dir, never into the (possibly read-only) install tree.
EV = os.path.join(os.environ.get("POCH_SELFTEST_EVIDENCE")
                  or os.path.join(tempfile.gettempdir(), "poch_selftest"), "agent_evidence")

SCRIPT = [
    {"thought": "map the attack surface first", "action": "recon_crawl",
     "args": {"start_url": BASE + "/", "max_pages": 10}},
    {"thought": "review what was found", "action": "list_surface", "args": {}},
    {"thought": "create attacker identity", "action": "create_identity", "args": {"label": "A"}},
    {"thought": "create victim identity", "action": "create_identity", "args": {"label": "B"}},
    {"thought": "test cross-account object access", "action": "check_idor",
     "args": {"url_template": BASE + "/v1/orders/{id}", "victim_object_id": "1002",
              "ownership_marker": "victimB@example.com", "attacker_label": "A", "victim_label": "B"}},
    {"thought": "test the search parameter for reflected XSS", "action": "check_reflected_xss",
     "args": {"url_template": BASE + "/search?q={payload}", "session_label": "anon"}},
    {"thought": "marker-free IDOR via response diffing on the authed endpoint", "action": "check_idor_semantic",
     "args": {"url": BASE + "/v2/orders/1002", "attacker_label": "A", "victim_label": "B"}},
    {"thought": "test for blind SSRF via out-of-band callback", "action": "check_blind_oast",
     "args": {"url_template": BASE + "/fetch?url={oast}", "wait": 8}},
    {"thought": "goal met; issues confirmed", "action": "finish",
     "args": {"summary": "Confirmed IDOR (/v1 public, /v2 per-user), reflected XSS, and blind SSRF."}},
]


def main():
    # --real [model]  -> drive the SAME safe mock with the real local Ollama brain
    real = "--real" in sys.argv
    real_model = None
    if real:
        i = sys.argv.index("--real")
        if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("-"):
            real_model = sys.argv[i + 1]

    if os.path.exists(EV):
        shutil.rmtree(EV)
    os.makedirs(EV, exist_ok=True)

    server = HTTPServer(("127.0.0.1", 8899), mock.H)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        cfg = Config()
        cfg.scope_path = os.path.join(HERE, "scope.yaml")
        cfg.evidence_dir = EV
        cfg.state_path = os.path.join(EV, "state.db")
        cfg.start_url = BASE + "/"
        cfg.goal = "Map the surface and safely confirm access-control and injection issues."
        cfg.llm.provider = "ollama" if real else "scripted"
        if real_model:
            cfg.llm.model = real_model
        cfg.limits.max_steps = 12 if real else 40
        cfg.autonomy.auto_approve = True

        profile = {
            "start_url": BASE + "/",
            "email_provider": "mock",
            "register_spec": {"url": BASE + "/register", "method": "POST",
                              "fields": {"email": "{email}", "password": "{password}"},
                              "success_status": [200]},
            "login_spec": {"url": BASE + "/login", "method": "POST",
                           "fields": {"email": "{email}", "password": "{password}"},
                           "success_status": [200]},
        }

        scripted = None if real else SCRIPT
        if "--tui" in sys.argv:
            from agent.dashboard import Dashboard, RICH_AVAILABLE
            if RICH_AVAILABLE:
                dash = Dashboard(cfg)
                with dash.live():
                    result = Orchestrator(cfg, target_profile=profile,
                                          scripted=scripted, observer=dash.handle).run()
            else:
                result = Orchestrator(cfg, target_profile=profile, scripted=scripted).run()
        else:
            result = Orchestrator(cfg, target_profile=profile, scripted=scripted).run()
    finally:
        server.shutdown()

    print("\n--- RESULT ---")
    print(result)

    counts = result["counts"]
    ok = (counts["confirmed_findings"] >= 2 and counts["pages"] >= 1
          and counts["identities"] >= 2 and os.path.exists(result["report"]))
    print("\nPASS" if ok else "\nFAIL", "— confirmed findings:", counts["confirmed_findings"],
          "| pages:", counts["pages"], "| identities:", counts["identities"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
