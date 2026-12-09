"""
Command-line entry point for the agent.

  python -m agent.cli --help
  python -m agent.cli --start-url https://target/ --goal "map surface, test IDOR"
  python -m agent.cli --config agent.yaml
  python -m agent.cli --provider claude --model claude-opus-5 --yes

Scope always comes from scope.yaml (--scope to point elsewhere). The engine
cannot test anything the scope file does not authorize.
"""
from __future__ import annotations

import argparse
import json
import sys

from .config import Config
from .orchestrator import Orchestrator


def main(argv=None):
    ap = argparse.ArgumentParser(description="Autonomous black-box pentest agent (poc-harness).")
    ap.add_argument("--config", help="agent.yaml path (optional)")
    ap.add_argument("--scope", help="scope.yaml path (technical boundary; not legal authorization)")
    ap.add_argument("--start-url", help="where recon begins")
    ap.add_argument("--goal", help="natural-language objective for this run")
    ap.add_argument("--provider", help="ollama | claude | openai")
    ap.add_argument("--model", help="model id")
    ap.add_argument("--base-url", help="LLM base url (e.g. http://localhost:11434)")
    ap.add_argument("--evidence-dir", help="where evidence/report/state go")
    ap.add_argument("--max-steps", type=int, help="hard cap on agent iterations")
    ap.add_argument("--yes", action="store_true", help="auto-approve sensitive actions (full-auto)")
    ap.add_argument("--read-only", dest="read_only", action="store_true",
                    help="restrict HTTP to GET/HEAD/OPTIONS and block mutating tools")
    ap.add_argument("--dry-run", dest="dry_run", action="store_true",
                    help="plan and scope-check without executing active/state-changing tools")
    ap.add_argument("--tui", action="store_true", help="live rich dashboard of the agent loop")
    ap.add_argument("--profile", help="target profile JSON (register/login specs, start_url)")
    args = ap.parse_args(argv)

    cfg = Config.load(args.config)
    if args.scope:        cfg.scope_path = args.scope
    if args.start_url:    cfg.start_url = args.start_url
    if args.goal:         cfg.goal = args.goal
    if args.provider:     cfg.llm.provider = args.provider
    if args.model:        cfg.llm.model = args.model
    if args.base_url:     cfg.llm.base_url = args.base_url
    if args.evidence_dir: cfg.evidence_dir = args.evidence_dir; cfg.state_path = args.evidence_dir + "/state.db"
    if args.max_steps:    cfg.limits.max_steps = args.max_steps
    if args.yes:          cfg.autonomy.auto_approve = True
    if args.read_only:    cfg.autonomy.read_only = True
    if args.dry_run:      cfg.autonomy.dry_run = True

    profile = {}
    if args.profile:
        with open(args.profile, "r", encoding="utf-8") as f:
            profile = json.load(f)
    if cfg.start_url and "start_url" not in profile:
        profile["start_url"] = cfg.start_url

    print(f"== poc-harness agent ==")
    print(f"   program : {cfg.scope_path}")
    print(f"   brain   : {cfg.llm.provider} / {cfg.llm.model}")
    print(f"   goal    : {cfg.goal}")
    print(f"   autonomy: {'FULL-AUTO' if cfg.autonomy.auto_approve else 'human-in-the-loop'}")
    print()

    from .runner import execute
    result = execute(cfg, profile, tui=args.tui)
    print("\n== run complete ==")
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
