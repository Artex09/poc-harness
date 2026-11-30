"""
One place that actually runs the agent, so every front-end (the `poch` CLI, the
legacy `run_agent.py`, tests) shares identical behaviour.
"""
from __future__ import annotations

from .orchestrator import Orchestrator


def execute(cfg, profile: dict | None = None, tui: bool = False) -> dict:
    profile = dict(profile or {})
    if cfg.start_url and "start_url" not in profile:
        profile["start_url"] = cfg.start_url

    if tui:
        from .dashboard import Dashboard, RICH_AVAILABLE
        if RICH_AVAILABLE:
            dash = Dashboard(cfg)
            with dash.live():
                return Orchestrator(cfg, target_profile=profile, observer=dash.handle).run()
        print("(rich not installed — plain output; pip install rich)")
    return Orchestrator(cfg, target_profile=profile).run()
