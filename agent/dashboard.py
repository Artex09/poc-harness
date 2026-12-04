"""
Live terminal dashboard for the agent loop (uses `rich`).

Subscribes to orchestrator events and renders the pipeline in real time:

    [ Plan ] -> [ ScopeCheck ] -> [ Act ] -> [ Verdict ]

plus a running table of steps, confirmed findings, and counts. This is the
README-GIF view. The `poch run` command uses this by default; pass `--no-tui`
to print plain lines instead.

Wiring:
    dash = Dashboard(cfg)
    with dash.live():
        Orchestrator(cfg, observer=dash.handle).run()
"""
from __future__ import annotations

from contextlib import contextmanager
import os
import time

try:
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.live import Live
    RICH_AVAILABLE = True
except Exception:
    RICH_AVAILABLE = False

STAGES = ["Plan", "ScopeCheck", "Act", "Verdict"]
_KIND_TO_STAGE = {"plan": "Plan", "scope": "ScopeCheck", "act": "Act", "verdict": "Verdict"}


class Dashboard:
    def __init__(self, cfg):
        self.cfg = cfg
        self.header = {"program": "?", "provider": cfg.llm.provider,
                       "model": cfg.llm.model, "goal": cfg.goal,
                       "max_steps": cfg.limits.max_steps}
        self.active = None
        self.steps: dict[int, dict] = {}
        self.counts = {}
        self.findings: list[dict] = []
        self.done = False
        self.summary = ""
        self._live = None
        self.started_at = None
        self.elapsed = 0.0
        self.current_step = 0

    # -- event intake ------------------------------------------------------ #
    def handle(self, ev: dict):
        k = ev.get("kind")
        if k == "start":
            self.started_at = time.monotonic()
            self.header.update({x: ev.get(x, self.header.get(x)) for x in
                                ("program", "provider", "model", "goal", "max_steps")})
        elif k in _KIND_TO_STAGE:
            self.active = _KIND_TO_STAGE[k]
            step = ev.get("step")
            if step is not None:
                self.current_step = max(self.current_step, int(step))
                s = self.steps.setdefault(step, {"action": "", "scope": "", "result": ""})
                if k == "plan":
                    s["action"] = ev.get("action", "")
                    s["thought"] = (ev.get("thought") or "")[:60]
                elif k == "scope":
                    s["scope"] = "allow" if ev.get("allowed") else "DENY"
                    if not ev.get("allowed"):
                        s["detail"] = (ev.get("reason") or "blocked")[:100]
                elif k == "verdict":
                    r = ev.get("result") or {}
                    if "confirmed" in r:
                        s["result"] = "CONFIRMED" if r.get("confirmed") else "clear"
                        s["detail"] = (r.get("url") or "")[:100]
                    elif r.get("ok"):
                        s["result"] = "ok"
                        if "pages_crawled" in r:
                            s["detail"] = f"{r['pages_crawled']} pages, {r.get('forms_found', 0)} forms"
                        elif "status" in r:
                            s["detail"] = f"HTTP {r['status']}"
                    else:
                        s["result"] = "err"
                        s["detail"] = (r.get("error") or "action failed")[:100]
                    self.counts = ev.get("counts", self.counts)
        elif k == "end":
            self.done = True
            if self.started_at is not None:
                self.elapsed = time.monotonic() - self.started_at
            self.summary = ev.get("summary", "")
            self.counts = ev.get("counts", self.counts)
            self.active = None
        self._refresh()

    # -- rendering --------------------------------------------------------- #
    def _pipeline(self) -> Text:
        t = Text()
        for i, stage in enumerate(STAGES):
            on = (stage == self.active)
            style = "bold black on green" if on else ("green" if self.done else "dim")
            t.append(f" {stage} ", style=style)
            if i < len(STAGES) - 1:
                t.append(" -> ", style="dim")
        return t

    def _steps_table(self) -> Table:
        tb = Table(expand=True, highlight=True, box=box.SIMPLE_HEAD)
        tb.add_column("#", width=4, justify="right")
        tb.add_column("action", ratio=2)
        tb.add_column("scope", width=7)
        tb.add_column("verdict", width=10)
        tb.add_column("note", ratio=3, style="dim")
        for step in sorted(self.steps)[-12:]:
            s = self.steps[step]
            scope_style = "red" if s.get("scope") == "DENY" else "green"
            res = s.get("result", "")
            res_style = {"CONFIRMED": "bold red", "clear": "green",
                         "ok": "cyan", "err": "yellow"}.get(res, "")
            note = s.get("detail") or s.get("thought", "")
            tb.add_row(str(step), s.get("action", ""),
                       Text(s.get("scope", ""), style=scope_style),
                       Text(res, style=res_style), note)
        return tb

    def _render(self):
        h = self.header
        head = Text.assemble(
            ("POCH", "bold cyan"),
            (f"   {h['program']}", "bold"),
            (f"   {h['provider']} / {h['model']}", "dim"),
        )
        goal = Text(f"goal: {h['goal']}", style="italic dim")
        c = self.counts or {}
        total_steps = max(1, int(h.get("max_steps") or 1))
        progress_steps = min(self.current_step, total_steps)
        progress_width = 22
        filled = round(progress_width * progress_steps / total_steps)
        elapsed = self.elapsed or (time.monotonic() - self.started_at if self.started_at else 0.0)
        progress = Text.assemble(
            (f"Step {progress_steps}/{total_steps}  ", "bold"),
            ("#" * filled, "cyan"),
            ("-" * (progress_width - filled), "dim"),
            (f"  {elapsed:.1f}s", "dim"),
        )
        stats = Table.grid(expand=True, padding=(0, 2))
        for _ in range(4):
            stats.add_column(justify="center", ratio=1)
        stat_values = [
            ("PAGES", c.get("pages", 0)),
            ("ENDPOINTS", c.get("endpoints", 0)),
            ("IDENTITIES", c.get("identities", 0)),
            ("CONFIRMED", c.get("confirmed_findings", 0)),
        ]
        stats.add_row(*(Text.assemble((str(value), "bold cyan"), (f"\n{label}", "dim"))
                        for label, value in stat_values))
        body = [head, goal, Text(""), progress, self._pipeline(), Text(""),
                self._steps_table(), Text(""), stats]
        if self.done:
            body.append(Text(f"\n{self.summary}", style="bold green"))
            body.append(Text(f"Report: {os.path.join(self.cfg.evidence_dir, 'report.md')}", style="dim"))
        return Panel(Group(*body), title="POCH / LIVE RUN",
                     border_style="green" if self.done else "cyan")

    def _refresh(self):
        if self._live:
            self._live.update(self._render())

    @contextmanager
    def live(self):
        if not RICH_AVAILABLE:
            yield
            return
        with Live(self._render(), refresh_per_second=8, screen=False) as live:
            self._live = live
            try:
                yield
            finally:
                self._refresh()
                self._live = None
