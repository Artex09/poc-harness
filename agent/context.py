"""Bounded shared memory for role-based agent runs.

The memory keeps recent compact action results and a small durable-in-run list
of tool-confirmed findings. Raw responses, request bodies, credentials, and
complete model transcripts are deliberately not retained here.
"""
from __future__ import annotations

from collections import deque

from harness import scrub_secrets


class RunContext:
    def __init__(self, max_chars: int = 6000, recent_observations: int = 6,
                 max_findings: int = 12):
        self.max_chars = max(1000, min(16000, int(max_chars)))
        self.recent_observations = max(1, min(24, int(recent_observations)))
        self.max_findings = max(1, int(max_findings))
        self._recent = deque(maxlen=self.recent_observations)
        self._findings = deque(maxlen=self.max_findings)
        self._compacted: dict[str, dict] = {}
        self._workstreams: list[dict] = []
        self.action_count = 0
        self.confirmed_count = 0

    def set_workstreams(self, workstreams: list[dict]) -> None:
        clean = []
        for item in workstreams:
            clean.append({
                "id": scrub_secrets(str(item.get("id", "")))[:60],
                "focus": scrub_secrets(str(item.get("focus", "")))[:350],
                "priority": item.get("priority", 1),
            })
        self._workstreams = clean[:8]

    def add_observation(self, step: int, action: str, result: dict,
                        verification: dict | None = None) -> None:
        action = str(action)
        result = result if isinstance(result, dict) else {"result": str(result)}
        fields = []
        for key in ("status", "confirmed", "anomaly", "pages_crawled", "forms_found",
                    "endpoints_found", "finished"):
            if key in result:
                fields.append(f"{key}={str(result[key])[:100]}")
        for key in ("url", "error", "summary", "untrusted_output"):
            if result.get(key):
                limit = 420 if key == "untrusted_output" else 220
                fields.append(f"{key}={scrub_secrets(str(result[key]))[:limit]}")
        if verification and verification.get("assessment"):
            fields.append(f"verifier={str(verification['assessment'])[:40]}")
        compact = f"step {step} {action}: " + ("; ".join(fields) or "completed")
        observation = {
            "step": int(step),
            "action": scrub_secrets(str(action))[:80],
            "summary": compact[:800],
            "confirmed": action.startswith("check_") and result.get("confirmed") is True,
        }
        if len(self._recent) == self._recent.maxlen:
            self._roll_up(self._recent.popleft())
        self._recent.append(observation)
        self.action_count += 1
        if action.startswith("check_") and result.get("confirmed") is True:
            self.confirmed_count += 1
            finding = f"{action} confirmed at {scrub_secrets(str(result.get('url', 'unknown target')))[:250]}"
            self._findings.append(finding)

    def _roll_up(self, observation: dict) -> None:
        """Fold an aged-out observation into a bounded per-tool digest."""
        action = observation["action"]
        key = action if action in self._compacted or len(self._compacted) < 32 else "other tools"
        stats = self._compacted.setdefault(key, {
            "count": 0, "confirmed": 0, "last_step": 0,
            "last_summary": "", "errors": 0,
        })
        stats["count"] += 1
        stats["confirmed"] += int(observation["confirmed"])
        stats["last_step"] = observation["step"]
        stats["last_summary"] = observation["summary"][-280:]
        if " error=" in observation["summary"]:
            stats["errors"] += 1

    def render(self, max_chars: int | None = None) -> str:
        budget = min(self.max_chars, max(1000, int(max_chars or self.max_chars)))
        header = (f"Run totals: {self.action_count} actions, "
                  f"{self.confirmed_count} tool-confirmed findings.")
        lines = [header]
        available = max(0, budget - len(header) - 1)
        blocks = []
        if self._findings:
            blocks.append(("Confirmed findings (tool checks only):",
                           [f"- {finding}" for finding in reversed(self._findings)], 0.22))
        if self._compacted:
            entries = []
            for action, stats in sorted(
                    self._compacted.items(), key=lambda item: item[1]["last_step"], reverse=True):
                entries.append(
                    f"- {action}: {stats['count']} runs, {stats['confirmed']} confirmed, "
                    f"{stats['errors']} errors; "
                    f"last step {stats['last_step']} {stats['last_summary']}"
                )
            blocks.append(("Earlier actions (compacted by tool):", entries, 0.26))
        if self._workstreams:
            blocks.append(("Current investigation workstreams:", [
                f"- [{item['priority']}] {item['id']}: {item['focus']}"
                for item in self._workstreams
            ], 0.14))
        if self._recent:
            blocks.append(("Recent actions (newest first):", [
                f"- {item['summary']}" for item in reversed(self._recent)
            ], 0.38))

        for heading, entries, weight in blocks:
            section_budget = int(available * weight)
            heading_cost = len(heading) + 1
            if heading_cost > section_budget:
                continue
            lines.append(heading)
            used = heading_cost
            for entry in entries:
                cost = len(entry) + 1
                if used + cost <= section_budget:
                    lines.append(entry)
                    used += cost
        return scrub_secrets("\n".join(lines))
