"""Consistent, human-readable summaries for completed agent runs."""
from __future__ import annotations

import os
import sqlite3


_FINDING_LABELS = {
    "check_idor": "IDOR / cross-account access",
    "check_idor_semantic": "Semantic IDOR",
    "check_reflected_xss": "Reflected XSS",
    "check_blind_oast": "Blind SSRF / XSS (OAST)",
    "check_access_control": "Broken access control",
    "check_business_logic": "Business logic",
    "check_race_condition": "Race condition",
    "check_deserialization": "Unsafe deserialization",
}


def finding_cursor(state_path: str | None) -> int:
    """Return the last finding row id before a run starts."""
    if not state_path or not os.path.isfile(state_path):
        return 0
    try:
        db = sqlite3.connect(state_path)
        try:
            row = db.execute("SELECT COALESCE(MAX(id), 0) FROM findings").fetchone()
            return int(row[0])
        finally:
            db.close()
    except sqlite3.Error:
        return 0


def _read_findings(state_path: str | None, after_id: int | None = None) -> list[dict]:
    if not state_path or not os.path.isfile(state_path):
        return []
    try:
        db = sqlite3.connect(state_path)
        try:
            if after_id is None:
                rows = db.execute(
                    "SELECT check_name, confirmed, severity FROM findings ORDER BY id"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT check_name, confirmed, severity FROM findings "
                    "WHERE id > ? ORDER BY id",
                    (after_id,),
                ).fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return []
    return [
        {
            "name": _FINDING_LABELS.get(
                row[0], str(row[0] or "Check").replace("_", " ").title()
            ),
            "confirmed": bool(row[1]),
            "severity": row[2] or "",
        }
        for row in rows
    ]


def render_run_result(
    result: dict,
    *,
    state_path: str | None = None,
    finding_after: int | None = None,
    title: str = "Run complete",
    outcome: str | None = None,
) -> None:
    """Render a run summary with Rich when available and readable plain text otherwise."""
    counts = result.get("counts") or {}
    findings = _read_findings(state_path, finding_after)
    metrics = [
        ("Steps", result.get("steps")),
        ("Pages mapped", counts.get("pages")),
        ("Endpoints", counts.get("endpoints")),
        ("Test identities", counts.get("identities")),
        ("Findings", counts.get("findings")),
        ("Confirmed", counts.get("confirmed_findings")),
    ]
    metrics = [(label, value) for label, value in metrics if value is not None]
    report_path = result.get("report") or "No report was generated."
    summary = result.get("summary") or "Run finished without a summary."

    try:
        from rich import box
        from rich.console import Console, Group
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except Exception:
        _render_plain(title, outcome, summary, metrics, findings, report_path)
        return

    console = Console()
    status = (outcome or "COMPLETE").upper()
    color = "green" if status in ("COMPLETE", "PASS", "PASSED") else "red" if status in (
        "FAIL", "FAILED", "ERROR"
    ) else "cyan"
    console.print(
        Panel(
            Text(summary, style="bold"),
            title=f"{title}  [{status}]",
            title_align="left",
            border_style=color,
            padding=(1, 2),
        )
    )

    if metrics:
        grid = Table.grid(expand=True, padding=(0, 2))
        for _ in range(3):
            grid.add_column(justify="center", ratio=1)
        for start in range(0, len(metrics), 3):
            cells = []
            for label, value in metrics[start:start + 3]:
                cells.append(Text.assemble((str(value), "bold cyan"), (f"\n{label}", "dim")))
            while len(cells) < 3:
                cells.append(Text(""))
            grid.add_row(*cells)
        console.print(Panel(grid, title="At a glance", box=box.ROUNDED, border_style="blue"))

    if findings:
        table = Table(box=box.ROUNDED, expand=True, show_lines=False)
        table.add_column("Result", width=14)
        table.add_column("Check", ratio=3)
        table.add_column("Severity", width=12)
        for finding in findings:
            confirmed = finding["confirmed"]
            table.add_row(
                Text("CONFIRMED" if confirmed else "NOT CONFIRMED",
                     style="bold green" if confirmed else "dim"),
                finding["name"],
                finding["severity"] or "-",
            )
        console.print(Panel(table, title="Checks", box=box.ROUNDED, border_style="green"))
    elif not counts.get("findings"):
        console.print(Panel("No findings were recorded.", title="Checks", border_style="dim"))

    console.print(Panel(Text(str(report_path), style="cyan"), title="Report saved", border_style="dim"))


def _render_plain(title, outcome, summary, metrics, findings, report_path):
    status = f" [{outcome.upper()}]" if outcome else ""
    print(f"\n=== {title.upper()}{status} ===")
    print(summary)
    if metrics:
        print("\nRun overview")
        for label, value in metrics:
            print(f"  {label:<16} {value}")
    if findings:
        print("\nChecks")
        for finding in findings:
            status = "CONFIRMED" if finding["confirmed"] else "NOT CONFIRMED"
            severity = f" ({finding['severity']})" if finding["severity"] else ""
            print(f"  {status:<14} {finding['name']}{severity}")
    elif not any(label == "Findings" and value for label, value in metrics):
        print("\nChecks: no findings were recorded")
    print(f"\nReport: {report_path}")
