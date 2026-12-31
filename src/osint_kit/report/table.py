"""Rich table rendering for terminal output."""

from __future__ import annotations

import io

from rich import box
from rich.console import Console
from rich.table import Table

from osint_kit.core.models import Report

# Category order for the social_diff answer-first view.
_SOCIAL_SECTIONS: tuple[tuple[str, str], ...] = (
    ("non_follower", "You follow them, they don't follow you back"),
    ("fan", "They follow you, you don't follow back"),
    ("mutual", "Mutual follows"),
    ("new_follower", "New followers since the previous export"),
    ("lost_follower", "Followers lost since the previous export"),
)


def social_summary(report: Report) -> str:
    """The one-line count headline for a social_diff report."""
    stats = report.stats
    return " · ".join(
        (
            f"you follow: {stats.get('following', 0)}",
            f"follow you: {stats.get('followers', 0)}",
            f"mutual: {stats.get('mutuals', 0)}",
            f"don't follow you back: {stats.get('non_followers', 0)}",
            f"you don't follow back: {stats.get('fans', 0)}",
        )
    )


def _render_social_diff(report: Report, *, width: int) -> str:
    """Lead with the counts, then one section per relationship."""
    summary = social_summary(report)
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        force_terminal=False,
        no_color=True,
        width=max(40, width),
        highlight=False,
    )
    console.print(f"[bold]osint-kit - {report.plugin}[/bold]")
    console.print(summary)
    printed = False
    for category, title in _SOCIAL_SECTIONS:
        items = [finding for finding in report.findings if finding.category == category]
        if not items:
            continue
        printed = True
        console.print()
        console.print(f"[bold]{title} ({len(items)})[/bold]")
        for finding in items:
            since = finding.details.get("since")
            suffix = f"  (since {since})" if since else ""
            console.print(f"  {finding.subject}{suffix}")
    if not printed:
        console.print()
        console.print("[dim]No accounts in the selected lists.[/dim]")
    return buffer.getvalue()


def render_table(report: Report, *, width: int = 120) -> str:
    """Render a report for the terminal (no ANSI codes, fixed width)."""
    if report.plugin == "social_diff" and "non_followers" in report.stats:
        return _render_social_diff(report, width=width)
    table = Table(
        title=f"osint-kit - {report.plugin}",
        caption=" | ".join(f"{key}={value}" for key, value in report.stats.items()) or None,
        show_lines=False,
        header_style="bold",
        box=box.ASCII,
    )
    table.add_column("Category", style="cyan", no_wrap=True)
    table.add_column("Subject", style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Summary")
    for finding in report.findings:
        severity_style = {
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }[finding.severity.value]
        table.add_row(
            finding.category,
            finding.subject,
            f"[{severity_style}]{finding.severity.value}[/{severity_style}]",
            finding.summary,
        )

    buffer = io.StringIO()
    console = Console(
        file=buffer,
        force_terminal=False,
        no_color=True,
        width=max(40, width),
        highlight=False,
    )
    console.print(table)
    if report.metadata:
        console.print(f"[dim]target:[/dim] {report.target}")
    return buffer.getvalue()
