from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ioc_triage.scorer import TriageFinding


def render_markdown_report(findings: list[TriageFinding]) -> str:
    """Render a defanged Markdown triage report for Tier-2 escalation."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        "# Phishing IOC Triage Report",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Unique IOCs Triaged:** {len(findings)}",
        (
            f"- **Severity Breakdown:** HIGH={counts['HIGH']}, "
            f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, UNKNOWN={counts['UNKNOWN']}"
        ),
        "",
        "| Indicator (Defanged) | Type | Severity | Top Score | Details |",
        "| --- | --- | --- | --- | --- |",
    ]

    for f in findings:
        details = "; ".join(
            f"{r.source}: {r.summary or r.error or 'n/a'}" for r in f.results
        )
        lines.append(
            f"| `{f.ioc.defanged}` | {f.ioc.ioc_type} | **{f.severity}** | {f.max_score} | {details} |"
        )

    lines.append("")
    return "\n".join(lines)


def write_markdown_report(findings: list[TriageFinding], output_path: str | Path) -> Path:
    """Write the rendered Markdown report to disk."""
    path = Path(output_path)
    path.write_text(render_markdown_report(findings), encoding="utf-8")
    return path
