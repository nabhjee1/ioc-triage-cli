from __future__ import annotations

from dataclasses import dataclass

from ioc_triage.enrichers.base import EnrichmentResult
from ioc_triage.parser import IOC


@dataclass
class TriageFinding:
    """Combined risk assessment for a single indicator."""

    ioc: IOC
    severity: str
    max_score: int
    results: list[EnrichmentResult]
    rationale: str


def score_ioc(ioc: IOC, results: list[EnrichmentResult]) -> TriageFinding:
    """Turn provider enrichment results into a SOC severity rating."""
    scores = [r.score for r in results if r.ok and r.score is not None]
    errors = [f"{r.source}: {r.error}" for r in results if not r.ok and r.error]

    if not scores:
        severity = "UNKNOWN"
        max_score = 0
        rationale = "; ".join(errors) if errors else "No enrichment data available"
    else:
        max_score = max(scores)
        if max_score >= 70:
            severity = "HIGH"
        elif max_score >= 30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        summaries = [f"{r.source}={r.score}" for r in results if r.ok and r.score is not None]
        rationale = ", ".join(summaries)

    return TriageFinding(
        ioc=ioc,
        severity=severity,
        max_score=max_score,
        results=results,
        rationale=rationale,
    )
