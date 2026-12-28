from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class EnrichmentResult:
    """Normalized output from a threat-intelligence provider."""

    source: str
    ioc_type: str
    indicator: str
    ok: bool
    score: int | None = None          # 0-100 risk signal when available
    summary: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


# What you're doing: Making a new sub-folder (ioc_triage\enrichers\) and 4 blank Python files inside it.
# Plain English: Instead of cramming VirusTotal, AbuseIPDB, and shared helpers into one giant file,
#  you're giving each API its own drawer.
# 2. base.py (The Standard Form)
# What it does: Defines EnrichmentResult, a single shared template for answers.
# Plain English: VirusTotal and AbuseIPDB return very different JSON shapes. 
# base.py forces both of them to fill out the same "triage slip" (source, ok, score, summary, error) 
# so the rest of your tool doesn't have to guess what format came back.