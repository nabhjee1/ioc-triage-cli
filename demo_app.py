from __future__ import annotations

import hashlib
import streamlit as st

from ioc_triage.enrichers.base import EnrichmentResult
from ioc_triage.parser import IOC, parse_ioc_lines
from ioc_triage.reporter import render_markdown_report
from ioc_triage.scorer import TriageFinding, score_ioc

SAMPLE_BATCH = """# Public demo batch (synthetic & known sample IOCs)
185.220.101.4
hxxp://login-verify[.]example-phish[.]com/auth
d41d8cd98f00b204e9800998ecf8427e
8.8.8.8
"""

# Curated fixture responses so the demo feels realistic without live API calls
KNOWN_FIXTURES: dict[str, list[EnrichmentResult]] = {
    "185.220.101.4": [
        EnrichmentResult(
            source="virustotal",
            ioc_type="ip",
            indicator="185.220.101.4",
            ok=True,
            score=76,
            summary="14 malicious, 3 suspicious / 92 engines (fixture)",
        ),
        EnrichmentResult(
            source="abuseipdb",
            ioc_type="ip",
            indicator="185.220.101.4",
            ok=True,
            score=100,
            summary="100% confidence (442 reports, DE, fixture)",
        ),
    ],
    "8.8.8.8": [
        EnrichmentResult(
            source="virustotal",
            ioc_type="ip",
            indicator="8.8.8.8",
            ok=True,
            score=0,
            summary="0 malicious, 0 suspicious / 92 engines (fixture)",
        ),
        EnrichmentResult(
            source="abuseipdb",
            ioc_type="ip",
            indicator="8.8.8.8",
            ok=True,
            score=0,
            summary="0% confidence (public DNS resolver, fixture)",
        ),
    ],
}


def mock_enrich(ioc: IOC) -> list[EnrichmentResult]:
    """Return deterministic fixture enrichment for safe public demos."""
    if ioc.value in KNOWN_FIXTURES:
        return KNOWN_FIXTURES[ioc.value]

    digest = int(hashlib.sha256(f"{ioc.ioc_type}:{ioc.value}".encode()).hexdigest(), 16)
    vt_score = digest % 85
    vt_mal = max(0, (vt_score - 15) // 12)
    vt_res = EnrichmentResult(
        source="virustotal",
        ioc_type=ioc.ioc_type,
        indicator=ioc.value,
        ok=True,
        score=vt_score,
        summary=f"{vt_mal} malicious / 92 engines (demo fixture)",
    )

    if ioc.ioc_type == "ip":
        abuse_score = (digest >> 8) % 100
        abuse_res = EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc.ioc_type,
            indicator=ioc.value,
            ok=True,
            score=abuse_score,
            summary=f"{abuse_score}% confidence (demo fixture)",
        )
    else:
        abuse_res = EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc.ioc_type,
            indicator=ioc.value,
            ok=False,
            score=None,
            summary=None,
            error="Skipped (IP-only provider)",
        )

    return [vt_res, abuse_res]



def mock_enrich(ioc: IOC) -> list[EnrichmentResult]:
    """Return deterministic fixture enrichment for safe public demos."""
    ioc_value = (
        getattr(ioc, "value", None)
        or getattr(ioc, "indicator", None)
        or getattr(ioc, "raw", None)
        or str(ioc)
    )
    ioc_type = (
        getattr(ioc, "ioc_type", None)
        or getattr(ioc, "type", None)
        or "unknown"
    )

    if ioc_value in KNOWN_FIXTURES:
        return KNOWN_FIXTURES[ioc_value]

    digest = int(hashlib.sha256(f"{ioc_type}:{ioc_value}".encode()).hexdigest(), 16)
    vt_score = digest % 85
    vt_mal = max(0, (vt_score - 15) // 12)
    vt_res = EnrichmentResult(
        source="virustotal",
        ioc_type=ioc_type,
        indicator=ioc_value,
        ok=True,
        score=vt_score,
        summary=f"{vt_mal} malicious / 92 engines (demo fixture)",
    )

    if ioc_type == "ip":
        abuse_score = (digest >> 8) % 100
        abuse_res = EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc_type,
            indicator=ioc_value,
            ok=True,
            score=abuse_score,
            summary=f"{abuse_score}% confidence (demo fixture)",
        )
    else:
        abuse_res = EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc_type,
            indicator=ioc_value,
            ok=False,
            score=None,
            summary=None,
            error="Skipped (IP-only provider)",
        )

    return [vt_res, abuse_res]



def main() -> None:
    st.set_page_config(page_title="IOC Triage — Public Demo", layout="wide")
    st.title("IOC Triage Engine — Public Demo")
    st.caption(
        "Fixture-backed portfolio demo: no live API keys, no outbound threat-intel calls, "
        "and defanged outputs. Use the VPN-gated portal for real investigations."
    )

    raw_text = st.text_area(
        "Paste IOCs (IPs, domains, URLs, MD5/SHA256 hashes — one per line)",
        value=SAMPLE_BATCH.strip(),
        height=160,
        max_chars=10_000,
    )

    uploaded = st.file_uploader("Or upload a .txt IOC list (max ~10 KB)", type=["txt"])
    if uploaded is not None:
        raw_text = uploaded.getvalue().decode("utf-8", errors="replace")[:10_000]

    severity_filter = st.multiselect(
        "Filter severity",
        options=["HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        default=["HIGH", "MEDIUM", "LOW", "UNKNOWN"],
    )

    if st.button("Run Demo Triage", type="primary"):
        lines = raw_text.splitlines()[:200]  # Bound batch size for public demo safety
        iocs = parse_ioc_lines(lines)

        findings: list[TriageFinding] = []
        for ioc in iocs:
            results = mock_enrich(ioc)
            findings.append(score_ioc(ioc, results))

        filtered = [f for f in findings if f.severity in severity_filter]

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Unique IOCs", len(findings))
        c2.metric("HIGH", sum(1 for f in findings if f.severity == "HIGH"))
        c3.metric("MEDIUM", sum(1 for f in findings if f.severity == "MEDIUM"))
        c4.metric("LOW", sum(1 for f in findings if f.severity == "LOW"))

        rows = [
            {
                "Indicator (Defanged)": f.ioc.defanged,
                "Type": f.ioc.ioc_type,
                "Severity": f.severity,
                "Top Score": f.max_score,
                "Details": "; ".join(
                    f"{r.source}: {r.summary or r.error or 'n/a'}" for r in f.results
                ),
            }
            for f in filtered
        ]
        st.dataframe(rows, use_container_width=True, hide_index=True)

        report_md = render_markdown_report(findings)
        st.download_button(
            label="Download Markdown Report",
            data=report_md,
            file_name="demo_triage_report.md",
            mime="text/markdown",
        )
        with st.expander("Preview Markdown Report"):
            st.code(report_md, language="markdown")


if __name__ == "__main__":
    main()
