from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
import streamlit as st

from ioc_triage.cache import TTLCache
from ioc_triage.enrichers.abuseipdb import enrich_abuseipdb
from ioc_triage.enrichers.virustotal import enrich_virustotal
from ioc_triage.parser import parse_ioc_lines
from ioc_triage.reporter import render_markdown_report
from ioc_triage.scorer import score_ioc

load_dotenv()

st.set_page_config(page_title="IOC Triage (Private)", layout="wide")
st.title("IOC Triage — Live / Private Portal")
st.caption("Local/VPN-gated app using .env keys and TTLCache. Do not deploy to public cloud.")

vt_key = os.getenv("VT_API_KEY", "").strip()
abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

with st.sidebar:
    st.subheader("Controls")
    ttl_seconds = st.number_input("Cache TTL (seconds)", min_value=60, value=86400, step=3600)
    bypass_cache = st.checkbox("Bypass cache (force fresh API calls)", value=False)
    severity_filter = st.multiselect(
        "Severities",
        options=["HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        default=["HIGH", "MEDIUM", "LOW", "UNKNOWN"],
    )
    st.markdown("---")
    st.write("VT_API_KEY:", "Loaded" if vt_key else "Missing")
    st.write("ABUSEIPDB_API_KEY:", "Loaded" if abuse_key else "Missing")

raw_text = st.text_area(
    "Paste IOCs (one per line; defanged formats supported)",
    height=180,
    placeholder="185.220.101.4\nhxxp://login-verify[.]example-phish[.]com",
)

if st.button("Run Triage", type="primary"):
    iocs = parse_ioc_lines(raw_text.splitlines())
    effective_ttl = 0 if bypass_cache else int(ttl_seconds)
    cache = TTLCache(path=Path(".cache.json"), ttl_seconds=effective_ttl)

    findings = []
    for ioc in iocs:
        results = [
            enrich_virustotal(ioc, api_key=vt_key or None, cache=cache),
            enrich_abuseipdb(ioc, api_key=abuse_key or None, cache=cache),
        ]
        findings.append(score_ioc(ioc, results))

    filtered = [f for f in findings if f.severity in severity_filter]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Unique IOCs", len(findings))
    c2.metric("HIGH", sum(1 for f in findings if f.severity == "HIGH"))
    c3.metric("MEDIUM", sum(1 for f in findings if f.severity == "MEDIUM"))
    c4.metric("LOW", sum(1 for f in findings if f.severity == "LOW"))

    rows = [
        {
            "IOC (Defanged)": (
                getattr(f, "defanged", None)
                or getattr(getattr(f, "ioc", None), "defanged", None)
                or getattr(f, "indicator", None)
                or str(f)
            ),
            "Type": (
                getattr(f, "ioc_type", None)
                or getattr(getattr(f, "ioc", None), "ioc_type", "")
            ),
            "Severity": getattr(f, "severity", "UNKNOWN"),
            "Score": getattr(f, "score", ""),
            "Summary": getattr(f, "summary", ""),
        }
        for f in filtered
    ]
    st.dataframe(rows, width="stretch")

    report_md = render_markdown_report(filtered)
    st.download_button(
        "Download Markdown Report",
        data=report_md,
        file_name="triage_report.md",
        mime="text/markdown",
    )
    with st.expander("Preview Markdown Report"):
        st.code(report_md, language="markdown")

