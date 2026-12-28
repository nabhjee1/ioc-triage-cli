# IOC Triage CLI (`ioc_triage_cli`)

A modular Python phishing IOC triage tool with VirusTotal & AbuseIPDB enrichment, JSON TTL caching, defanged Markdown reporting, and a fixture-backed Streamlit public demo.

## Live Demo
- **Public Demo (fixture-backed, no API keys required):** `https://nabhjee1-ioc-triage-demo.streamlit.app/`

![Streamlit app](screenshots/streamlit_app.png)
![Streamlit app](screenshots/streamlit_app_2.png)

## Architecture
- `ioc_triage/parser.py` — Extracts, deduplicates, and classifies IPs, domains, URLs, and MD5/SHA-256 hashes.
- `ioc_triage/cache.py` — JSON-based `TTLCache` to avoid redundant API calls and protect rate-limit quotas.
- `ioc_triage/enrichers/` — Modular threat-intel providers (`virustotal.py`, `abuseipdb.py`, shared `base.py`).
- `ioc_triage/scorer.py` — Aggregates enrichment signals into `HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN` severity.
- `ioc_triage/reporter.py` — Generates defanged Markdown triage reports safe for SOC handoffs.
- `ioc_triage/cli.py` — Command-line runner for local batch triage.
- `demo_app.py` — Public-facing Streamlit demo using deterministic fixture data (zero outbound threat-intel calls).

## Quickstart (Local CLI)
```powershell
pip install -r requirements.txt
Copy-Item .env.example .env
# Add your VT_API_KEY and ABUSEIPDB_API_KEY to .env
python -m ioc_triage.cli .\sample_iocs.txt
