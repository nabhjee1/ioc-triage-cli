# IOC Triage CLI (`ioc_triage_cli`)

A plain-English Python project for turning messy phishing indicators—IP addresses, domains, URLs, and file hashes—into a prioritized, safe-to-share triage report.

## Live Demo

* **Public Demo (fixture-backed, no API keys required):** <https://nabhjee1-ioc-triage-demo.streamlit.app/>

![Web Portal Demo of IOC Triage](screenshots/streamlit_app.png) ![Web Portal Demo of IOC Triage (continued)](screenshots/streamlit_app_2.png)

---

## Why Manual IOC Triage Breaks Down

When someone forwards a suspicious email or opens an alert, analysts usually end up with a raw list of clues—called **Indicators of Compromise (IOCs)**—mixed with duplicates and noise. Looking each IP, domain, link, and hash up one by one across threat-intelligence portals is slow, burns through free API quotas, and makes it easy to paste a live malicious link into a ticket where someone accidentally clicks it.

## The Better Alternative

Instead of treating every clue as a separate browser chore, `ioc_triage_cli` puts a repeatable pipeline in front of your lookups: it cleans and deduplicates the input, routes indicators only to providers that support them, remembers recent answers in a time-limited cache (`TTLCache`), scores risk consistently, and outputs defanged Markdown (such as `example[.]com`).

In practice, that pipeline works through five stages:

1. **Parse & deduplicate:** Pulls out IPs, domains, URLs, and hashes and removes repeats before any lookup happens.
2. **Route & enrich (CLI / live mode):** Queries providers like VirusTotal and AbuseIPDB while skipping mismatched checks (for example, avoiding IP-only lookups on domains).
3. **Cache with TTL:** Stores recent results locally so re-checks don't waste rate limits.
4. **Score severity:** Groups results into `HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN` to guide first-pass review.
5. **Defang & report:** Formats findings into a Markdown summary safe for SOC handoffs.

---

## Public Demo vs. Private Investigation

Because the same triage engine serves both portfolio reviewers and real investigations, the project separates what is public from what stays local:

* **Public Demo (`demo_app.py`):** Uses deterministic fixture data so anyone can explore severity filters, defanged indicators, and report exports in Streamlit Community Cloud with zero API keys and zero outbound lookups.
* **Private / Local Triage (CLI & planned `triage_app.py`):** Keeps real API keys in a local `.env` file and is meant to run on your machine or behind a VPN so internal clues never hit a public app.

---

## Step-by-Step Setup on Your Computer

### 1. Check Prerequisites

Confirm Git and Python 3.10+ are installed:

* **Windows (PowerShell):** `git --version` and `python --version`
* **macOS / Linux:** `git --version` and `python3 --version`

### 2. Clone the Project

* **Windows (PowerShell):**

  ```powershell
  cd ~\Desktop
  git clone https://github.com/nabhjee1/ioc-triage-cli.git
  cd .\ioc-triage-cli
  ```
* **macOS / Linux:**

  ```bash
  cd ~/Desktop
  git clone https://github.com/nabhjee1/ioc-triage-cli.git
  cd ioc-triage-cli
  ```

### 3. Create & Activate a Virtual Environment

* **Windows (PowerShell):**

  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  ```

  *(If blocked, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.)*
* **macOS / Linux:**

  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```

### 4. Install Dependencies

With `(.venv)` active, install the project packages:

```bash
pip install -r requirements.txt
```

### 5. Run the Fixture Demo Locally (No API Keys)

```bash
streamlit run demo_app.py
```

Verify the metrics, severity filters, and defanged table, then press `Ctrl+C` to stop.

### 6. Optional: Enable Live CLI Triage

1. Copy `.env.example` to `.env`:
   * **Windows (PowerShell):** `Copy-Item .env.example .env`
   * **macOS / Linux:** `cp .env.example .env`
2. Add your `VT_API_KEY` and `ABUSEIPDB_API_KEY` to `.env`.
3. Run the CLI against the sample file:
   * **Windows (PowerShell):** `python -m ioc_triage.cli .\sample_iocs.txt`
   * **macOS / Linux:** `python3 -m ioc_triage.cli sample_iocs.txt`

---

## Repository Layout & Guardrails

* `demo_app.py` — Fixture-backed Streamlit demo for public sharing
* `ioc_triage/parser.py` — IOC extraction, classification, and deduplication
* `ioc_triage/cache.py` — JSON `TTLCache` for quota protection
* `ioc_triage/enrichers/` — `base.py`, `virustotal.py`, and `abuseipdb.py`
* `ioc_triage/scorer.py` — Severity classification
* `ioc_triage/reporter.py` — Defanged Markdown report generator
* `ioc_triage/cli.py` — Command-line batch runner
* `sample_iocs.txt` & `.env.example` — Sample inputs and secret template

`.gitignore` keeps `.env`, `.cache.json`, `.venv/`, and generated reports out of Git so local secrets and caches stay on your machine.
