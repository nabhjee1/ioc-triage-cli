from __future__ import annotations

import argparse
import os
from pathlib import Path

from dotenv import load_dotenv

from ioc_triage.cache import TTLCache
from ioc_triage.enrichers.abuseipdb import enrich_abuseipdb
from ioc_triage.enrichers.virustotal import enrich_virustotal
from ioc_triage.parser import parse_ioc_lines
from ioc_triage.reporter import write_markdown_report
from ioc_triage.scorer import TriageFinding, score_ioc


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ioc-triage",
        description="Triage phishing IOCs using VirusTotal and AbuseIPDB with TTL caching.",
    )
    parser.add_argument("input_file", type=Path, help="Path to text file containing IOCs")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("triage_report.md"),
        help="Output Markdown report path (default: triage_report.md)",
    )
    parser.add_argument(
        "--cache-file",
        type=Path,
        default=Path(".cache.json"),
        help="JSON cache file path (default: .cache.json)",
    )
    parser.add_argument(
        "--ttl",
        type=int,
        default=86400,
        help="Cache TTL in seconds (default: 86400 = 24h)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the end-to-end IOC triage pipeline."""
    load_dotenv()
    args = build_parser().parse_args(argv)

    if not args.input_file.exists():
        print(f"Input file not found: {args.input_file}")
        return 1

    raw_lines = args.input_file.read_text(encoding="utf-8").splitlines()
    iocs = parse_ioc_lines(raw_lines)

    vt_key = os.getenv("VT_API_KEY")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY")
    cache = TTLCache(path=args.cache_file, ttl_seconds=args.ttl)

    findings: list[TriageFinding] = []
    for ioc in iocs:
        results = [
            enrich_virustotal(ioc, api_key=vt_key, cache=cache),
            enrich_abuseipdb(ioc, api_key=abuse_key, cache=cache),
        ]
        findings.append(score_ioc(ioc, results))

    report_path = write_markdown_report(findings, args.output)
    print(f"Triaged {len(findings)} IOC(s) -> {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
