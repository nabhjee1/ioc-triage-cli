from __future__ import annotations

import requests

from ioc_triage.cache import TTLCache
from ioc_triage.enrichers.base import EnrichmentResult
from ioc_triage.parser import IOC

VT_BASE_URL = "https://www.virustotal.com/api/v3"

ENDPOINT_MAP = {
    "ip": "ip_addresses",
    "domain": "domains",
    "md5": "files",
    "sha1": "files",
    "sha256": "files",
}


def enrich_virustotal(
    ioc: IOC,
    api_key: str | None,
    cache: TTLCache | None = None,
    timeout: int = 15,
) -> EnrichmentResult:
    """Enrich an IP, domain, or file hash using VirusTotal v3 with TTL caching."""
    endpoint = ENDPOINT_MAP.get(ioc.ioc_type)
    if not endpoint:
        return EnrichmentResult(
            source="virustotal",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            error=f"Unsupported IOC type: {ioc.ioc_type}",
        )

    if not api_key:
        return EnrichmentResult(
            source="virustotal",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            error="VT_API_KEY not configured",
        )

    cache_key = f"vt:{ioc.ioc_type}:{ioc.normalized}"
    if cache is not None:
        cached = cache.get(cache_key)
        if cached is not None:
            return EnrichmentResult(**cached)

    url = f"{VT_BASE_URL}/{endpoint}/{ioc.normalized}"
    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 404:
            result = EnrichmentResult(
                source="virustotal",
                ioc_type=ioc.ioc_type,
                indicator=ioc.normalized,
                ok=True,
                score=0,
                summary="Not found in VirusTotal dataset",
            )
        else:
            resp.raise_for_status()
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            total = sum(int(v) for v in stats.values() if isinstance(v, (int, float)))
            score = min(100, int(((malicious + 0.5 * suspicious) / total) * 100)) if total else 0

            result = EnrichmentResult(
                source="virustotal",
                ioc_type=ioc.ioc_type,
                indicator=ioc.normalized,
                ok=True,
                score=score,
                summary=f"{malicious} malicious, {suspicious} suspicious / {total} engines",
                raw=stats,
            )
    except requests.RequestException as exc:
        return EnrichmentResult(
            source="virustotal",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            error=str(exc),
        )

    if cache is not None:
        cache.set(
            cache_key,
            {
                "source": result.source,
                "ioc_type": result.ioc_type,
                "indicator": result.indicator,
                "ok": result.ok,
                "score": result.score,
                "summary": result.summary,
                "raw": result.raw,
                "error": result.error,
            },
        )

    return result


# 4. virustotal.py (The All-Rounder)
# What it does: Checks IPs, domains, and file hashes against VirusTotal's API.
# Plain English:
# Picks the right VirusTotal shelf for what you gave it (ip_addresses, domains, or files).
# Checks the cache first just like AbuseIPDB.
# If VirusTotal says 404 (never seen), it treats that as a valid "0 / unknown" result rather than a crash.
# Counts how many security engines flagged it as malicious or suspicious, turns that into a rough 0–100 score, caches it,
# and returns an EnrichmentResult.