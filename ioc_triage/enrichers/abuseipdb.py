from __future__ import annotations

import requests

from ioc_triage.cache import TTLCache
from ioc_triage.enrichers.base import EnrichmentResult
from ioc_triage.parser import IOC

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def enrich_abuseipdb(
    ioc: IOC,
    api_key: str | None,
    cache: TTLCache | None = None,
    max_age_days: int = 90,
    timeout: int = 15,
) -> EnrichmentResult:
    """Enrich an IP indicator using AbuseIPDB v2 with optional TTL caching."""
    if ioc.ioc_type != "ip":
        return EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            summary="Skipped (IP-only provider)",
        )

    if not api_key:
        return EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            error="ABUSEIPDB_API_KEY not configured",
        )

    cache_key = f"abuseipdb:ip:{ioc.normalized}:{max_age_days}"
    if cache is not None:
        cached = cache.get(cache_key)
        if cached is not None:
            return EnrichmentResult(**cached)

    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ioc.normalized,
        "maxAgeInDays": max_age_days,
    }

    try:
        resp = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json().get("data", {})
    except requests.RequestException as exc:
        return EnrichmentResult(
            source="abuseipdb",
            ioc_type=ioc.ioc_type,
            indicator=ioc.normalized,
            ok=False,
            error=str(exc),
        )

    confidence = int(payload.get("abuseConfidenceScore", 0))
    reports = int(payload.get("totalReports", 0))
    country = payload.get("countryCode") or "N/A"
    isp = payload.get("isp") or "Unknown ISP"

    result = EnrichmentResult(
        source="abuseipdb",
        ioc_type=ioc.ioc_type,
        indicator=ioc.normalized,
        ok=True,
        score=confidence,
        summary=f"{confidence}% confidence ({reports} reports, {country}, {isp})",
        raw=payload,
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

# abuseipdb.py (The IP Specialist)
# What it does: Checks IP addresses only against AbuseIPDB's API.
# Plain English:
# If you hand it a domain or hash, it immediately says "Not my job, skipped" instead of wasting a call.
# If your API key is missing, it returns a clean error instead of crashing.
# Before calling the internet, it checks your TTLCache—if you already checked that IP recently, it reuses the saved answer.
# Otherwise, it sends the IP, reads the confidence score + report count + country/ISP, 
# saves that to the cache, and hands back an EnrichmentResult.