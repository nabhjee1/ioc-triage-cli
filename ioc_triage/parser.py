from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

# Matches valid hostnames/domains (1-253 chars total, labels 1-63 chars, TLD 2+ letters)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)

# Maps hex digest lengths to hash types
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True)
class IOC:
    """Immutable representation of a parsed indicator of compromise."""

    raw: str
    normalized: str
    defanged: str
    ioc_type: str


def _refang(value: str) -> str:
    """Convert defanged indicators (hxxp, [.]) into normalized lookup values."""
    text = value.strip()
    text = re.sub(r"^hxxps?://|^https?://", "", text, flags=re.IGNORECASE)
    text = text.split("/", 1)[0]  # Drop paths/queries so host/IP checks work
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", text)
    return text.strip().lower()


def _defang(normalized: str, ioc_type: str) -> str:
    """Defang IPs and domains so reports do not contain clickable live links."""
    if ioc_type in {"ip", "domain"}:
        return normalized.replace(".", "[.]")
    return normalized


def parse_ioc(raw: str) -> IOC | None:
    """Validate and classify a single IP, hash, or domain line."""
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith("#"):
        return None

    normalized = _refang(cleaned)

    # Check IP first so IPv4/IPv6 addresses are not misclassified as domains
    try:
        ipaddress.ip_address(normalized)
        return IOC(cleaned, normalized, _defang(normalized, "ip"), "ip")
    except ValueError:
        pass

    # Check MD5 / SHA-1 / SHA-256 hex hashes
    if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", normalized):
        return IOC(cleaned, normalized, normalized, HASH_TYPES[len(normalized)])

    # Check domain last
    if DOMAIN_RE.match(normalized):
        return IOC(cleaned, normalized, _defang(normalized, "domain"), "domain")

    return None


def parse_ioc_lines(lines: list[str]) -> list[IOC]:
    """Parse multiple lines and deduplicate by (ioc_type, normalized)."""
    parsed: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    for line in lines:
        ioc = parse_ioc(line)
        if ioc is None:
            continue
        key = (ioc.ioc_type, ioc.normalized)
        if key not in seen:
            seen.add(key)
            parsed.append(ioc)

    return parsed  # Must stay outside the loop so all lines are processed
