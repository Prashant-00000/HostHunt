"""Defanged IOC refanging and free-text IOC extraction."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from hosthunt.enrich.extractor import is_public_ip, is_valid_public_domain
from hosthunt.models import ExtractedIOC

_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>()]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(
    r"(?<![\\/:@\w.-])([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})+\.[a-zA-Z]{2,24}|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.(?:com|net|org|io|biz|info|xyz|top|ru|cn|tk|pw|cc|me|co|edu|gov|mil|uk|de|fr|nl|au|ca|jp|onion|test|example))\b",
    re.IGNORECASE,
)


def refang_text(text: str) -> str:
    """Convert defanged indicators (hxxp, [.], (dot), [:], etc.) back to standard form."""
    out = text
    out = re.sub(r"h[xX]{2}ps?", lambda m: "https" if m.group(0).lower().endswith("s") else "http", out)
    out = re.sub(r"f[xX]p", "ftp", out, flags=re.IGNORECASE)
    out = re.sub(r"\[\s*:\s*\]|\(\s*:\s*\)", ":", out)
    out = re.sub(r"\[\s*/\s*\]|\(\s*/\s*\)", "/", out)
    out = re.sub(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", ".", out, flags=re.IGNORECASE)
    out = re.sub(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", "@", out, flags=re.IGNORECASE)
    return out


def parse_iocs_from_text(text: str, source: str = "manual_import") -> list[ExtractedIOC]:
    """Refang text and extract deduplicated hashes, public IPs, URLs, and domains."""
    clean = refang_text(text)
    found: dict[tuple[str, str], ExtractedIOC] = {}

    def add(ioc_type: str, value: str) -> None:
        key = (ioc_type, value)
        if key not in found:
            found[key] = ExtractedIOC(
                ioc_type=ioc_type,
                value=value,
                source=source,
                context="Imported IOC list / threat report",
            )

    # Extract hashes longest-first so SHA256 doesn't get sliced if substrings somehow matched
    for h in _SHA256_RE.findall(clean):
        add("sha256", h.lower())
    for h in _SHA1_RE.findall(clean):
        add("sha1", h.lower())
    for h in _MD5_RE.findall(clean):
        add("md5", h.lower())

    for raw_url in _URL_RE.findall(clean):
        url = raw_url.rstrip(".,;)]}'\"")
        add("url", url)
        parsed = urlparse(url)
        host = parsed.hostname
        if host:
            if is_public_ip(host):
                add("ip", host)
            elif is_valid_public_domain(host):
                add("domain", host.lower())

    for ip in _IPV4_RE.findall(clean):
        if is_public_ip(ip):
            add("ip", ip)

    for dom in _DOMAIN_RE.findall(clean):
        if is_valid_public_domain(dom):
            add("domain", dom.lower())

    return list(found.values())
