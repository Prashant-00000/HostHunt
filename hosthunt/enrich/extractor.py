"""Extract hashes, public IPs, domains, and URLs from normalized Sysmon events."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from hosthunt.detect.decoder import decode_powershell_base64
from hosthunt.models import ExtractedIOC, NormalizedEvent

_URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>()]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(
    r"(?<![\\/:@\w.-])([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})+\.[a-zA-Z]{2,24}|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.(?:com|net|org|io|biz|info|xyz|top|ru|cn|tk|pw|cc|me|co|edu|gov|mil|uk|de|fr|nl|au|ca|jp|onion|test|example))\b",
    re.IGNORECASE,
)

# Extensions commonly seen in Windows command lines that are NOT network domains
_NON_DOMAIN_TLDS = {
    "exe", "dll", "sys", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "sct", "msi", "msp", "cab", "lnk",
    "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf",
    "dat", "bin", "tmp", "dmp", "evtx", "doc", "docx", "docm", "xls", "xlsx",
    "xlsm", "ppt", "pptx", "pptm", "pdf", "zip", "rar", "7z", "tar", "gz",
    "png", "jpg", "jpeg", "gif", "ico", "pdb", "pyc", "py", "cs", "cpp", "h",
}

_INTERNAL_DOMAIN_SUFFIXES = (".local", ".lan", ".internal", ".home", ".corp", ".arpa")

_HASH_LENGTHS = {"MD5": 32, "SHA1": 40, "SHA256": 64}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def is_public_ip(ip_str: str | None) -> bool:
    """Return True if ip_str is a valid, globally routable public IP address."""
    if not ip_str:
        return False
    cleaned = ip_str.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def is_valid_public_domain(domain: str | None) -> bool:
    """Validate that a candidate domain is not an IP literal, filename, or internal suffix."""
    if not domain:
        return False
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d or len(d) > 253:
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    if d == "localhost" or any(d.endswith(sfx) for sfx in _INTERNAL_DOMAIN_SUFFIXES):
        return False
    tld = d.rsplit(".", 1)[-1]
    if tld in _NON_DOMAIN_TLDS:
        return False
    return bool(re.match(r"^[a-z0-9.-]+$", d))


def _clean_url(url: str) -> str:
    return url.rstrip(".,;)]}'\"")


def extract_iocs_from_event(event: NormalizedEvent) -> list[ExtractedIOC]:
    """Extract deduplicated IOCs (hashes, public IPs, URLs, domains) from one event."""
    found: dict[tuple[str, str], ExtractedIOC] = {}

    def add(ioc_type: str, value: str, context: str) -> None:
        key = (ioc_type, value)
        if key not in found:
            found[key] = ExtractedIOC(
                ioc_type=ioc_type,
                value=value,
                source="telemetry",
                event_id=event.id,
                host=event.host,
                timestamp=event.timestamp,
                context=context,
            )

    # 1. Hashes from Sysmon Hashes field
    for alg, digest in event.hashes.items():
        alg_u = alg.upper()
        if alg_u in _HASH_LENGTHS and digest:
            d_clean = digest.strip().lower()
            if len(d_clean) == _HASH_LENGTHS[alg_u] and _HEX_RE.match(d_clean):
                add(alg_u.lower(), d_clean, f"Sysmon Event {event.event_id} Hashes")

    # 2. Destination IP / Hostname from network events
    if is_public_ip(event.dest_ip):
        add("ip", event.dest_ip.strip(), f"Event {event.event_id} DestinationIp")

    if is_valid_public_domain(event.dest_hostname):
        add("domain", event.dest_hostname.strip().lower(), f"Event {event.event_id} DestinationHostname")

    # 3. URLs, public IPs, and domains from command lines (and decoded Base64 payloads)
    text_sources: list[tuple[str, str]] = []
    if event.command_line:
        text_sources.append(("CommandLine", event.command_line))
        decoded = decode_powershell_base64(event.command_line)
        if decoded:
            text_sources.append(("DecodedPowerShell", decoded))
    if event.parent_command_line:
        text_sources.append(("ParentCommandLine", event.parent_command_line))
    if event.event_id == 13 and event.details:
        text_sources.append(("RegistryDetails", event.details))

    for label, text in text_sources:
        for match in _URL_RE.findall(text):
            url = _clean_url(match)
            add("url", url, label)
            parsed = urlparse(url)
            host = parsed.hostname
            if host:
                if is_public_ip(host):
                    add("ip", host, f"{label} URL host")
                elif is_valid_public_domain(host):
                    add("domain", host.lower(), f"{label} URL host")

        for ip_cand in _IPV4_RE.findall(text):
            if is_public_ip(ip_cand):
                add("ip", ip_cand, label)

        for dom_cand in _DOMAIN_RE.findall(text):
            if is_valid_public_domain(dom_cand):
                add("domain", dom_cand.lower(), label)

    return list(found.values())


def extract_iocs_from_events(events: list[NormalizedEvent]) -> list[ExtractedIOC]:
    """Extract IOCs across a list of events."""
    all_iocs: list[ExtractedIOC] = []
    for ev in events:
        all_iocs.extend(extract_iocs_from_event(ev))
    return all_iocs
