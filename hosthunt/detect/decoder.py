"""PowerShell Base64 command-line decoder."""

from __future__ import annotations

import base64
import binascii
import re

# Matches -e, -en, -enc, ..., -EncodedCommand followed by base64 payload
_ENC_FLAG_RE = re.compile(
    r"(?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{4,})['\"]?",
    re.IGNORECASE,
)

_FROM_B64_RE = re.compile(
    r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{4,})['\"]\s*\)",
    re.IGNORECASE,
)


def _is_readable_text(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    # Reject strings containing embedded null bytes (sign of wrong UTF-16 vs UTF-8 decode)
    if "\x00" in text:
        return False
    return (printable / len(text)) >= 0.85


def _decode_b64_bytes(b64_str: str, prefer_utf16: bool = True) -> str | None:
    padded = b64_str.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None

    encodings = ("utf-16-le", "utf-8") if prefer_utf16 else ("utf-8", "utf-16-le")
    for enc in encodings:
        try:
            decoded = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        cleaned = decoded.strip("\x00").strip()
        if _is_readable_text(cleaned):
            return cleaned
    return None


def decode_powershell_base64(command_line: str | None) -> str | None:
    """Extract and decode Base64 PowerShell payloads (-EncodedCommand / FromBase64String).

    Prioritizes UTF-16LE for -EncodedCommand (PowerShell standard) and falls back
    to UTF-8 if needed. Returns None if no valid base64 payload is found.
    """
    if not command_line:
        return None

    m = _ENC_FLAG_RE.search(command_line)
    if m:
        decoded = _decode_b64_bytes(m.group(1), prefer_utf16=True)
        if decoded:
            return decoded

    m2 = _FROM_B64_RE.search(command_line)
    if m2:
        decoded = _decode_b64_bytes(m2.group(1), prefer_utf16=False)
        if decoded:
            return decoded

    return None
