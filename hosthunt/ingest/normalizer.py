"""Normalize heterogeneous Sysmon JSON/EVTX records into NormalizedEvent."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from hosthunt.models import NormalizedEvent

SYSMON_FOCUS_EVENT_IDS = {1, 3, 10, 11, 13}


def _clean_str(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s and s != "-" else None


def _clean_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, dict):
        val = val.get("#text") or val.get("value")
    s = str(val).strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return None


def normalize_timestamp(val: Any) -> str | None:
    """Parse common Sysmon/Winlogbeat/EVTX timestamps into UTC ISO-8601."""
    if val is None:
        return None
    if isinstance(val, (int, float)):
        # Heuristic: milliseconds vs seconds
        ts = float(val)
        if ts > 1e12:
            ts /= 1000.0
        dt = datetime.fromtimestamp(ts, tz=UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    s = str(val).strip()
    if not s:
        return None

    # Handle trailing Z or space separator
    candidate = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=UTC)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError:
            continue
    return None


def parse_hashes(val: Any) -> dict[str, str]:
    """Parse Sysmon Hashes string ('MD5=...,SHA256=...') or dict into {ALG: hex}."""
    if not val:
        return {}
    if isinstance(val, dict):
        return {str(k).strip().upper(): str(v).strip() for k, v in val.items() if v}

    result: dict[str, str] = {}
    for part in str(val).split(","):
        part = part.strip()
        if "=" in part:
            alg, digest = part.split("=", 1)
            alg_clean = alg.strip().upper()
            digest_clean = digest.strip()
            if alg_clean and digest_clean:
                result[alg_clean] = digest_clean
    return result


def _flatten_record(raw: dict[str, Any]) -> dict[str, Any]:
    """Flatten nested Winlogbeat/EVTX-XML structures while keeping direct keys."""
    flat: dict[str, Any] = {}

    # Top-level keys first (except nested containers)
    for k, v in raw.items():
        if not isinstance(v, dict):
            flat[k] = v

    # Nested Winlogbeat ECS: winlog.event_data, winlog.computer_name, host.name
    winlog = raw.get("winlog")
    if isinstance(winlog, dict):
        if "event_id" in winlog:
            flat.setdefault("EventID", winlog["event_id"])
        if "computer_name" in winlog:
            flat.setdefault("Computer", winlog["computer_name"])
        if "channel" in winlog:
            flat.setdefault("Channel", winlog["channel"])
        if "provider_name" in winlog:
            flat.setdefault("Provider", winlog["provider_name"])
        event_data = winlog.get("event_data")
        if isinstance(event_data, dict):
            for k, v in event_data.items():
                flat.setdefault(k, v)

    host_obj = raw.get("host")
    if isinstance(host_obj, dict):
        for key in ("name", "hostname"):
            if key in host_obj:
                flat.setdefault("Hostname", host_obj[key])
                break

    # Nested Event.System / Event.EventData (XML-to-dict style)
    event_obj = raw.get("Event")
    if isinstance(event_obj, dict):
        sys_obj = event_obj.get("System")
        if isinstance(sys_obj, dict):
            if "EventID" in sys_obj:
                flat.setdefault("EventID", sys_obj["EventID"])
            if "Computer" in sys_obj:
                flat.setdefault("Computer", sys_obj["Computer"])
            if "Channel" in sys_obj:
                flat.setdefault("Channel", sys_obj["Channel"])
            provider = sys_obj.get("Provider")
            if isinstance(provider, dict):
                flat.setdefault("Provider", provider.get("@Name") or provider.get("Name"))
            tc = sys_obj.get("TimeCreated")
            if isinstance(tc, dict):
                flat.setdefault("TimeCreated", tc.get("@SystemTime") or tc.get("SystemTime"))
        ed_obj = event_obj.get("EventData")
        if isinstance(ed_obj, dict):
            data_items = ed_obj.get("Data")
            if isinstance(data_items, list):
                for item in data_items:
                    if isinstance(item, dict) and "@Name" in item:
                        flat.setdefault(item["@Name"], item.get("#text"))
            else:
                for k, v in ed_obj.items():
                    flat.setdefault(k, v)

    # Top-level EventData dict
    top_ed = raw.get("EventData")
    if isinstance(top_ed, dict):
        for k, v in top_ed.items():
            flat.setdefault(k, v)

    return flat


def _pick(flat: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in flat and flat[key] is not None:
            return flat[key]
    return None


def normalize_event(raw: dict[str, Any], source_file: str | None = None) -> NormalizedEvent | None:
    """Normalize a raw event dictionary into a NormalizedEvent, or None if unparseable."""
    if not isinstance(raw, dict):
        return None

    flat = _flatten_record(raw)

    event_id = _clean_int(_pick(flat, "event_id", "EventID", "EventId"))
    if event_id is None:
        return None

    # Guard against non-Sysmon OS events reusing Sysmon IDs (e.g., Kernel-General Event ID 1)
    channel = _clean_str(_pick(flat, "Channel", "channel"))
    provider = _clean_str(_pick(flat, "Provider", "provider", "SourceName"))
    if (
        event_id in SYSMON_FOCUS_EVENT_IDS
        and channel
        and "sysmon" not in channel.lower()
        and (not provider or "sysmon" not in provider.lower())
    ):
        return None

    timestamp = normalize_timestamp(
        _pick(flat, "UtcTime", "timestamp", "@timestamp", "TimeCreated", "SystemTime", "EventTime")
    )
    if timestamp is None:
        return None

    host = (
        _clean_str(_pick(flat, "host", "Hostname", "hostname", "Computer", "ComputerName", "computer_name"))
        or "unknown-host"
    )

    hashes = parse_hashes(_pick(flat, "hashes", "Hashes", "Hash"))
    for alg in ("MD5", "SHA1", "SHA256", "IMPHASH"):
        extra = _clean_str(_pick(flat, alg, alg.lower()))
        if extra and alg not in hashes:
            hashes[alg] = extra

    # Event 10 uses SourceProcessGUID / SourceImage / SourceUser
    process_guid = _clean_str(
        _pick(flat, "process_guid", "ProcessGuid", "ProcessGUID", "SourceProcessGUID", "SourceProcessGuid")
    )
    parent_process_guid = _clean_str(
        _pick(flat, "parent_process_guid", "ParentProcessGuid", "ParentProcessGUID")
    )
    image = _clean_str(_pick(flat, "image", "Image", "SourceImage", "NewProcessName"))
    parent_image = _clean_str(_pick(flat, "parent_image", "ParentImage", "ParentProcessName"))
    command_line = _clean_str(_pick(flat, "command_line", "CommandLine"))
    parent_command_line = _clean_str(_pick(flat, "parent_command_line", "ParentCommandLine"))
    user = _clean_str(_pick(flat, "user", "User", "SourceUser", "SubjectUserName"))
    target_image = _clean_str(_pick(flat, "target_image", "TargetImage"))
    granted_access = _clean_str(_pick(flat, "granted_access", "GrantedAccess"))
    target_object = _clean_str(_pick(flat, "target_object", "TargetObject", "TargetFilename"))
    details = _clean_str(_pick(flat, "details", "Details"))
    dest_ip = _clean_str(_pick(flat, "dest_ip", "DestinationIp", "DestinationIP", "DestAddress"))
    dest_port = _clean_int(_pick(flat, "dest_port", "DestinationPort", "DestPort"))
    dest_hostname = _clean_str(_pick(flat, "dest_hostname", "DestinationHostname"))

    return NormalizedEvent(
        timestamp=timestamp,
        host=host,
        event_id=event_id,
        process_guid=process_guid,
        parent_process_guid=parent_process_guid,
        image=image,
        parent_image=parent_image,
        command_line=command_line,
        parent_command_line=parent_command_line,
        user=user,
        hashes=hashes,
        target_image=target_image,
        granted_access=granted_access,
        target_object=target_object,
        details=details,
        dest_ip=dest_ip,
        dest_port=dest_port,
        dest_hostname=dest_hostname,
        raw=raw,
        source_file=source_file,
    )
