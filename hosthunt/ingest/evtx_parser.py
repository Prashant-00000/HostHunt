"""Windows EVTX binary log parser built on python-evtx."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from Evtx.Evtx import Evtx

from hosthunt.ingest.normalizer import normalize_event
from hosthunt.models import IngestStats, NormalizedEvent


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_to_dict(xml_str: str) -> dict[str, Any]:
    """Convert a Windows Event XML string into a structured dictionary."""
    root = ET.fromstring(xml_str)
    record: dict[str, Any] = {}

    for child in root:
        section = _local_name(child.tag)
        if section == "System":
            sys_dict: dict[str, Any] = {}
            for elem in child:
                name = _local_name(elem.tag)
                if name == "TimeCreated":
                    sys_dict["TimeCreated"] = elem.attrib.get("SystemTime")
                elif name == "Provider":
                    sys_dict["Provider"] = elem.attrib.get("Name")
                elif elem.text and elem.text.strip():
                    sys_dict[name] = elem.text.strip()
            record.update(sys_dict)
        elif section == "EventData":
            ed_dict: dict[str, Any] = {}
            for elem in child:
                data_name = elem.attrib.get("Name") or _local_name(elem.tag)
                ed_dict[data_name] = elem.text if elem.text is not None else ""
            record["EventData"] = ed_dict
            # Also lift Data keys for direct access while preserving EventData
            for k, v in ed_dict.items():
                record.setdefault(k, v)
        elif section == "UserData":
            for inner in child:
                for elem in inner:
                    record.setdefault(_local_name(elem.tag), elem.text)

    return record


def parse_evtx_file(path: str | Path) -> tuple[list[NormalizedEvent], IngestStats]:
    """Parse a .evtx file into NormalizedEvent instances, skipping corrupt records."""
    file_path = Path(path)
    stats = IngestStats(source_file=str(file_path))
    events: list[NormalizedEvent] = []

    with Evtx(str(file_path)) as evtx:
        for record in evtx.records():
            stats.total_records += 1
            try:
                xml_str = record.xml()
                raw_dict = _xml_to_dict(xml_str)
            except (ET.ParseError, ValueError, KeyError, UnicodeDecodeError, OSError):
                stats.skipped += 1
                continue

            norm = normalize_event(raw_dict, source_file=str(file_path))
            if norm is None:
                stats.skipped += 1
                continue

            events.append(norm)
            stats.ingested += 1
            stats.event_id_counts[norm.event_id] = stats.event_id_counts.get(norm.event_id, 0) + 1

    return events, stats
