"""JSON, JSONL, and zipped-JSONL Sysmon telemetry parser."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from hosthunt.ingest.normalizer import normalize_event
from hosthunt.models import IngestStats, NormalizedEvent


def _parse_lines_or_json(
    lines_iter: Iterable[str],
    source_file: str,
) -> tuple[list[NormalizedEvent], IngestStats]:
    stats = IngestStats(source_file=source_file)
    events: list[NormalizedEvent] = []

    first_non_empty: str | None = None
    buffered_lines: list[str] = []
    mode: str | None = None  # "jsonl" | "array" | "single_obj"

    for raw_line in lines_iter:
        stripped = raw_line.strip()
        if not stripped:
            continue

        if mode is None:
            first_non_empty = stripped
            if first_non_empty.startswith("["):
                mode = "array"
                buffered_lines.append(raw_line)
                continue
            else:
                # Try parsing first line as standalone JSON object (JSONL)
                try:
                    obj = json.loads(stripped)
                    mode = "jsonl"
                    stats.total_records += 1
                    _ingest_record(obj, source_file, events, stats)
                    continue
                except json.JSONDecodeError:
                    # Could be multi-line pretty JSON object OR corrupt JSONL line
                    mode = "maybe_multiline"
                    buffered_lines.append(raw_line)
                    continue

        if mode in ("array", "maybe_multiline"):
            buffered_lines.append(raw_line)
            continue

        # Streaming JSONL mode
        stats.total_records += 1
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            stats.skipped += 1
            continue
        _ingest_record(obj, source_file, events, stats)

    if mode == "array":
        whole = "\n".join(buffered_lines)
        try:
            loaded = json.loads(whole)
            if isinstance(loaded, list):
                stats.total_records = len(loaded)
                for rec in loaded:
                    _ingest_record(rec, source_file, events, stats)
            else:
                stats.total_records = 1
                stats.skipped = 1
        except json.JSONDecodeError:
            stats.total_records = 1
            stats.skipped = 1
    elif mode == "maybe_multiline":
        whole = "\n".join(buffered_lines).strip()
        try:
            loaded = json.loads(whole)
            if isinstance(loaded, list):
                stats.total_records = len(loaded)
                for rec in loaded:
                    _ingest_record(rec, source_file, events, stats)
            else:
                stats.total_records = 1
                _ingest_record(loaded, source_file, events, stats)
        except json.JSONDecodeError:
            # Fall back to line-by-line JSONL so corrupt lines are skipped & counted
            for line in buffered_lines:
                s = line.strip()
                if not s:
                    continue
                stats.total_records += 1
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError:
                    stats.skipped += 1
                    continue
                _ingest_record(obj, source_file, events, stats)

    return events, stats


def _ingest_record(
    rec: Any,
    source_file: str,
    events: list[NormalizedEvent],
    stats: IngestStats,
) -> None:
    if isinstance(rec, list):
        stats.total_records += len(rec) - 1
        for item in rec:
            _ingest_record(item, source_file, events, stats)
        return
    if not isinstance(rec, dict):
        stats.skipped += 1
        return
    norm = normalize_event(rec, source_file=source_file)
    if norm is None:
        stats.skipped += 1
        return
    events.append(norm)
    stats.ingested += 1
    stats.event_id_counts[norm.event_id] = stats.event_id_counts.get(norm.event_id, 0) + 1


def parse_json_file(path: str | Path) -> tuple[list[NormalizedEvent], IngestStats]:
    """Parse a JSON array, single JSON object, JSONL file, or .zip containing JSON/JSONL.

    Skips and counts unparseable lines/records instead of crashing.
    """
    file_path = Path(path)
    if file_path.suffix.lower() == ".zip":
        combined_events: list[NormalizedEvent] = []
        combined_stats = IngestStats(source_file=str(file_path))
        with zipfile.ZipFile(file_path, "r") as zf:
            for member in zf.namelist():
                if not member.lower().endswith((".json", ".jsonl", ".ndjson")):
                    continue
                with zf.open(member, "r") as raw_fh:
                    text_fh = io.TextIOWrapper(raw_fh, encoding="utf-8", errors="replace")
                    evs, st = _parse_lines_or_json(text_fh, f"{file_path}!{member}")
                    combined_events.extend(evs)
                    combined_stats.total_records += st.total_records
                    combined_stats.ingested += st.ingested
                    combined_stats.skipped += st.skipped
                    for eid, cnt in st.event_id_counts.items():
                        combined_stats.event_id_counts[eid] = (
                            combined_stats.event_id_counts.get(eid, 0) + cnt
                        )
        return combined_events, combined_stats

    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        return _parse_lines_or_json(fh, str(file_path))
