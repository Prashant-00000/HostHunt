"""Tests for Milestone 1: normalized schema, parsers, and SQLite storage."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hosthunt.ingest.evtx_parser import parse_evtx_file
from hosthunt.ingest.json_parser import parse_json_file
from hosthunt.ingest.normalizer import normalize_event, parse_hashes
from hosthunt.models import EnrichmentResult, ExtractedIOC
from hosthunt.storage import Storage

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_hashes() -> None:
    parsed = parse_hashes("MD5=abc123, SHA256=deadbeef, IMPHASH=cafe")
    assert parsed == {"MD5": "abc123", "SHA256": "deadbeef", "IMPHASH": "cafe"}
    assert parse_hashes(None) == {}


def test_json_parser_handles_sysmon_events_and_skips_bad_lines() -> None:
    events, stats = parse_json_file(FIXTURES / "sysmon_sample.jsonl")
    assert stats.total_records == 8
    assert stats.ingested == 6
    assert stats.skipped == 2
    assert stats.event_id_counts == {1: 2, 3: 1, 10: 1, 11: 1, 13: 1}

    # Verify nested Winlogbeat record normalized properly
    ev1 = events[1]
    assert ev1.event_id == 1
    assert ev1.host == "WS-FIN-01"
    assert ev1.timestamp == "2024-05-01T10:01:00.000000Z"
    assert ev1.image.endswith("WINWORD.EXE")
    assert ev1.hashes["SHA256"] == "b" * 64

    # Verify Event 10 Source* mapping
    ev10 = events[3]
    assert ev10.event_id == 10
    assert ev10.process_guid == "{11111111-1111-1111-1111-000000000003}"
    assert ev10.target_image.endswith("lsass.exe")
    assert ev10.granted_access == "0x1010"

    # Verify Event 11 TargetFilename -> target_object
    ev11 = events[4]
    assert ev11.event_id == 11
    assert ev11.target_object.endswith("payload.dll")


def test_non_sysmon_event_id_1_is_skipped() -> None:
    ev = normalize_event(
        {
            "EventID": 1,
            "Channel": "System",
            "Provider": "Microsoft-Windows-Kernel-General",
            "TimeCreated": "2024-05-01T10:00:00Z",
            "Computer": "HOST1",
        }
    )
    assert ev is None


def test_evtx_parser_parses_xml_and_skips_corrupt_record(tmp_path: Path) -> None:
    good_xml = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Sysmon"/>
        <EventID>1</EventID>
        <TimeCreated SystemTime="2024-05-01 12:00:00.123456"/>
        <Computer>DC-01</Computer>
      </System>
      <EventData>
        <Data Name="UtcTime">2024-05-01 12:00:00.123</Data>
        <Data Name="ProcessGuid">{aaaa-1111}</Data>
        <Data Name="ParentProcessGuid">{aaaa-0000}</Data>
        <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="CommandLine">cmd.exe /c whoami</Data>
        <Data Name="User">CORP\\admin</Data>
        <Data Name="Hashes">MD5=00112233</Data>
      </EventData>
    </Event>
    """.strip()

    bad_record = SimpleNamespace(xml=lambda: "<Event><broken")
    good_record = SimpleNamespace(xml=lambda: good_xml)

    class FakeEvtx:
        def __init__(self, _path: str) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            pass

        def records(self):
            return [good_record, bad_record]

    dummy_evtx = tmp_path / "sample.evtx"
    dummy_evtx.write_bytes(b"ElfFile\x00")

    with patch("hosthunt.ingest.evtx_parser.Evtx", FakeEvtx):
        events, stats = parse_evtx_file(dummy_evtx)

    assert stats.total_records == 2
    assert stats.ingested == 1
    assert stats.skipped == 1
    assert events[0].host == "DC-01"
    assert events[0].command_line == "cmd.exe /c whoami"
    assert events[0].hashes == {"MD5": "00112233"}


def test_storage_roundtrip_and_cache(tmp_path: Path) -> None:
    events, stats = parse_json_file(FIXTURES / "sysmon_sample.jsonl")
    db_path = tmp_path / "test.db"

    with Storage(db_path) as db:
        ids = db.insert_events(events)
        db.record_ingest_run(stats)
        assert len(ids) == 6

        loaded = db.get_events(host="WS-FIN-01")
        assert len(loaded) == 6
        assert loaded[0].hashes["MD5"] == "11111111111111111111111111111111"

        inserted_iocs = db.insert_iocs(
            [
                ExtractedIOC(ioc_type="ip", value="198.51.100.44", event_id=ids[2], host="WS-FIN-01"),
                ExtractedIOC(ioc_type="ip", value="198.51.100.44", event_id=ids[2], host="WS-FIN-01"),
            ]
        )
        assert inserted_iocs == 1

        db.save_enrichment(
            EnrichmentResult(
                ioc_type="ip",
                value="198.51.100.44",
                verdict="malicious",
                source="mock",
                reason="Known C2",
            )
        )
        cached = db.get_cached_enrichment("ip", "198.51.100.44", ttl_hours=24)
        assert cached is not None
        assert cached.verdict == "malicious"
        assert cached.cached is True

        summary = db.get_stats()
        assert summary["events"] == 6
        assert summary["skipped_records"] == 2


def test_json_array_single_object_and_zip_parsing(tmp_path: Path) -> None:
    import json
    import zipfile

    # JSON array with one corrupt item
    arr_path = tmp_path / "array.json"
    arr_path.write_text(
        json.dumps(
            [
                {"UtcTime": "2024-05-01 10:00:00", "Hostname": "H1", "EventID": 1, "Image": "cmd.exe"},
                {"Hostname": "H1"},  # unparseable
            ]
        ),
        encoding="utf-8",
    )
    _evs_a, st_a = parse_json_file(arr_path)
    assert st_a.total_records == 2
    assert st_a.ingested == 1
    assert st_a.skipped == 1

    # Single pretty-printed JSON object
    obj_path = tmp_path / "single.json"
    obj_path.write_text(
        json.dumps({"UtcTime": "2024-05-01 10:00:00", "Hostname": "H2", "EventID": 3, "DestinationIp": "8.8.8.8"}, indent=2),
        encoding="utf-8",
    )
    evs_o, st_o = parse_json_file(obj_path)
    assert st_o.ingested == 1
    assert evs_o[0].dest_ip == "8.8.8.8"

    # Zipped JSONL
    zip_path = tmp_path / "otrf.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "logs.jsonl",
            '{"UtcTime":"2024-05-01 10:00:00","Hostname":"H3","EventID":1,"Image":"powershell.exe"}\nbad_json\n',
        )
    evs_z, st_z = parse_json_file(zip_path)
    assert st_z.ingested == 1
    assert st_z.skipped == 1
    assert evs_z[0].host == "H3"
