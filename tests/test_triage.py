"""Tests for Milestone 6: correlation windowing, explainable scoring, and verdicts."""

from __future__ import annotations

from pathlib import Path

from hosthunt.config import load_config
from hosthunt.models import Alert, EnrichmentResult, ExtractedIOC, NormalizedEvent
from hosthunt.triage import correlate_alerts, triage_incidents

ROOT_DIR = Path(__file__).resolve().parent.parent


def _alert(
    aid: int,
    ts: str,
    host: str = "WS-01",
    severity: str = "high",
    technique: str = "T1204.002",
    rule_title: str = "Office Spawning Shell",
    guid: str = "{p-child}",
    parent_guid: str = "{p-word}",
    chain: list[str] | None = None,
    image: str = r"C:\Windows\System32\powershell.exe",
    cmd: str = "powershell.exe -NoP",
) -> Alert:
    return Alert(
        id=aid,
        rule_id=f"rule-{aid}",
        rule_title=rule_title,
        severity=severity,
        technique_id=technique,
        description="Test rule",
        false_positives=["Admin scripts"],
        event_id=aid,
        sysmon_event_id=1,
        timestamp=ts,
        host=host,
        user="CORP\\alice",
        process_guid=guid,
        parent_process_guid=parent_guid,
        image=image,
        command_line=cmd,
        process_chain=chain or ["explorer.exe", "WINWORD.EXE", "powershell.exe"],
    )


def test_correlation_windowing_splits_outside_30_minutes() -> None:
    events = [
        NormalizedEvent(
            id=1,
            timestamp="2024-05-01T10:00:00Z",
            host="WS-01",
            event_id=1,
            process_guid="{p-word}",
            parent_process_guid="{p-exp}",
            image=r"C:\Office\WINWORD.EXE",
        ),
        NormalizedEvent(
            id=2,
            timestamp="2024-05-01T10:10:00Z",
            host="WS-01",
            event_id=1,
            process_guid="{p-ps}",
            parent_process_guid="{p-word}",
            image=r"C:\Windows\System32\powershell.exe",
        ),
        NormalizedEvent(
            id=3,
            timestamp="2024-05-01T10:45:00Z",
            host="WS-01",
            event_id=1,
            process_guid="{p-cert}",
            parent_process_guid="{p-word}",
            image=r"C:\Windows\System32\certutil.exe",
        ),
    ]
    alerts = [
        _alert(1, "2024-05-01T10:00:00Z", guid="{p-word}", parent_guid="{p-exp}"),
        _alert(2, "2024-05-01T10:10:00Z", guid="{p-ps}", parent_guid="{p-word}"),
        _alert(3, "2024-05-01T10:45:00Z", guid="{p-cert}", parent_guid="{p-word}"),
    ]

    clusters = correlate_alerts(alerts, events, window_minutes=30)
    assert len(clusters) == 2
    assert len(clusters[0].alerts) == 2
    assert len(clusters[1].alerts) == 1


def test_scoring_weights_and_verdict_thresholds() -> None:
    cfg = load_config(ROOT_DIR / "config.yaml", root_dir=ROOT_DIR)
    events = [
        NormalizedEvent(
            id=1,
            timestamp="2024-05-01T10:00:00Z",
            host="WS-01",
            event_id=1,
            process_guid="{p-1}",
            parent_process_guid="{p-word}",
            image=r"C:\Windows\System32\powershell.exe",
        ),
        NormalizedEvent(
            id=2,
            timestamp="2024-05-01T10:01:00Z",
            host="WS-02",
            event_id=1,
            process_guid="{p-2}",
            parent_process_guid="{p-exp}",
            image=r"C:\Windows\System32\svchost.exe",
        ),
        NormalizedEvent(
            id=3,
            timestamp="2024-05-01T10:02:00Z",
            host="WS-03",
            event_id=1,
            process_guid="{p-3}",
            parent_process_guid="{p-exp}",
            image=r"C:\Windows\System32\schtasks.exe",
        ),
    ]

    # Incident 1: high(40) + malicious IOC(30) + multi_technique(15) + office_root(10) = 95 -> escalate
    al1a = _alert(1, "2024-05-01T10:00:00Z", host="WS-01", severity="high", technique="T1204.002", guid="{p-1}")
    al1b = _alert(1, "2024-05-01T10:00:05Z", host="WS-01", severity="medium", technique="T1105", guid="{p-1}")
    al1b.id = 101

    # Incident 2: medium(25) + allowlist(-20) = 5 -> benign
    al2 = _alert(
        2,
        "2024-05-01T10:01:00Z",
        host="WS-02",
        severity="medium",
        technique="T1547.001",
        guid="{p-2}",
        parent_guid="{p-exp}",
        chain=["explorer.exe", "svchost.exe"],
        image=r"C:\Windows\System32\svchost.exe",
    )

    # Incident 3: medium(25) + multi_technique? no (1 technique), + browser root(10) = 35 -> suspicious
    al3 = _alert(
        3,
        "2024-05-01T10:02:00Z",
        host="WS-03",
        severity="medium",
        technique="T1053.005",
        guid="{p-3}",
        parent_guid="{p-exp}",
        chain=["explorer.exe", "chrome.exe", "schtasks.exe"],
        image=r"C:\Windows\System32\schtasks.exe",
    )

    iocs = [ExtractedIOC(ioc_type="ip", value="185.220.101.45", event_id=1, host="WS-01")]
    enr = {
        ("ip", "185.220.101.45"): EnrichmentResult(
            ioc_type="ip",
            value="185.220.101.45",
            verdict="malicious",
            source="offline_mock",
            reason="C2 server",
        )
    }

    incidents = triage_incidents([al1a, al1b, al2, al3], events, iocs, enr, cfg)
    by_host = {inc.host: inc for inc in incidents}

    inc1 = by_host["WS-01"]
    assert inc1.score == 95
    assert inc1.verdict == "escalate"
    assert {r.factor for r in inc1.score_reasons} == {
        "base_severity",
        "malicious_ioc",
        "multi_technique",
        "office_or_browser_root",
    }

    inc2 = by_host["WS-02"]
    assert inc2.score == 5
    assert inc2.verdict == "benign"
    assert any(r.factor == "allowlist_match" and r.points == -20 for r in inc2.score_reasons)

    inc3 = by_host["WS-03"]
    assert inc3.score == 35
    assert inc3.verdict == "suspicious"


def test_verdict_exact_boundaries_29_30_and_59_60() -> None:
    from hosthunt.config import HostHuntConfig

    for score_val, expected_verdict in [
        (29, "benign"),
        (30, "suspicious"),
        (59, "suspicious"),
        (60, "escalate"),
    ]:
        cfg = HostHuntConfig(
            raw={
                "database": {"path": ":memory:"},
                "rules": {"dir": "rules", "generated_dir": "rules/generated"},
                "reports": {"dir": "reports"},
                "enrichment": {"cache_ttl_hours": 24, "timeout_seconds": 10, "virustotal_min_interval_seconds": 15.5},
                "correlation": {"window_minutes": 30},
                "scoring": {
                    "severity_weights": {"low": score_val, "medium": 25, "high": 40, "critical": 60},
                    "malicious_ioc_bonus": 30,
                    "multi_technique_bonus": 15,
                    "office_or_browser_root_bonus": 10,
                    "allowlist_penalty": -20,
                },
                "verdicts": {"benign_max": 29, "suspicious_max": 59},
                "allowlist": {"processes": [], "command_lines": [], "users": []},
            }
        )
        ev = NormalizedEvent(
            id=1,
            timestamp="2024-05-01T10:00:00Z",
            host="WS-BOUND",
            event_id=1,
            process_guid="{p-b}",
            image=r"C:\Windows\System32\cmd.exe",
        )
        al = _alert(
            1,
            "2024-05-01T10:00:00Z",
            host="WS-BOUND",
            severity="low",
            technique="T1053.005",
            guid="{p-b}",
            parent_guid="{p-root}",
            chain=["cmd.exe"],
            image=r"C:\Windows\System32\cmd.exe",
        )
        incidents = triage_incidents([al], [ev], [], {}, cfg)
        assert len(incidents) == 1
        assert incidents[0].score == score_val
        assert incidents[0].verdict == expected_verdict
