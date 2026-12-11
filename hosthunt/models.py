"""Core normalized data models for HostHunt."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class NormalizedEvent:
    """Unified Sysmon event schema produced by all parsers."""

    timestamp: str
    host: str
    event_id: int
    process_guid: str | None = None
    parent_process_guid: str | None = None
    image: str | None = None
    parent_image: str | None = None
    command_line: str | None = None
    parent_command_line: str | None = None
    user: str | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    target_image: str | None = None
    granted_access: str | None = None
    target_object: str | None = None
    details: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    dest_hostname: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    id: int | None = None
    source_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert normalized event to a plain dict."""
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "host": self.host,
            "event_id": self.event_id,
            "process_guid": self.process_guid,
            "parent_process_guid": self.parent_process_guid,
            "image": self.image,
            "parent_image": self.parent_image,
            "command_line": self.command_line,
            "parent_command_line": self.parent_command_line,
            "user": self.user,
            "hashes": dict(self.hashes),
            "target_image": self.target_image,
            "granted_access": self.granted_access,
            "target_object": self.target_object,
            "details": self.details,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "dest_hostname": self.dest_hostname,
            "raw": self.raw,
            "source_file": self.source_file,
        }


@dataclass
class IngestStats:
    """Summary of an ingestion run."""

    source_file: str
    total_records: int = 0
    ingested: int = 0
    skipped: int = 0
    event_id_counts: dict[int, int] = field(default_factory=dict)


@dataclass
class Alert:
    """Detection match produced by evaluating a Sigma rule against an event."""

    rule_id: str
    rule_title: str
    severity: str
    technique_id: str
    description: str
    false_positives: list[str]
    event_id: int  # DB primary key of the matched event
    sysmon_event_id: int
    timestamp: str
    host: str
    user: str | None = None
    process_guid: str | None = None
    parent_process_guid: str | None = None
    image: str | None = None
    command_line: str | None = None
    decoded_command: str | None = None
    process_chain: list[str] = field(default_factory=list)
    matched_fields: dict[str, Any] = field(default_factory=dict)
    id: int | None = None


@dataclass
class ExtractedIOC:
    """Indicator of Compromise extracted from telemetry or imported manually."""

    ioc_type: str  # md5, sha1, sha256, ip, domain, url
    value: str
    source: str = "telemetry"  # telemetry or manual_import
    event_id: int | None = None
    host: str | None = None
    timestamp: str | None = None
    context: str | None = None
    id: int | None = None


@dataclass
class EnrichmentResult:
    """Threat intelligence enrichment verdict for an IOC."""

    ioc_type: str
    value: str
    verdict: str  # malicious, suspicious, clean, unknown
    source: str
    reason: str
    cached: bool = False
    checked_at: str | None = None


@dataclass
class ScoreReason:
    """Single explainable factor contributing to an incident score."""

    factor: str
    points: int
    detail: str


@dataclass
class Incident:
    """Correlated group of alerts with explainable score and verdict."""

    incident_key: str
    title: str
    host: str
    user: str | None
    start_time: str
    end_time: str
    score: int
    verdict: str  # benign, suspicious, escalate
    score_reasons: list[ScoreReason]
    techniques: list[str]
    alert_ids: list[int]
    process_chain: list[str]
    iocs: list[dict[str, Any]] = field(default_factory=list)
    decoded_commands: list[str] = field(default_factory=list)
    false_positive_notes: list[str] = field(default_factory=list)
    report_path: str | None = None
    llm_summary: str | None = None
    id: int | None = None
