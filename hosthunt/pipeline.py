"""Shared pipeline orchestration functions used by CLI and evaluation scripts."""

from __future__ import annotations

from pathlib import Path

from hosthunt.config import HostHuntConfig
from hosthunt.detect import DetectionEngine
from hosthunt.enrich import EnrichmentService, extract_iocs_from_events
from hosthunt.ingest import parse_evtx_file, parse_json_file
from hosthunt.models import Alert, EnrichmentResult, Incident, IngestStats
from hosthunt.report import generate_groq_summary, write_incident_report
from hosthunt.storage import Storage
from hosthunt.triage import triage_incidents

SUPPORTED_JSON_EXTS = {".json", ".jsonl", ".ndjson", ".zip"}


def collect_telemetry_files(target: str | Path) -> list[Path]:
    """Collect .evtx and .json/.jsonl/.ndjson files from a file or directory."""
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Telemetry path not found: {p}")
    if p.is_file():
        return [p]
    files: list[Path] = []
    for item in sorted(p.rglob("*")):
        if item.is_file() and (item.suffix.lower() == ".evtx" or item.suffix.lower() in SUPPORTED_JSON_EXTS):
            files.append(item)
    return files


def run_ingest(target: str | Path, storage: Storage) -> list[IngestStats]:
    """Ingest one file or directory of Sysmon telemetry into SQLite."""
    files = collect_telemetry_files(target)
    all_stats: list[IngestStats] = []
    for f in files:
        ext = f.suffix.lower()
        if ext == ".evtx":
            events, stats = parse_evtx_file(f)
        elif ext in SUPPORTED_JSON_EXTS:
            events, stats = parse_json_file(f)
        else:
            continue
        if events:
            storage.insert_events(events)
        storage.record_ingest_run(stats)
        all_stats.append(stats)
    return all_stats


def run_detect(storage: Storage, cfg: HostHuntConfig, include_generated: bool = True) -> list[Alert]:
    """Evaluate Sigma-subset rules against all stored events and persist alerts."""
    events = storage.get_events()
    if not events:
        return []
    dirs = [cfg.rules_dir]
    if include_generated and cfg.generated_rules_dir.exists():
        dirs.append(cfg.generated_rules_dir)
    engine = DetectionEngine.from_dirs(*dirs)
    alerts = engine.evaluate_events(events)
    if alerts:
        storage.upsert_alerts(alerts)
    return alerts


def run_enrich(
    storage: Storage, cfg: HostHuntConfig, force_offline: bool = False
) -> list[EnrichmentResult]:
    """Extract IOCs from stored events and enrich via threat-intel providers + cache."""
    events = storage.get_events()
    extracted = extract_iocs_from_events(events)
    if extracted:
        storage.insert_iocs(extracted)
    all_iocs = storage.get_iocs()
    if not all_iocs:
        return []
    svc = EnrichmentService.from_config(storage, cfg, force_offline=force_offline)
    return svc.enrich_many(all_iocs)


def run_triage(storage: Storage, cfg: HostHuntConfig) -> list[Incident]:
    """Correlate stored alerts, score incidents, and persist them."""
    events = storage.get_events()
    alerts = storage.get_alerts()
    if not alerts:
        storage.replace_incidents([])
        return []
    iocs = storage.get_iocs()
    enrichment_map = storage.get_all_enrichments()
    incidents = triage_incidents(alerts, events, iocs, enrichment_map, cfg)
    storage.replace_incidents(incidents)
    return incidents


def run_report(
    storage: Storage,
    cfg: HostHuntConfig,
    llm_summary: bool = False,
) -> list[Path]:
    """Generate one Markdown escalation report per incident in reports/."""
    incidents = storage.get_incidents()
    if not incidents:
        return []
    alerts_by_id = {a.id: a for a in storage.get_alerts() if a.id is not None}
    written: list[Path] = []
    for inc in incidents:
        inc_alerts = [alerts_by_id[aid] for aid in inc.alert_ids if aid in alerts_by_id]
        summary_text: str | None = None
        if llm_summary:
            summary_text = generate_groq_summary(inc, inc_alerts)
        report_path = write_incident_report(inc, inc_alerts, cfg.reports_dir, llm_summary=summary_text)
        if inc.id is not None:
            storage.update_incident_report(inc.id, str(report_path), llm_summary=summary_text)
        written.append(report_path)
    return written
