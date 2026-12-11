"""SQLite storage layer for HostHunt."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

from hosthunt.models import (
    Alert,
    EnrichmentResult,
    ExtractedIOC,
    Incident,
    IngestStats,
    NormalizedEvent,
    ScoreReason,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    process_guid TEXT,
    parent_process_guid TEXT,
    image TEXT,
    parent_image TEXT,
    command_line TEXT,
    parent_command_line TEXT,
    user TEXT,
    hashes_json TEXT NOT NULL DEFAULT '{}',
    target_image TEXT,
    granted_access TEXT,
    target_object TEXT,
    details TEXT,
    dest_ip TEXT,
    dest_port INTEGER,
    dest_hostname TEXT,
    raw_json TEXT NOT NULL DEFAULT '{}',
    source_file TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_proc_guid ON events(process_guid);
CREATE INDEX IF NOT EXISTS idx_events_parent_guid ON events(parent_process_guid);
CREATE INDEX IF NOT EXISTS idx_events_event_id ON events(event_id);

CREATE TABLE IF NOT EXISTS ingest_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file TEXT NOT NULL,
    total_records INTEGER NOT NULL,
    ingested INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    event_id_counts_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    rule_title TEXT NOT NULL,
    severity TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    description TEXT NOT NULL,
    false_positives_json TEXT NOT NULL DEFAULT '[]',
    event_id INTEGER NOT NULL,
    sysmon_event_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    process_guid TEXT,
    parent_process_guid TEXT,
    image TEXT,
    command_line TEXT,
    decoded_command TEXT,
    process_chain_json TEXT NOT NULL DEFAULT '[]',
    matched_fields_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE,
    UNIQUE(rule_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_host_ts ON alerts(host, timestamp);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    event_id INTEGER,
    host TEXT,
    timestamp TEXT,
    context TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_unique
    ON iocs(ioc_type, value, source, COALESCE(event_id, -1));

CREATE TABLE IF NOT EXISTS ioc_cache (
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    verdict TEXT NOT NULL,
    source TEXT NOT NULL,
    reason TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (ioc_type, value)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_key TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    score_reasons_json TEXT NOT NULL DEFAULT '[]',
    techniques_json TEXT NOT NULL DEFAULT '[]',
    alert_ids_json TEXT NOT NULL DEFAULT '[]',
    process_chain_json TEXT NOT NULL DEFAULT '[]',
    iocs_json TEXT NOT NULL DEFAULT '[]',
    decoded_commands_json TEXT NOT NULL DEFAULT '[]',
    false_positive_notes_json TEXT NOT NULL DEFAULT '[]',
    report_path TEXT,
    llm_summary TEXT
);
"""


class Storage:
    """SQLite persistence wrapper for HostHunt."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.init_schema()

    def init_schema(self) -> None:
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Events & Ingest Runs
    # ------------------------------------------------------------------
    def insert_events(self, events: list[NormalizedEvent]) -> list[int]:
        ids: list[int] = []
        cur = self.conn.cursor()
        for ev in events:
            cur.execute(
                """
                INSERT INTO events (
                    timestamp, host, event_id, process_guid, parent_process_guid,
                    image, parent_image, command_line, parent_command_line, user,
                    hashes_json, target_image, granted_access, target_object, details,
                    dest_ip, dest_port, dest_hostname, raw_json, source_file
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.timestamp,
                    ev.host,
                    ev.event_id,
                    ev.process_guid,
                    ev.parent_process_guid,
                    ev.image,
                    ev.parent_image,
                    ev.command_line,
                    ev.parent_command_line,
                    ev.user,
                    json.dumps(ev.hashes, sort_keys=True),
                    ev.target_image,
                    ev.granted_access,
                    ev.target_object,
                    ev.details,
                    ev.dest_ip,
                    ev.dest_port,
                    ev.dest_hostname,
                    json.dumps(ev.raw),
                    ev.source_file,
                ),
            )
            ev.id = cur.lastrowid
            if ev.id is not None:
                ids.append(ev.id)
        self.conn.commit()
        return ids

    def record_ingest_run(self, stats: IngestStats) -> None:
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.conn.execute(
            """
            INSERT INTO ingest_runs (
                source_file, total_records, ingested, skipped, event_id_counts_json, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                stats.source_file,
                stats.total_records,
                stats.ingested,
                stats.skipped,
                json.dumps(stats.event_id_counts),
                now,
            ),
        )
        self.conn.commit()

    def _row_to_event(self, row: sqlite3.Row) -> NormalizedEvent:
        return NormalizedEvent(
            id=row["id"],
            timestamp=row["timestamp"],
            host=row["host"],
            event_id=row["event_id"],
            process_guid=row["process_guid"],
            parent_process_guid=row["parent_process_guid"],
            image=row["image"],
            parent_image=row["parent_image"],
            command_line=row["command_line"],
            parent_command_line=row["parent_command_line"],
            user=row["user"],
            hashes=json.loads(row["hashes_json"] or "{}"),
            target_image=row["target_image"],
            granted_access=row["granted_access"],
            target_object=row["target_object"],
            details=row["details"],
            dest_ip=row["dest_ip"],
            dest_port=row["dest_port"],
            dest_hostname=row["dest_hostname"],
            raw=json.loads(row["raw_json"] or "{}"),
            source_file=row["source_file"],
        )

    def get_events(self, host: str | None = None, event_id: int | None = None) -> list[NormalizedEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if host:
            clauses.append("host = ?")
            params.append(host)
        if event_id is not None:
            clauses.append("event_id = ?")
            params.append(event_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM events {where} ORDER BY timestamp ASC, id ASC",
            params,
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_event_by_id(self, event_id: int) -> NormalizedEvent | None:
        row = self.conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return self._row_to_event(row) if row else None

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def upsert_alerts(self, alerts: list[Alert]) -> list[int]:
        ids: list[int] = []
        cur = self.conn.cursor()
        for al in alerts:
            cur.execute(
                """
                INSERT INTO alerts (
                    rule_id, rule_title, severity, technique_id, description,
                    false_positives_json, event_id, sysmon_event_id, timestamp, host,
                    user, process_guid, parent_process_guid, image, command_line,
                    decoded_command, process_chain_json, matched_fields_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_id, event_id) DO UPDATE SET
                    rule_title = excluded.rule_title,
                    severity = excluded.severity,
                    technique_id = excluded.technique_id,
                    description = excluded.description,
                    false_positives_json = excluded.false_positives_json,
                    decoded_command = excluded.decoded_command,
                    process_chain_json = excluded.process_chain_json,
                    matched_fields_json = excluded.matched_fields_json
                """,
                (
                    al.rule_id,
                    al.rule_title,
                    al.severity,
                    al.technique_id,
                    al.description,
                    json.dumps(al.false_positives),
                    al.event_id,
                    al.sysmon_event_id,
                    al.timestamp,
                    al.host,
                    al.user,
                    al.process_guid,
                    al.parent_process_guid,
                    al.image,
                    al.command_line,
                    al.decoded_command,
                    json.dumps(al.process_chain),
                    json.dumps(al.matched_fields),
                ),
            )
            row = cur.execute(
                "SELECT id FROM alerts WHERE rule_id = ? AND event_id = ?",
                (al.rule_id, al.event_id),
            ).fetchone()
            if row:
                al.id = int(row["id"])
                ids.append(al.id)
        self.conn.commit()
        return ids

    def _row_to_alert(self, row: sqlite3.Row) -> Alert:
        return Alert(
            id=row["id"],
            rule_id=row["rule_id"],
            rule_title=row["rule_title"],
            severity=row["severity"],
            technique_id=row["technique_id"],
            description=row["description"],
            false_positives=json.loads(row["false_positives_json"] or "[]"),
            event_id=row["event_id"],
            sysmon_event_id=row["sysmon_event_id"],
            timestamp=row["timestamp"],
            host=row["host"],
            user=row["user"],
            process_guid=row["process_guid"],
            parent_process_guid=row["parent_process_guid"],
            image=row["image"],
            command_line=row["command_line"],
            decoded_command=row["decoded_command"],
            process_chain=json.loads(row["process_chain_json"] or "[]"),
            matched_fields=json.loads(row["matched_fields_json"] or "{}"),
        )

    def get_alerts(self, host: str | None = None) -> list[Alert]:
        if host:
            rows = self.conn.execute(
                "SELECT * FROM alerts WHERE host = ? ORDER BY timestamp ASC, id ASC",
                (host,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM alerts ORDER BY timestamp ASC, id ASC"
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    # ------------------------------------------------------------------
    # IOCs & Enrichment Cache
    # ------------------------------------------------------------------
    def insert_iocs(self, iocs: list[ExtractedIOC]) -> int:
        inserted = 0
        cur = self.conn.cursor()
        for ioc in iocs:
            cur.execute(
                """
                INSERT OR IGNORE INTO iocs (
                    ioc_type, value, source, event_id, host, timestamp, context
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ioc.ioc_type,
                    ioc.value,
                    ioc.source,
                    ioc.event_id,
                    ioc.host,
                    ioc.timestamp,
                    ioc.context,
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
        self.conn.commit()
        return inserted

    def get_iocs(self, source: str | None = None) -> list[ExtractedIOC]:
        if source:
            rows = self.conn.execute(
                "SELECT * FROM iocs WHERE source = ? ORDER BY id ASC", (source,)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM iocs ORDER BY id ASC").fetchall()
        return [
            ExtractedIOC(
                id=r["id"],
                ioc_type=r["ioc_type"],
                value=r["value"],
                source=r["source"],
                event_id=r["event_id"],
                host=r["host"],
                timestamp=r["timestamp"],
                context=r["context"],
            )
            for r in rows
        ]

    def get_cached_enrichment(
        self, ioc_type: str, value: str, ttl_hours: float = 24.0
    ) -> EnrichmentResult | None:
        row = self.conn.execute(
            "SELECT * FROM ioc_cache WHERE ioc_type = ? AND value = ?",
            (ioc_type, value),
        ).fetchone()
        if not row:
            return None
        checked_at = row["checked_at"]
        try:
            ts = datetime.fromisoformat(checked_at)
            if datetime.now(UTC) - ts > timedelta(hours=ttl_hours):
                return None
        except ValueError:
            return None

        return EnrichmentResult(
            ioc_type=row["ioc_type"],
            value=row["value"],
            verdict=row["verdict"],
            source=row["source"],
            reason=row["reason"],
            cached=True,
            checked_at=checked_at,
        )

    def save_enrichment(self, result: EnrichmentResult) -> None:
        now = result.checked_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.conn.execute(
            """
            INSERT INTO ioc_cache (ioc_type, value, verdict, source, reason, checked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(ioc_type, value) DO UPDATE SET
                verdict = excluded.verdict,
                source = excluded.source,
                reason = excluded.reason,
                checked_at = excluded.checked_at
            """,
            (result.ioc_type, result.value, result.verdict, result.source, result.reason, now),
        )
        self.conn.commit()

    def get_all_enrichments(self) -> dict[tuple[str, str], EnrichmentResult]:
        rows = self.conn.execute("SELECT * FROM ioc_cache").fetchall()
        out: dict[tuple[str, str], EnrichmentResult] = {}
        for r in rows:
            out[(r["ioc_type"], r["value"])] = EnrichmentResult(
                ioc_type=r["ioc_type"],
                value=r["value"],
                verdict=r["verdict"],
                source=r["source"],
                reason=r["reason"],
                cached=True,
                checked_at=r["checked_at"],
            )
        return out

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------
    def replace_incidents(self, incidents: list[Incident]) -> list[int]:
        self.conn.execute("DELETE FROM incidents")
        ids: list[int] = []
        cur = self.conn.cursor()
        for inc in incidents:
            cur.execute(
                """
                INSERT INTO incidents (
                    incident_key, title, host, user, start_time, end_time,
                    score, verdict, score_reasons_json, techniques_json,
                    alert_ids_json, process_chain_json, iocs_json,
                    decoded_commands_json, false_positive_notes_json,
                    report_path, llm_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc.incident_key,
                    inc.title,
                    inc.host,
                    inc.user,
                    inc.start_time,
                    inc.end_time,
                    inc.score,
                    inc.verdict,
                    json.dumps([{"factor": r.factor, "points": r.points, "detail": r.detail} for r in inc.score_reasons]),
                    json.dumps(inc.techniques),
                    json.dumps(inc.alert_ids),
                    json.dumps(inc.process_chain),
                    json.dumps(inc.iocs),
                    json.dumps(inc.decoded_commands),
                    json.dumps(inc.false_positive_notes),
                    inc.report_path,
                    inc.llm_summary,
                ),
            )
            inc.id = cur.lastrowid
            if inc.id is not None:
                ids.append(inc.id)
        self.conn.commit()
        return ids

    def update_incident_report(self, incident_id: int, report_path: str, llm_summary: str | None = None) -> None:
        self.conn.execute(
            "UPDATE incidents SET report_path = ?, llm_summary = ? WHERE id = ?",
            (report_path, llm_summary, incident_id),
        )
        self.conn.commit()

    def _row_to_incident(self, row: sqlite3.Row) -> Incident:
        reasons_raw = json.loads(row["score_reasons_json"] or "[]")
        reasons = [ScoreReason(factor=x["factor"], points=x["points"], detail=x["detail"]) for x in reasons_raw]
        return Incident(
            id=row["id"],
            incident_key=row["incident_key"],
            title=row["title"],
            host=row["host"],
            user=row["user"],
            start_time=row["start_time"],
            end_time=row["end_time"],
            score=row["score"],
            verdict=row["verdict"],
            score_reasons=reasons,
            techniques=json.loads(row["techniques_json"] or "[]"),
            alert_ids=json.loads(row["alert_ids_json"] or "[]"),
            process_chain=json.loads(row["process_chain_json"] or "[]"),
            iocs=json.loads(row["iocs_json"] or "[]"),
            decoded_commands=json.loads(row["decoded_commands_json"] or "[]"),
            false_positive_notes=json.loads(row["false_positive_notes_json"] or "[]"),
            report_path=row["report_path"],
            llm_summary=row["llm_summary"],
        )

    def get_incidents(self, verdict: str | None = None) -> list[Incident]:
        if verdict:
            rows = self.conn.execute(
                "SELECT * FROM incidents WHERE verdict = ? ORDER BY score DESC, id ASC",
                (verdict,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM incidents ORDER BY score DESC, id ASC"
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def get_incident_by_id(self, incident_id: int) -> Incident | None:
        row = self.conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(row) if row else None

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------
    def get_stats(self) -> dict[str, Any]:
        events_count = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alerts_count = self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        iocs_count = self.conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        cache_count = self.conn.execute("SELECT COUNT(*) FROM ioc_cache").fetchone()[0]
        incidents_count = self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

        verdict_rows = self.conn.execute(
            "SELECT verdict, COUNT(*) as cnt FROM incidents GROUP BY verdict"
        ).fetchall()
        verdict_counts = {r["verdict"]: r["cnt"] for r in verdict_rows}

        ev_rows = self.conn.execute(
            "SELECT event_id, COUNT(*) as cnt FROM events GROUP BY event_id ORDER BY event_id"
        ).fetchall()
        event_id_counts = {int(r["event_id"]): int(r["cnt"]) for r in ev_rows}

        skipped_total = self.conn.execute(
            "SELECT COALESCE(SUM(skipped), 0) FROM ingest_runs"
        ).fetchone()[0]

        return {
            "events": events_count,
            "skipped_records": skipped_total,
            "event_id_counts": event_id_counts,
            "alerts": alerts_count,
            "iocs": iocs_count,
            "enrichment_cache": cache_count,
            "incidents": incidents_count,
            "verdicts": verdict_counts,
        }
