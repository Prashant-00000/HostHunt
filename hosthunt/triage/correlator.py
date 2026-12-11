"""Correlate alerts by host and process tree within a configurable time window."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from hosthunt.detect.process_tree import ProcessTree
from hosthunt.models import Alert, NormalizedEvent


def _parse_ts(ts: str) -> datetime:
    cleaned = ts.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass
class AlertCluster:
    """Intermediate correlated cluster of alerts before scoring."""

    incident_key: str
    host: str
    root_key: str
    start_time: str
    end_time: str
    alerts: list[Alert]


def correlate_alerts(
    alerts: list[Alert],
    events: list[NormalizedEvent],
    window_minutes: int = 30,
) -> list[AlertCluster]:
    """Group alerts by (host, process_tree_root) within window_minutes."""
    if not alerts:
        return []

    tree = ProcessTree(events)
    events_by_id = {ev.id: ev for ev in events if ev.id is not None}

    sorted_alerts = sorted(alerts, key=lambda a: (a.timestamp, a.id or 0))
    window = timedelta(minutes=window_minutes)

    # Buckets keyed by (host_lower, root_key) -> list of AlertCluster
    buckets: dict[tuple[str, str], list[AlertCluster]] = {}

    for alert in sorted_alerts:
        ev = events_by_id.get(alert.event_id)
        if ev is not None:
            root_key = tree.get_root_key(ev)
            if not alert.process_chain:
                alert.process_chain = tree.get_ancestry_names(ev)
        else:
            fallback_ev = NormalizedEvent(
                id=alert.event_id,
                timestamp=alert.timestamp,
                host=alert.host,
                event_id=alert.sysmon_event_id,
                process_guid=alert.process_guid,
                parent_process_guid=alert.parent_process_guid,
                image=alert.image,
                command_line=alert.command_line,
                user=alert.user,
            )
            root_key = tree.get_root_key(fallback_ev)

        group_id = (alert.host.lower(), root_key)
        al_dt = _parse_ts(alert.timestamp)

        group_clusters = buckets.setdefault(group_id, [])
        placed = False
        for cluster in group_clusters:
            start_dt = _parse_ts(cluster.start_time)
            if al_dt - start_dt <= window:
                cluster.alerts.append(alert)
                cluster.end_time = max(cluster.end_time, alert.timestamp)
                placed = True
                break

        if not placed:
            seq = len(group_clusters) + 1
            inc_key = f"{alert.host.lower()}::{root_key}::{seq}"
            group_clusters.append(
                AlertCluster(
                    incident_key=inc_key,
                    host=alert.host,
                    root_key=root_key,
                    start_time=alert.timestamp,
                    end_time=alert.timestamp,
                    alerts=[alert],
                )
            )

    all_clusters: list[AlertCluster] = []
    for cl_list in buckets.values():
        all_clusters.extend(cl_list)

    all_clusters.sort(key=lambda c: c.start_time)
    return all_clusters
