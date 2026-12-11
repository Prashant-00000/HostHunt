"""Explainable incident scoring and deterministic verdict assignment."""

from __future__ import annotations

import re
from typing import Any

from hosthunt.config import HostHuntConfig
from hosthunt.enrich.extractor import extract_iocs_from_event
from hosthunt.models import (
    Alert,
    EnrichmentResult,
    ExtractedIOC,
    Incident,
    NormalizedEvent,
    ScoreReason,
)
from hosthunt.triage.correlator import AlertCluster, correlate_alerts

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_OFFICE_APPS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "msaccess.exe",
    "mspub.exe",
}
_BROWSERS = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "iexplore.exe",
    "opera.exe",
}
_OS_SHELL_PREFIXES = {"userinit.exe", "explorer.exe", "winlogon.exe", "svchost.exe", "services.exe"}


def _split_techniques(alerts: list[Alert]) -> list[str]:
    ordered: list[str] = []
    for al in alerts:
        for part in al.technique_id.split(","):
            t = part.strip().upper()
            if t and t != "UNKNOWN" and t not in ordered:
                ordered.append(t)
    return ordered


def _has_office_or_browser_root(process_chain: list[str]) -> str | None:
    """Return the matching Office/browser process if the chain starts from one.

    Skips generic Windows session launchers (userinit.exe, explorer.exe) at the
    very front of the chain so explorer.exe -> winword.exe -> powershell.exe counts
    as starting from an Office app.
    """
    if not process_chain:
        return None
    idx = 0
    while idx < len(process_chain) - 1 and process_chain[idx].lower() in _OS_SHELL_PREFIXES:
        idx += 1
    root = process_chain[idx].lower()
    if root in _OFFICE_APPS or root in _BROWSERS:
        return process_chain[idx]
    return None


def _check_allowlist(alerts: list[Alert], cfg: HostHuntConfig) -> str | None:
    al_cfg = cfg.allowlist or {}
    proc_rules = al_cfg.get("processes") or []
    cmd_rules = al_cfg.get("command_lines") or []
    user_rules = al_cfg.get("users") or []

    for alert in alerts:
        img = (alert.image or "").lower()
        cmd = (alert.command_line or "").lower()
        usr = (alert.user or "").lower()

        for rule in proc_rules:
            reason = rule.get("reason", "Allowlisted process")
            if "image_endswith" in rule and img.endswith(rule["image_endswith"].lower()):
                return reason
            if "image_equals" in rule and img == rule["image_equals"].lower():
                return reason
            if "image_contains" in rule and rule["image_contains"].lower() in img:
                return reason

        for rule in cmd_rules:
            reason = rule.get("reason", "Allowlisted command line")
            if "contains" in rule and rule["contains"].lower() in cmd:
                return reason
            if "re" in rule and re.search(rule["re"], alert.command_line or "", re.IGNORECASE):
                return reason

        for rule in user_rules:
            reason = rule.get("reason", "Allowlisted user")
            if "equals" in rule and usr == rule["equals"].lower():
                return reason
            if "contains" in rule and rule["contains"].lower() in usr:
                return reason

    return None


def _verdict_for_score(score: int, cfg: HostHuntConfig) -> str:
    if score <= cfg.benign_max:
        return "benign"
    if score <= cfg.suspicious_max:
        return "suspicious"
    return "escalate"


def score_incident(
    cluster: AlertCluster,
    cfg: HostHuntConfig,
    events_by_id: dict[int, NormalizedEvent],
    iocs_by_event: dict[int, list[ExtractedIOC]],
    enrichment_map: dict[tuple[str, str], EnrichmentResult],
) -> Incident:
    """Compute explainable score and deterministic verdict for a correlated alert cluster."""
    alerts = cluster.alerts
    reasons: list[ScoreReason] = []

    # 1. Base severity from highest-severity alert
    top_alert = max(alerts, key=lambda a: _SEVERITY_RANK.get(a.severity.lower(), 0))
    sev = top_alert.severity.lower()
    base_pts = cfg.severity_weights.get(sev, cfg.severity_weights.get("medium", 25))
    reasons.append(
        ScoreReason(
            factor="base_severity",
            points=base_pts,
            detail=f"Highest alert severity is '{sev}' ({top_alert.rule_title})",
        )
    )

    # Gather IOCs from incident events (DB extracted or live fallback)
    incident_ioc_map: dict[tuple[str, str], dict[str, Any]] = {}
    for al in alerts:
        ev_iocs = list(iocs_by_event.get(al.event_id, []))
        if not ev_iocs and al.event_id in events_by_id:
            ev_iocs = extract_iocs_from_event(events_by_id[al.event_id])
        for ioc in ev_iocs:
            key = (ioc.ioc_type.lower(), ioc.value)
            enr = enrichment_map.get(key)
            incident_ioc_map[key] = {
                "ioc_type": ioc.ioc_type,
                "value": ioc.value,
                "verdict": enr.verdict if enr else "unknown",
                "source": enr.source if enr else "un-enriched",
                "reason": enr.reason if enr else "Not yet enriched",
            }

    incident_iocs = list(incident_ioc_map.values())
    malicious_iocs = [x for x in incident_iocs if x["verdict"] == "malicious"]
    if malicious_iocs:
        bonus = cfg.malicious_ioc_bonus
        first_mal = malicious_iocs[0]
        reasons.append(
            ScoreReason(
                factor="malicious_ioc",
                points=bonus,
                detail=f"Malicious threat-intel match: {first_mal['ioc_type']}={first_mal['value']} ({first_mal['source']}: {first_mal['reason']})",
            )
        )

    # 2. Multi-technique bonus
    techniques = _split_techniques(alerts)
    if len(techniques) >= 2:
        bonus = cfg.multi_technique_bonus
        reasons.append(
            ScoreReason(
                factor="multi_technique",
                points=bonus,
                detail=f"{len(techniques)} distinct ATT&CK techniques observed ({', '.join(techniques)})",
            )
        )

    # 3. Office/browser root bonus
    longest_chain: list[str] = []
    for al in alerts:
        if len(al.process_chain) > len(longest_chain):
            longest_chain = list(al.process_chain)

    root_app = _has_office_or_browser_root(longest_chain)
    if root_app:
        bonus = cfg.office_or_browser_root_bonus
        reasons.append(
            ScoreReason(
                factor="office_or_browser_root",
                points=bonus,
                detail=f"Process chain originated from Office/browser application ({root_app})",
            )
        )

    # 4. Allowlist penalty
    allowlist_reason = _check_allowlist(alerts, cfg)
    if allowlist_reason:
        penalty = cfg.allowlist_penalty
        reasons.append(
            ScoreReason(
                factor="allowlist_match",
                points=penalty,
                detail=f"Matched allowlist entry: {allowlist_reason}",
            )
        )

    total_score = max(0, sum(r.points for r in reasons))
    verdict = _verdict_for_score(total_score, cfg)

    decoded_cmds: list[str] = []
    fp_notes: list[str] = []
    users: list[str] = []
    for al in alerts:
        if al.decoded_command and al.decoded_command not in decoded_cmds:
            decoded_cmds.append(al.decoded_command)
        for note in al.false_positives:
            if note not in fp_notes:
                fp_notes.append(note)
        if al.user and al.user not in users:
            users.append(al.user)

    title = f"[{verdict.upper()}] {top_alert.rule_title} on {cluster.host}"
    if len(alerts) > 1:
        title += f" (+{len(alerts) - 1} correlated alert{'s' if len(alerts) > 2 else ''})"

    return Incident(
        incident_key=cluster.incident_key,
        title=title,
        host=cluster.host,
        user=users[0] if users else None,
        start_time=cluster.start_time,
        end_time=cluster.end_time,
        score=total_score,
        verdict=verdict,
        score_reasons=reasons,
        techniques=techniques,
        alert_ids=[al.id for al in alerts if al.id is not None],
        process_chain=longest_chain,
        iocs=incident_iocs,
        decoded_commands=decoded_cmds,
        false_positive_notes=fp_notes,
    )


def triage_incidents(
    alerts: list[Alert],
    events: list[NormalizedEvent],
    iocs: list[ExtractedIOC],
    enrichment_map: dict[tuple[str, str], EnrichmentResult],
    cfg: HostHuntConfig,
) -> list[Incident]:
    """Correlate alerts and score every resulting incident."""
    clusters = correlate_alerts(alerts, events, window_minutes=cfg.correlation_window_minutes)
    events_by_id = {ev.id: ev for ev in events if ev.id is not None}
    iocs_by_event: dict[int, list[ExtractedIOC]] = {}
    for ioc in iocs:
        if ioc.event_id is not None:
            iocs_by_event.setdefault(ioc.event_id, []).append(ioc)

    incidents = [
        score_incident(cl, cfg, events_by_id, iocs_by_event, enrichment_map)
        for cl in clusters
    ]
    incidents.sort(key=lambda inc: (-inc.score, inc.start_time))
    return incidents
