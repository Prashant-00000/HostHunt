"""Markdown analyst escalation report generator."""

from __future__ import annotations

import re
from pathlib import Path

from hosthunt.models import Alert, Incident

_TECHNIQUE_NAMES: dict[str, str] = {
    "T1204.002": "User Execution: Malicious File",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1027": "Obfuscated Files or Information",
    "T1105": "Ingress Tool Transfer",
    "T1218": "System Binary Proxy Execution",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1071.001": "Application Layer Protocol: Web Protocols",
}


def mitre_attack_url(technique_id: str) -> str:
    tid = technique_id.strip().upper()
    if "." in tid:
        parent, sub = tid.split(".", 1)
        return f"https://attack.mitre.org/techniques/{parent}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tid}/"


def _recommended_actions(incident: Incident) -> list[str]:
    actions: list[str] = []
    techs = set(incident.techniques)

    if incident.verdict == "escalate":
        actions.append(f"**Isolate host `{incident.host}`** from the network via EDR while preserving volatile forensic artifacts.")
    elif incident.verdict == "suspicious":
        actions.append(f"**Verify activity with user `{incident.user or 'unknown'}`** and inspect endpoint telemetry on `{incident.host}`.")
    else:
        actions.append(f"**Low-risk / allowlist-adjusted incident** on `{incident.host}`: confirm expected administrative context and close if benign.")

    if "T1003.001" in techs:
        actions.append(
            f"**Reset credentials immediately** for `{incident.user or 'affected account'}` and any privileged accounts with active sessions on `{incident.host}`; revoke Kerberos TGTs."
        )
    if "T1547.001" in techs or "T1053.005" in techs:
        actions.append("**Eradicate persistence mechanisms**: audit and remove unauthorized `CurrentVersion\\Run` registry entries and scheduled tasks.")
    if "T1059.001" in techs or "T1204.002" in techs or "T1218" in techs:
        actions.append("**Acquire suspicious scripts/attachments** (maldoc, HTA/SCT, or staged PowerShell payload) and check email/web proxy logs for initial delivery.")

    mal_or_susp_iocs = [
        i for i in incident.iocs if i.get("verdict") in {"malicious", "suspicious"}
    ]
    if mal_or_susp_iocs:
        net_iocs = [i["value"] for i in mal_or_susp_iocs if i["ioc_type"] in {"ip", "domain", "url"}]
        hash_iocs = [i["value"] for i in mal_or_susp_iocs if i["ioc_type"] in {"md5", "sha1", "sha256"}]
        if net_iocs:
            actions.append(f"**Block network IOCs** at firewall/DNS/web proxy: {', '.join(f'`{x}`' for x in net_iocs[:10])}.")
        if hash_iocs:
            actions.append(f"**Ban/quarantine file hashes** across EDR: {', '.join(f'`{x}`' for x in hash_iocs[:10])}.")

    actions.append("**Retro-hunt across the fleet** for matching process chains, command lines, and extracted IOCs.")
    return actions


def render_incident_markdown(
    incident: Incident,
    alerts: list[Alert],
    llm_summary: str | None = None,
) -> str:
    """Render a complete analyst-style Markdown escalation report for one incident."""
    lines: list[str] = []
    lines.append(f"# {incident.title}")
    lines.append("")

    if llm_summary:
        lines.append("> **[AI-Generated Summary — Groq LLM]**")
        lines.append(f"> {llm_summary}")
        lines.append("")

    lines.append("## Executive Triage Summary")
    lines.append(f"- **Verdict:** `{incident.verdict.upper()}`")
    lines.append(f"- **Risk Score:** `{incident.score}`")
    lines.append(f"- **Host:** `{incident.host}`")
    lines.append(f"- **User:** `{incident.user or 'unknown'}`")
    lines.append(f"- **Time Window:** `{incident.start_time}` to `{incident.end_time}`")
    lines.append(f"- **Correlated Alerts:** `{len(alerts)}`")
    lines.append("")

    lines.append("### Score Breakdown (Explainable Weights)")
    lines.append("| Factor | Points | Reason |")
    lines.append("| --- | ---: | --- |")
    for reason in incident.score_reasons:
        sign = "+" if reason.points > 0 else ""
        lines.append(f"| `{reason.factor}` | {sign}{reason.points} | {reason.detail} |")
    lines.append("")

    lines.append("## Process Tree")
    chain_str = " -> ".join(incident.process_chain) if incident.process_chain else "unknown"
    lines.append("```text")
    lines.append(chain_str)
    lines.append("```")
    lines.append("")

    lines.append("## Alert Timeline")
    lines.append("| Timestamp | Sysmon EID | Rule | Severity | ATT&CK | Command Line / Target |")
    lines.append("| --- | ---: | --- | --- | --- | --- |")
    for al in sorted(alerts, key=lambda a: (a.timestamp, a.id or 0)):
        cmd_preview = (al.command_line or al.image or "").replace("|", "\\|")
        if len(cmd_preview) > 100:
            cmd_preview = cmd_preview[:97] + "..."
        lines.append(
            f"| `{al.timestamp}` | {al.sysmon_event_id} | {al.rule_title} | {al.severity} | {al.technique_id} | `{cmd_preview}` |"
        )
    lines.append("")

    lines.append("## MITRE ATT&CK Techniques")
    if incident.techniques:
        for tid in incident.techniques:
            tname = _TECHNIQUE_NAMES.get(tid, "MITRE ATT&CK Technique")
            url = mitre_attack_url(tid)
            lines.append(f"- [{tid} — {tname}]({url})")
    else:
        lines.append("- None mapped")
    lines.append("")

    lines.append("## Decoded Commands")
    if incident.decoded_commands:
        for idx, dec in enumerate(incident.decoded_commands, start=1):
            lines.append(f"**Payload {idx}:**")
            lines.append("```powershell")
            lines.append(dec)
            lines.append("```")
    else:
        lines.append("No encoded PowerShell commands detected in this incident.")
    lines.append("")

    lines.append("## Indicators of Compromise (IOCs) & Threat Intel")
    if incident.iocs:
        lines.append("| Type | Indicator | Verdict | Source | Reason |")
        lines.append("| --- | --- | --- | --- | --- |")
        for ioc in incident.iocs:
            lines.append(
                f"| `{ioc['ioc_type']}` | `{ioc['value']}` | **{ioc['verdict']}** | {ioc['source']} | {ioc['reason']} |"
            )
    else:
        lines.append("No external IOCs extracted from incident telemetry.")
    lines.append("")

    lines.append("## Likely False-Positive Considerations")
    if incident.false_positive_notes:
        for note in incident.false_positive_notes:
            lines.append(f"- {note}")
    else:
        lines.append("- Review process ancestry and signed binary provenance against baseline admin activity.")
    lines.append("")

    lines.append("## Recommended Response Actions")
    for idx, act in enumerate(_recommended_actions(incident), start=1):
        lines.append(f"{idx}. {act}")
    lines.append("")

    return "\n".join(lines)


def write_incident_report(
    incident: Incident,
    alerts: list[Alert],
    reports_dir: str | Path,
    llm_summary: str | None = None,
) -> Path:
    """Write a Markdown escalation report for one incident and return the file path."""
    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_host = re.sub(r"[^A-Za-z0-9_.-]+", "_", incident.host)
    inc_num = incident.id if incident.id is not None else 1
    filename = f"incident_{inc_num:03d}_{safe_host}_{incident.verdict}.md"
    path = out_dir / filename
    content = render_incident_markdown(incident, alerts, llm_summary=llm_summary)
    path.write_text(content, encoding="utf-8")
    incident.report_path = str(path)
    incident.llm_summary = llm_summary
    return path
