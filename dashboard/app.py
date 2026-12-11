"""HostHunt Streamlit Analyst Dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import streamlit as st

from hosthunt.config import HostHuntConfig, load_config
from hosthunt.detect.sigma import load_rules
from hosthunt.report.markdown import mitre_attack_url, render_incident_markdown
from hosthunt.storage import Storage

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


def build_attack_coverage_rows(rules_dir: Path, generated_dir: Path | None = None) -> list[dict[str, Any]]:
    """Build ATT&CK coverage rows from all loaded Sigma rules."""
    rules = load_rules(rules_dir, include_subdirs=False)
    if generated_dir and generated_dir.exists():
        rules.extend(load_rules(generated_dir, include_subdirs=False))

    rows: list[dict[str, Any]] = []
    for rule in rules:
        tids = rule.techniques or ["UNMAPPED"]
        for tid in tids:
            rows.append(
                {
                    "Technique ID": tid,
                    "Technique Name": _TECHNIQUE_NAMES.get(tid, "Threat-Intel / Custom Technique"),
                    "Severity": rule.level.upper(),
                    "Rule Title": rule.title,
                    "Rule ID": rule.rule_id,
                    "False-Positive Note": "; ".join(rule.false_positives) or "N/A",
                    "MITRE Link": mitre_attack_url(tid) if tid != "UNMAPPED" else "",
                }
            )
    return rows


def main(cfg: HostHuntConfig | None = None) -> None:
    st.set_page_config(page_title="HostHunt MDR Triage", layout="wide")
    cfg = cfg or load_config()

    st.title("HostHunt — Mini-MDR Threat Triage Workbench")
    st.caption("Explainable Sysmon detection, IOC enrichment, process tree correlation, and escalation reporting")

    with Storage(cfg.db_path) as db:
        stats = db.get_stats()
        all_incidents = db.get_incidents()
        all_alerts = db.get_alerts()

    alerts_by_id = {a.id: a for a in all_alerts if a.id is not None}

    # Sidebar controls
    st.sidebar.header("Triage Filters")
    verdict_filter = st.sidebar.selectbox(
        "Verdict Filter",
        options=["all", "escalate", "suspicious", "benign"],
        index=0,
    )
    st.sidebar.markdown("---")
    st.sidebar.metric("Events Stored", stats["events"])
    st.sidebar.metric("Alerts", stats["alerts"])
    st.sidebar.metric("IOCs Tracked", stats["iocs"])
    st.sidebar.metric("Cache Entries", stats["enrichment_cache"])

    # KPI summary bar
    verdicts = stats.get("verdicts", {})
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Incidents", stats["incidents"])
    col2.metric("Escalate (>=60)", verdicts.get("escalate", 0))
    col3.metric("Suspicious (30-59)", verdicts.get("suspicious", 0))
    col4.metric("Benign (<30)", verdicts.get("benign", 0))

    tab_queue, tab_coverage = st.tabs(["Alert / Incident Queue", "MITRE ATT&CK Coverage"])

    with tab_queue:
        filtered = (
            all_incidents
            if verdict_filter == "all"
            else [inc for inc in all_incidents if inc.verdict == verdict_filter]
        )
        filtered = sorted(filtered, key=lambda i: (-i.score, i.start_time))

        if not filtered:
            st.info("No incidents match the current filter. Run `hosthunt run <telemetry>` to populate the queue.")
        else:
            queue_rows = [
                {
                    "ID": inc.id,
                    "Score": inc.score,
                    "Verdict": inc.verdict.upper(),
                    "Host": inc.host,
                    "User": inc.user or "unknown",
                    "ATT&CK": ", ".join(inc.techniques),
                    "Alerts": len(inc.alert_ids),
                    "Process Chain": " -> ".join(inc.process_chain),
                    "Start Time": inc.start_time,
                    "Title": inc.title,
                }
                for inc in filtered
            ]
            st.subheader("Incident Triage Queue (Sorted by Score)")
            st.dataframe(queue_rows, use_container_width=True, hide_index=True)

            st.markdown("---")
            st.subheader("Incident Detail")

            labels = {
                inc.id: f"#{inc.id} [{inc.verdict.upper()} | score={inc.score}] {inc.host} — {inc.title}"
                for inc in filtered
            }
            selected_id = st.selectbox(
                "Select Incident to Inspect",
                options=[inc.id for inc in filtered],
                format_func=lambda iid: labels.get(iid, str(iid)),
            )
            inc = next(i for i in filtered if i.id == selected_id)
            inc_alerts = [alerts_by_id[aid] for aid in inc.alert_ids if aid in alerts_by_id]

            if inc.llm_summary:
                st.info(f"**AI-Generated Summary (Groq):** {inc.llm_summary}")

            d1, d2, d3 = st.columns(3)
            d1.markdown(f"**Verdict:** `{inc.verdict.upper()}`  \n**Score:** `{inc.score}`")
            d2.markdown(f"**Host:** `{inc.host}`  \n**User:** `{inc.user or 'unknown'}`")
            d3.markdown(f"**Start:** `{inc.start_time}`  \n**End:** `{inc.end_time}`")

            st.markdown("#### Explainable Score Breakdown")
            st.table(
                [
                    {
                        "Factor": r.factor,
                        "Points": f"{r.points:+d}" if r.points != 0 else "0",
                        "Reason": r.detail,
                    }
                    for r in inc.score_reasons
                ]
            )

            st.markdown("#### Process Tree Ancestry")
            st.code(" -> ".join(inc.process_chain) if inc.process_chain else "unknown", language="text")

            st.markdown("#### Incident Timeline")
            timeline_rows = [
                {
                    "Timestamp": a.timestamp,
                    "Sysmon EID": a.sysmon_event_id,
                    "Rule": a.rule_title,
                    "Severity": a.severity.upper(),
                    "ATT&CK": a.technique_id,
                    "Image": a.image or "",
                    "Command Line": a.command_line or "",
                }
                for a in sorted(inc_alerts, key=lambda x: (x.timestamp, x.id or 0))
            ]
            st.dataframe(timeline_rows, use_container_width=True, hide_index=True)

            if inc.decoded_commands:
                st.markdown("#### Decoded PowerShell Payloads")
                for cmd in inc.decoded_commands:
                    st.code(cmd, language="powershell")

            st.markdown("#### IOCs & Threat Intelligence")
            if inc.iocs:
                st.dataframe(inc.iocs, use_container_width=True, hide_index=True)
            else:
                st.write("No external IOCs extracted for this incident.")

            if inc.false_positive_notes:
                st.markdown("#### False-Positive Notes")
                for note in inc.false_positive_notes:
                    st.write(f"- {note}")

            # Report download
            md_content: str
            if inc.report_path and Path(inc.report_path).exists():
                md_content = Path(inc.report_path).read_text(encoding="utf-8")
            else:
                md_content = render_incident_markdown(inc, inc_alerts, llm_summary=inc.llm_summary)

            st.download_button(
                label="Download Escalation Report (.md)",
                data=md_content,
                file_name=f"incident_{inc.id or 1:03d}_{inc.host}_{inc.verdict}.md",
                mime="text/markdown",
            )

    with tab_coverage:
        st.subheader("MITRE ATT&CK Rule Coverage")
        coverage_rows = build_attack_coverage_rows(cfg.rules_dir, cfg.generated_rules_dir)
        st.dataframe(coverage_rows, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
