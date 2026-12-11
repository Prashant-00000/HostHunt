"""Typer CLI entrypoint for HostHunt."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from hosthunt.config import HostHuntConfig, load_config
from hosthunt.ioc import import_and_hunt, retro_hunt
from hosthunt.pipeline import run_detect, run_enrich, run_ingest, run_report, run_triage
from hosthunt.storage import Storage

app = typer.Typer(
    name="hosthunt",
    help="HostHunt: Endpoint threat triage tool and mini-MDR analyst workflow.",
    no_args_is_help=True,
)
ioc_app = typer.Typer(help="Operationalize threat-intel IOCs and retro-hunt telemetry.")
app.add_typer(ioc_app, name="ioc")

console = Console()

ConfigOption = Annotated[Path | None, typer.Option("--config", "-c", help="Path to config.yaml")]


def _ctx_config(config_path: Path | None) -> HostHuntConfig:
    return load_config(config_path=config_path)


@app.command()
def ingest(
    path: Annotated[Path, typer.Argument(help="Path to a .evtx/.json/.jsonl file or directory.")],
    config: ConfigOption = None,
) -> None:
    """Ingest and normalize Windows Sysmon telemetry into SQLite."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        stats_list = run_ingest(path, db)
    if not stats_list:
        console.print("[yellow]No supported .evtx or .json/.jsonl files found.[/yellow]")
        raise typer.Exit(code=1)

    total_ingested = sum(s.ingested for s in stats_list)
    total_skipped = sum(s.skipped for s in stats_list)
    console.print(
        f"[green]Ingested {total_ingested} event(s)[/green] across {len(stats_list)} file(s) (skipped {total_skipped})."
    )
    for s in stats_list:
        console.print(f"  - {s.source_file}: ingested={s.ingested}, skipped={s.skipped}, event_ids={s.event_id_counts}")


@app.command()
def detect(config: ConfigOption = None) -> None:
    """Run Sigma-subset detection rules and reconstruct process trees."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        alerts = run_detect(db, cfg)

    console.print(f"[bold]Detections:[/bold] {len(alerts)} alert(s) generated.")
    if alerts:
        table = Table(title="Alerts")
        table.add_column("Timestamp")
        table.add_column("Host")
        table.add_column("Severity")
        table.add_column("ATT&CK")
        table.add_column("Rule")
        table.add_column("Process Chain")
        for a in alerts[:25]:
            table.add_row(
                a.timestamp,
                a.host,
                a.severity,
                a.technique_id,
                a.rule_title,
                " -> ".join(a.process_chain),
            )
        console.print(table)


@app.command()
def enrich(
    offline: Annotated[bool, typer.Option("--offline", help="Force offline mock threat-intel provider.")] = False,
    config: ConfigOption = None,
) -> None:
    """Extract IOCs from stored events and enrich via threat intelligence."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        results = run_enrich(db, cfg, force_offline=offline)

    console.print(f"[bold]Enriched {len(results)} unique IOC(s).[/bold]")
    if results:
        table = Table(title="Threat Intelligence Enrichment")
        table.add_column("Type")
        table.add_column("Value")
        table.add_column("Verdict")
        table.add_column("Source")
        table.add_column("Cached")
        table.add_column("Reason")
        for r in results[:30]:
            table.add_row(r.ioc_type, r.value, r.verdict, r.source, str(r.cached), r.reason)
        console.print(table)


@app.command()
def triage(config: ConfigOption = None) -> None:
    """Correlate alerts into incidents and compute explainable scores and verdicts."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        incidents = run_triage(db, cfg)

    console.print(f"[bold]Triage complete:[/bold] {len(incidents)} incident(s).")
    if incidents:
        table = Table(title="Triage Queue")
        table.add_column("ID", justify="right")
        table.add_column("Verdict")
        table.add_column("Score", justify="right")
        table.add_column("Host")
        table.add_column("ATT&CK")
        table.add_column("Reasons")
        for inc in incidents:
            reasons_txt = "; ".join(f"{r.factor}({r.points:+d})" for r in inc.score_reasons)
            table.add_row(
                str(inc.id or "-"),
                inc.verdict.upper(),
                str(inc.score),
                inc.host,
                ", ".join(inc.techniques),
                reasons_txt,
            )
        console.print(table)


@app.command()
def report(
    llm_summary: Annotated[
        bool,
        typer.Option("--llm-summary", help="Add 3-4 sentence Groq AI summary when GROQ_API_KEY is set."),
    ] = False,
    config: ConfigOption = None,
) -> None:
    """Write one Markdown analyst escalation report per incident."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        paths = run_report(db, cfg, llm_summary=llm_summary)

    console.print(f"[green]Generated {len(paths)} report(s)[/green] in {cfg.reports_dir}:")
    for p in paths:
        console.print(f"  - {p}")


@ioc_app.command("import")
def ioc_import(
    file: Annotated[Path, typer.Argument(help="File containing plain IOCs or threat-report text.")],
    config: ConfigOption = None,
) -> None:
    """Refang, deduplicate, store IOCs, generate Sigma rules, and retro-hunt stored events."""
    if not file.exists():
        console.print(f"[red]IOC file not found:[/red] {file}")
        raise typer.Exit(code=1)

    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        summary = import_and_hunt(file, storage=db, generated_dir=cfg.generated_rules_dir)

    console.print(
        f"[green]Imported {len(summary.imported_iocs)} IOC(s)[/green] ({summary.newly_stored_count} new). "
        f"Generated {len(summary.generated_rule_files)} Sigma rule file(s)."
    )
    for rf in summary.generated_rule_files:
        console.print(f"  - Rule: {rf}")

    console.print(f"[bold]Retro-hunt matches:[/bold] {len(summary.matches)}")
    if summary.matches:
        table = Table(title="Retro-Hunt Matches")
        table.add_column("Timestamp")
        table.add_column("Host")
        table.add_column("Rule")
        table.add_column("Image")
        table.add_column("Command Line")
        for m in summary.matches:
            table.add_row(m.timestamp, m.host, m.rule_title, m.image or "", m.command_line or "")
        console.print(table)


@app.command()
def hunt(config: ConfigOption = None) -> None:
    """Retro-hunt all stored events against core and generated Sigma rules."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        matches = retro_hunt(db, cfg.rules_dir, cfg.generated_rules_dir)

    console.print(f"[bold]Hunt complete:[/bold] {len(matches)} match(es) across stored telemetry.")
    for m in matches[:25]:
        console.print(f"  - [{m.timestamp}] {m.host} | {m.rule_title} | {' -> '.join(m.process_chain)}")


@app.command()
def run(
    path: Annotated[Path, typer.Argument(help="Path to Sysmon .evtx/.json/.jsonl file or directory.")],
    offline: Annotated[bool, typer.Option("--offline", help="Force offline mock threat-intel provider.")] = False,
    llm_summary: Annotated[
        bool,
        typer.Option("--llm-summary", help="Include Groq LLM summary if key is set."),
    ] = False,
    reset: Annotated[bool, typer.Option("--reset", help="Delete existing SQLite DB before running.")] = False,
    config: ConfigOption = None,
) -> None:
    """Execute the full MDR pipeline: ingest -> detect -> enrich -> triage -> report."""
    cfg = _ctx_config(config)
    if reset and cfg.db_path.exists():
        cfg.db_path.unlink()

    with Storage(cfg.db_path) as db:
        ingest_stats = run_ingest(path, db)
        alerts = run_detect(db, cfg)
        enriched = run_enrich(db, cfg, force_offline=offline)
        incidents = run_triage(db, cfg)
        reports = run_report(db, cfg, llm_summary=llm_summary)

    total_ingested = sum(s.ingested for s in ingest_stats)
    total_skipped = sum(s.skipped for s in ingest_stats)
    console.print(
        f"[bold green]Pipeline complete:[/bold green] "
        f"ingested={total_ingested} (skipped={total_skipped}), "
        f"alerts={len(alerts)}, enriched_iocs={len(enriched)}, "
        f"incidents={len(incidents)}, reports={len(reports)}"
    )
    for inc in incidents:
        console.print(f"  - #{inc.id} [{inc.verdict.upper()} | score={inc.score}] {inc.host}: {inc.title}")


@app.command()
def stats(config: ConfigOption = None) -> None:
    """Show HostHunt SQLite database statistics."""
    cfg = _ctx_config(config)
    with Storage(cfg.db_path) as db:
        data = db.get_stats()

    table = Table(title="HostHunt Database Statistics")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Events stored", str(data["events"]))
    table.add_row("Skipped records", str(data["skipped_records"]))
    table.add_row("Event ID breakdown", str(data["event_id_counts"]))
    table.add_row("Alerts", str(data["alerts"]))
    table.add_row("IOCs stored", str(data["iocs"]))
    table.add_row("Enrichment cache entries", str(data["enrichment_cache"]))
    table.add_row("Incidents", str(data["incidents"]))
    table.add_row("Incident verdicts", str(data["verdicts"]))
    console.print(table)
