"""Tests for Milestone 8: Typer CLI commands and end-to-end pipeline."""

from __future__ import annotations

from pathlib import Path

import yaml
from typer.testing import CliRunner

from hosthunt.cli import app

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures"
ROOT_DIR = Path(__file__).resolve().parent.parent


def test_cli_full_pipeline_and_ioc_import(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.yaml"
    db_path = tmp_path / "data" / "hosthunt.db"
    gen_dir = tmp_path / "rules" / "generated"
    rep_dir = tmp_path / "reports"

    cfg_data = {
        "database": {"path": str(db_path)},
        "rules": {"dir": str(ROOT_DIR / "rules"), "generated_dir": str(gen_dir)},
        "reports": {"dir": str(rep_dir)},
        "enrichment": {"cache_ttl_hours": 24, "prefer_offline_when_no_keys": True},
        "correlation": {"window_minutes": 30},
    }
    cfg_path.write_text(yaml.safe_dump(cfg_data), encoding="utf-8")

    # 1. Full pipeline run
    res_run = runner.invoke(
        app,
        ["run", str(FIXTURES / "sysmon_sample.jsonl"), "--offline", "--config", str(cfg_path)],
    )
    assert res_run.exit_code == 0, res_run.output
    assert "Pipeline complete:" in res_run.output
    assert "ingested=6" in res_run.output

    # Verify reports generated
    reports = list(rep_dir.glob("*.md"))
    assert len(reports) >= 1

    # 2. Stats command
    res_stats = runner.invoke(app, ["stats", "--config", str(cfg_path)])
    assert res_stats.exit_code == 0, res_stats.output
    assert "Events stored" in res_stats.output

    # 3. IOC import & retro-hunt
    ioc_file = tmp_path / "iocs.txt"
    ioc_file.write_text("evil-c2[.]example[.]com\n", encoding="utf-8")
    res_ioc = runner.invoke(app, ["ioc", "import", str(ioc_file), "--config", str(cfg_path)])
    assert res_ioc.exit_code == 0, res_ioc.output
    assert "Imported" in res_ioc.output
    assert "Retro-hunt matches:" in res_ioc.output
    assert (gen_dir / "imported_domains.yml").exists()

    # 4. Hunt command
    res_hunt = runner.invoke(app, ["hunt", "--config", str(cfg_path)])
    assert res_hunt.exit_code == 0, res_hunt.output
    assert "Hunt complete:" in res_hunt.output


def test_cli_individual_pipeline_subcommands(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.yaml"
    db_path = tmp_path / "data" / "step_by_step.db"
    gen_dir = tmp_path / "rules" / "generated"
    rep_dir = tmp_path / "reports"

    cfg_path.write_text(
        yaml.safe_dump(
            {
                "database": {"path": str(db_path)},
                "rules": {"dir": str(ROOT_DIR / "rules"), "generated_dir": str(gen_dir)},
                "reports": {"dir": str(rep_dir)},
                "enrichment": {"cache_ttl_hours": 24, "prefer_offline_when_no_keys": True},
                "correlation": {"window_minutes": 30},
            }
        ),
        encoding="utf-8",
    )

    r1 = runner.invoke(app, ["ingest", str(FIXTURES / "sysmon_sample.jsonl"), "--config", str(cfg_path)])
    assert r1.exit_code == 0, r1.output
    assert "Ingested 6 event(s)" in r1.output

    r2 = runner.invoke(app, ["detect", "--config", str(cfg_path)])
    assert r2.exit_code == 0, r2.output
    assert "Detections:" in r2.output

    r3 = runner.invoke(app, ["enrich", "--offline", "--config", str(cfg_path)])
    assert r3.exit_code == 0, r3.output
    assert "Enriched" in r3.output

    r4 = runner.invoke(app, ["triage", "--config", str(cfg_path)])
    assert r4.exit_code == 0, r4.output
    assert "Triage complete:" in r4.output

    r5 = runner.invoke(app, ["report", "--config", str(cfg_path)])
    assert r5.exit_code == 0, r5.output
    assert "Generated" in r5.output
    assert len(list(rep_dir.glob("*.md"))) >= 1
