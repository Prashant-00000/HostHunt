"""Tests for Milestone 9: Streamlit dashboard helpers and AppTest smoke run."""

from __future__ import annotations

from pathlib import Path

import yaml
from streamlit.testing.v1 import AppTest
from typer.testing import CliRunner

from dashboard.app import build_attack_coverage_rows
from hosthunt.cli import app as cli_app

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def test_attack_coverage_rows_include_all_8_rules() -> None:
    rows = build_attack_coverage_rows(ROOT_DIR / "rules")
    techs = {r["Technique ID"] for r in rows}
    expected = {
        "T1204.002",
        "T1059.001",
        "T1027",
        "T1105",
        "T1218",
        "T1547.001",
        "T1053.005",
        "T1003.001",
        "T1071.001",
    }
    assert expected.issubset(techs)


def test_streamlit_dashboard_renders_populated_db(tmp_path: Path, monkeypatch) -> None:
    cfg_path = tmp_path / "config.yaml"
    db_path = tmp_path / "hosthunt.db"
    rep_dir = tmp_path / "reports"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "database": {"path": str(db_path)},
                "rules": {"dir": str(ROOT_DIR / "rules"), "generated_dir": str(tmp_path / "gen")},
                "reports": {"dir": str(rep_dir)},
            }
        ),
        encoding="utf-8",
    )

    res = CliRunner().invoke(
        cli_app,
        ["run", str(FIXTURES / "sysmon_sample.jsonl"), "--offline", "--config", str(cfg_path)],
    )
    assert res.exit_code == 0, res.output

    monkeypatch.setenv("HOSTHUNT_DB_PATH", str(db_path))
    at = AppTest.from_file(str(ROOT_DIR / "dashboard" / "app.py"))
    at.run(timeout=15)
    assert not at.exception
    assert len(at.title) >= 1
    assert "HostHunt" in at.title[0].value
