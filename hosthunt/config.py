"""Configuration loader for HostHunt."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

DEFAULT_CONFIG: dict[str, Any] = {
    "database": {"path": "data/hosthunt.db"},
    "rules": {"dir": "rules", "generated_dir": "rules/generated"},
    "reports": {"dir": "reports"},
    "enrichment": {
        "cache_ttl_hours": 24,
        "timeout_seconds": 10,
        "virustotal_min_interval_seconds": 15.5,
        "prefer_offline_when_no_keys": True,
    },
    "correlation": {"window_minutes": 30},
    "scoring": {
        "severity_weights": {
            "low": 10,
            "medium": 25,
            "high": 40,
            "critical": 60,
        },
        "malicious_ioc_bonus": 30,
        "multi_technique_bonus": 15,
        "office_or_browser_root_bonus": 10,
        "allowlist_penalty": -20,
    },
    "verdicts": {"benign_max": 29, "suspicious_max": 59},
    "allowlist": {"processes": [], "command_lines": [], "users": []},
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


@dataclass
class HostHuntConfig:
    """Typed wrapper around config.yaml and environment variables."""

    raw: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_CONFIG))
    root_dir: Path = field(default_factory=Path.cwd)

    @property
    def db_path(self) -> Path:
        p = Path(self.raw["database"]["path"])
        return p if p.is_absolute() else self.root_dir / p

    @property
    def rules_dir(self) -> Path:
        p = Path(self.raw["rules"]["dir"])
        return p if p.is_absolute() else self.root_dir / p

    @property
    def generated_rules_dir(self) -> Path:
        p = Path(self.raw["rules"]["generated_dir"])
        return p if p.is_absolute() else self.root_dir / p

    @property
    def reports_dir(self) -> Path:
        p = Path(self.raw["reports"]["dir"])
        return p if p.is_absolute() else self.root_dir / p

    @property
    def cache_ttl_hours(self) -> float:
        return float(self.raw["enrichment"]["cache_ttl_hours"])

    @property
    def timeout_seconds(self) -> float:
        return float(self.raw["enrichment"]["timeout_seconds"])

    @property
    def vt_min_interval(self) -> float:
        return float(self.raw["enrichment"]["virustotal_min_interval_seconds"])

    @property
    def correlation_window_minutes(self) -> int:
        return int(self.raw["correlation"]["window_minutes"])

    @property
    def severity_weights(self) -> dict[str, int]:
        return {k.lower(): int(v) for k, v in self.raw["scoring"]["severity_weights"].items()}

    @property
    def malicious_ioc_bonus(self) -> int:
        return int(self.raw["scoring"]["malicious_ioc_bonus"])

    @property
    def multi_technique_bonus(self) -> int:
        return int(self.raw["scoring"]["multi_technique_bonus"])

    @property
    def office_or_browser_root_bonus(self) -> int:
        return int(self.raw["scoring"]["office_or_browser_root_bonus"])

    @property
    def allowlist_penalty(self) -> int:
        return int(self.raw["scoring"]["allowlist_penalty"])

    @property
    def benign_max(self) -> int:
        return int(self.raw["verdicts"]["benign_max"])

    @property
    def suspicious_max(self) -> int:
        return int(self.raw["verdicts"]["suspicious_max"])

    @property
    def allowlist(self) -> dict[str, list[dict[str, str]]]:
        return self.raw.get("allowlist", {"processes": [], "command_lines": [], "users": []})


def load_config(config_path: str | Path | None = None, root_dir: str | Path | None = None) -> HostHuntConfig:
    """Load config.yaml and .env variables."""
    resolved_root = Path(root_dir) if root_dir else Path.cwd()
    load_dotenv(dotenv_path=resolved_root / ".env", override=False)

    path = Path(config_path) if config_path else resolved_root / "config.yaml"
    data = dict(DEFAULT_CONFIG)
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        if isinstance(loaded, dict):
            data = _deep_merge(DEFAULT_CONFIG, loaded)

    # Allow env override for database path in tests/containers
    env_db = os.getenv("HOSTHUNT_DB_PATH")
    if env_db:
        data["database"]["path"] = env_db

    return HostHuntConfig(raw=data, root_dir=resolved_root)
