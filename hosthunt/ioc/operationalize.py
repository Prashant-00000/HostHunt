"""Auto-generate Sigma rules from imported IOCs and retro-hunt stored telemetry."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from hosthunt.detect import DetectionEngine
from hosthunt.ioc.refang import parse_iocs_from_text
from hosthunt.models import Alert, ExtractedIOC
from hosthunt.storage import Storage


@dataclass
class ImportHuntSummary:
    imported_iocs: list[ExtractedIOC]
    newly_stored_count: int
    generated_rule_files: list[Path]
    matches: list[Alert] = field(default_factory=list)


def _merge_rule_values(path: Path, new_values: list[str]) -> list[str]:
    existing: list[str] = []
    if path.exists():
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            det = loaded.get("detection") or {}
            for k, v in det.items():
                if k == "condition" or not isinstance(v, dict):
                    continue
                for val in v.values():
                    if isinstance(val, list):
                        existing.extend(str(x) for x in val)
                break
        except (yaml.YAMLError, OSError, AttributeError):
            existing = []

    merged: list[str] = []
    seen: set[str] = set()
    for val in [*existing, *new_values]:
        norm = val.strip()
        if norm and norm not in seen:
            seen.add(norm)
            merged.append(norm)
    return merged


def _write_sigma_yaml(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        yaml.safe_dump(payload, fh, sort_keys=False)


def generate_sigma_rules(iocs: list[ExtractedIOC], output_dir: str | Path) -> list[Path]:
    """Generate/update Sigma-subset rules in rules/generated/ for hashes, IPs, domains, and URLs."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    hashes = [i.value for i in iocs if i.ioc_type in {"md5", "sha1", "sha256"}]
    ips = [i.value for i in iocs if i.ioc_type == "ip"]
    domains = [i.value for i in iocs if i.ioc_type == "domain"]
    urls = [i.value for i in iocs if i.ioc_type == "url"]

    if hashes:
        p = out_dir / "imported_hashes.yml"
        vals = _merge_rule_values(p, hashes)
        _write_sigma_yaml(
            p,
            {
                "id": "hh-ioc-imported-hashes",
                "title": "Threat Intel IOC Match - Imported File Hashes",
                "status": "experimental",
                "level": "high",
                "description": "Auto-generated rule matching imported malicious MD5/SHA1/SHA256 hashes.",
                "tags": ["attack.execution", "attack.t1204"],
                "falsepositives": ["Shared dual-use utilities present in external threat reports."],
                "detection": {
                    "selection": {"Hashes|contains": vals},
                    "condition": "selection",
                },
            },
        )
        written.append(p)

    if ips:
        p = out_dir / "imported_ips.yml"
        vals = _merge_rule_values(p, ips)
        _write_sigma_yaml(
            p,
            {
                "id": "hh-ioc-imported-ips",
                "title": "Threat Intel IOC Match - Imported Malicious IPs",
                "status": "experimental",
                "level": "high",
                "description": "Auto-generated rule matching imported malicious public IP addresses.",
                "tags": ["attack.command_and_control", "attack.t1071"],
                "falsepositives": ["Shared cloud/CDN IPs repurposed after threat reporting."],
                "detection": {
                    "selection_dest_ip": {"DestinationIp": vals},
                    "selection_cmdline": {"CommandLine|contains": vals},
                    "condition": "1 of selection*",
                },
            },
        )
        written.append(p)

    if domains:
        p = out_dir / "imported_domains.yml"
        vals = _merge_rule_values(p, domains)
        _write_sigma_yaml(
            p,
            {
                "id": "hh-ioc-imported-domains",
                "title": "Threat Intel IOC Match - Imported Malicious Domains",
                "status": "experimental",
                "level": "high",
                "description": "Auto-generated rule matching imported malicious domains in telemetry.",
                "tags": ["attack.command_and_control", "attack.t1071.001"],
                "falsepositives": ["Legitimate subdomains on shared hosting platforms."],
                "detection": {
                    "selection_dest_host": {"DestinationHostname|contains": vals},
                    "selection_cmdline": {"CommandLine|contains": vals},
                    "selection_details": {"Details|contains": vals},
                    "condition": "1 of selection*",
                },
            },
        )
        written.append(p)

    if urls:
        p = out_dir / "imported_urls.yml"
        vals = _merge_rule_values(p, urls)
        _write_sigma_yaml(
            p,
            {
                "id": "hh-ioc-imported-urls",
                "title": "Threat Intel IOC Match - Imported Malicious URLs",
                "status": "experimental",
                "level": "high",
                "description": "Auto-generated rule matching imported malicious URLs in command lines or registry details.",
                "tags": ["attack.command_and_control", "attack.t1105"],
                "falsepositives": ["Security analysts inspecting threat indicators on endpoints."],
                "detection": {
                    "selection_cmdline": {"CommandLine|contains": vals},
                    "selection_details": {"Details|contains": vals},
                    "condition": "1 of selection*",
                },
            },
        )
        written.append(p)

    return written


def retro_hunt(storage: Storage, *rules_dirs: str | Path) -> list[Alert]:
    """Evaluate rules (typically rules/generated/ or all rules/) across all stored events."""
    events = storage.get_events()
    if not events:
        return []
    engine = DetectionEngine.from_dirs(*rules_dirs)
    alerts = engine.evaluate_events(events)
    if alerts:
        storage.upsert_alerts(alerts)
    return alerts


def import_and_hunt(
    file_path: str | Path,
    storage: Storage,
    generated_dir: str | Path,
    rules_dir: str | Path | None = None,
) -> ImportHuntSummary:
    """Import IOCs from a plain list or threat-report text, generate Sigma rules, and retro-hunt."""
    raw_text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    iocs = parse_iocs_from_text(raw_text, source="manual_import")
    newly_stored = storage.insert_iocs(iocs)
    rule_files = generate_sigma_rules(iocs, generated_dir)

    # Retro-hunt using the generated IOC rules (and core rules if desired, or focus on IOC rules)
    hunt_dirs: list[str | Path] = [generated_dir]
    if rules_dir and Path(rules_dir) != Path(generated_dir):
        # Hunt with generated rules first so matches reflect the imported IOCs cleanly
        pass
    matches = retro_hunt(storage, *hunt_dirs)

    return ImportHuntSummary(
        imported_iocs=iocs,
        newly_stored_count=newly_stored,
        generated_rule_files=rule_files,
        matches=matches,
    )
