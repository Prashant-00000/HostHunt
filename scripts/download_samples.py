"""Download a curated subset of public recorded Sysmon telemetry (no live malware).

Sources:
- sbousseaden/EVTX-ATTACK-SAMPLES (EVTX files organized by ATT&CK tactic)
- OTRF/Security-Datasets (ZIP archives containing JSONL Sysmon/Winlogbeat logs)
"""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

import httpx

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"

CURATED_SAMPLES: list[dict[str, Any]] = [
    # EVTX-ATTACK-SAMPLES
    {
        "name": "evtx_t1204_002_maldoc_mshta_rundll32",
        "source": "EVTX-ATTACK-SAMPLES",
        "repo_path": "Other/maldoc_mshta_via_shellbrowserwind_rundll32.evtx",
        "url": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master/Other/maldoc_mshta_via_shellbrowserwind_rundll32.evtx",
        "expected_techniques": ["T1204.002", "T1218"],
        "format": "evtx",
    },
    {
        "name": "evtx_t1218_regsvr32_sct",
        "source": "EVTX-ATTACK-SAMPLES",
        "repo_path": "Execution/exec_sysmon_lobin_regsvr32_sct.evtx",
        "url": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master/Execution/exec_sysmon_lobin_regsvr32_sct.evtx",
        "expected_techniques": ["T1218"],
        "format": "evtx",
    },
    {
        "name": "evtx_t1218_t1053_rundll32_mshta_schtask",
        "source": "EVTX-ATTACK-SAMPLES",
        "repo_path": "Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx",
        "url": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master/Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx",
        "expected_techniques": ["T1218", "T1053.005"],
        "format": "evtx",
    },
    {
        "name": "evtx_t1547_001_registry_run_key",
        "source": "EVTX-ATTACK-SAMPLES",
        "repo_path": "Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx",
        "url": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx",
        "expected_techniques": ["T1547.001"],
        "format": "evtx",
    },
    {
        "name": "evtx_t1003_001_lsass_mimikatz",
        "source": "EVTX-ATTACK-SAMPLES",
        "repo_path": "Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx",
        "url": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/raw/master/Credential%20Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx",
        "expected_techniques": ["T1003.001"],
        "format": "evtx",
    },
    # OTRF Security-Datasets
    {
        "name": "otrf_t1059_001_t1027_empire_launcher_vbs",
        "source": "OTRF/Security-Datasets",
        "repo_path": "datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
        "url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
        "expected_techniques": ["T1059.001", "T1027"],
        "format": "otrf_zip",
    },
    {
        "name": "otrf_t1218_empire_regsvr32_sct",
        "source": "OTRF/Security-Datasets",
        "repo_path": "datasets/atomic/windows/defense_evasion/host/empire_launcher_sct_regsvr32.zip",
        "url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows/defense_evasion/host/empire_launcher_sct_regsvr32.zip",
        "expected_techniques": ["T1218"],
        "format": "otrf_zip",
    },
    {
        "name": "otrf_t1547_001_empire_run_keys",
        "source": "OTRF/Security-Datasets",
        "repo_path": "datasets/atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_standard_user.zip",
        "url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_standard_user.zip",
        "expected_techniques": ["T1547.001"],
        "format": "otrf_zip",
    },
    {
        "name": "otrf_t1053_005_empire_schtasks",
        "source": "OTRF/Security-Datasets",
        "repo_path": "datasets/atomic/windows/persistence/host/empire_schtasks_creation_standard_user.zip",
        "url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows/persistence/host/empire_schtasks_creation_standard_user.zip",
        "expected_techniques": ["T1053.005"],
        "format": "otrf_zip",
    },
    {
        "name": "otrf_t1003_001_empire_mimikatz_lsass",
        "source": "OTRF/Security-Datasets",
        "repo_path": "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
        "url": "https://github.com/OTRF/Security-Datasets/raw/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
        "expected_techniques": ["T1003.001"],
        "format": "otrf_zip",
    },
]


def download_all(dest_dir: Path = SAMPLES_DIR, force: bool = False) -> list[dict[str, Any]]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []

    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        for item in CURATED_SAMPLES:
            name = item["name"]
            sample_dir = dest_dir / name
            sample_dir.mkdir(parents=True, exist_ok=True)

            raw_filename = Path(urllib.parse.unquote(item["repo_path"])).name
            raw_path = sample_dir / raw_filename

            if force or not raw_path.exists():
                print(f"Downloading {item['source']}: {item['repo_path']} ...")
                resp = client.get(item["url"])
                resp.raise_for_status()
                raw_path.write_bytes(resp.content)
            else:
                print(f"Cached: {raw_path}")

            local_telemetry_path = raw_path
            manifest.append(
                {
                    "name": name,
                    "source": item["source"],
                    "repo_path": item["repo_path"],
                    "expected_techniques": item["expected_techniques"],
                    "local_path": str(local_telemetry_path.relative_to(dest_dir.parent.parent)),
                }
            )

    manifest_path = dest_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Saved manifest with {len(manifest)} samples to {manifest_path}")
    return manifest


if __name__ == "__main__":
    download_all()
