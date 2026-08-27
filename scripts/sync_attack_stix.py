#!/usr/bin/env python3
"""
MITRE ATT&CK STIX -> local techniques dataset.

Downloads Enterprise ATT&CK STIX bundle and builds a compact JSON file
consumed by api/app/attack.py for Phase 1 enrichment.

Usage:
  python scripts/sync_attack_stix.py
  python scripts/sync_attack_stix.py --output shared/data/attack_enterprise_techniques.json
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen


DEFAULT_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)
DEFAULT_OUTPUT = Path("shared/data/attack_enterprise_techniques.json")


def _to_title_case_tactic(value: str) -> str:
    return " ".join(part.capitalize() for part in value.replace("_", "-").split("-"))


def _extract_external_id(obj: dict, prefix: str) -> str:
    references = obj.get("external_references") if isinstance(obj, dict) else []
    if not isinstance(references, list):
        return ""
    for ref in references:
        if not isinstance(ref, dict):
            continue
        external_id = str(ref.get("external_id") or "").strip()
        if external_id.startswith(prefix):
            return external_id
    return ""


def _is_active_stix_object(obj: dict) -> bool:
    return not bool(obj.get("revoked")) and not bool(obj.get("x_mitre_deprecated"))


def build_dataset(bundle: dict) -> dict:
    objects = bundle.get("objects") if isinstance(bundle, dict) else []
    if not isinstance(objects, list):
        raise ValueError("Invalid STIX bundle: missing objects list")

    techniques_by_stix_id: dict[str, dict] = {}
    mitigations_by_stix_id: dict[str, dict] = {}

    for obj in objects:
        if not isinstance(obj, dict) or not _is_active_stix_object(obj):
            continue
        obj_type = obj.get("type")
        if obj_type == "attack-pattern":
            technique_id = _extract_external_id(obj, "T")
            stix_id = str(obj.get("id") or "").strip()
            if not technique_id or not stix_id:
                continue
            phases = obj.get("kill_chain_phases") if isinstance(obj.get("kill_chain_phases"), list) else []
            tactics = []
            for phase in phases:
                if not isinstance(phase, dict):
                    continue
                if phase.get("kill_chain_name") != "mitre-attack":
                    continue
                phase_name = str(phase.get("phase_name") or "").strip()
                if phase_name:
                    tactics.append(_to_title_case_tactic(phase_name))
            unique_tactics = list(dict.fromkeys(tactics))
            techniques_by_stix_id[stix_id] = {
                "id": technique_id,
                "name": str(obj.get("name") or technique_id).strip(),
                "tactics": unique_tactics,
                "mitigations": [],
                "stix_id": stix_id,
            }

        elif obj_type == "course-of-action":
            mitigation_id = _extract_external_id(obj, "M")
            stix_id = str(obj.get("id") or "").strip()
            if not mitigation_id or not stix_id:
                continue
            mitigations_by_stix_id[stix_id] = {
                "id": mitigation_id,
                "name": str(obj.get("name") or mitigation_id).strip(),
            }

    for obj in objects:
        if not isinstance(obj, dict) or not _is_active_stix_object(obj):
            continue
        if obj.get("type") != "relationship":
            continue
        if obj.get("relationship_type") != "mitigates":
            continue
        source_ref = str(obj.get("source_ref") or "").strip()
        target_ref = str(obj.get("target_ref") or "").strip()
        technique = techniques_by_stix_id.get(target_ref)
        mitigation = mitigations_by_stix_id.get(source_ref)
        if not technique or not mitigation:
            continue
        technique["mitigations"].append(mitigation)

    techniques = []
    for item in techniques_by_stix_id.values():
        mitigations = item.get("mitigations", [])
        unique_mitigations: list[dict] = []
        seen = set()
        for mitigation in mitigations:
            mitigation_id = mitigation.get("id")
            if not mitigation_id or mitigation_id in seen:
                continue
            seen.add(mitigation_id)
            unique_mitigations.append(mitigation)
        techniques.append(
            {
                "id": item["id"],
                "name": item["name"],
                "tactics": item["tactics"],
                "mitigations": sorted(unique_mitigations, key=lambda entry: entry["id"]),
            }
        )

    techniques.sort(key=lambda entry: entry["id"])
    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "source": "MITRE ATT&CK STIX enterprise-attack",
        "source_url": DEFAULT_STIX_URL,
        "techniques": techniques,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build local ATT&CK techniques dataset from official STIX")
    parser.add_argument("--url", default=DEFAULT_STIX_URL, help="STIX bundle URL")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="Output JSON file")
    args = parser.parse_args()

    print(f"Downloading STIX bundle from {args.url}...")
    with urlopen(args.url, timeout=60) as response:
        raw = response.read().decode("utf-8")
    bundle = json.loads(raw)

    dataset = build_dataset(bundle)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Saved {len(dataset['techniques'])} techniques to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
