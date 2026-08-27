from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


_CWE_TO_ATTACK: dict[str, dict[str, Any]] = {
    "CWE-79": {
        "id": "T1189",
        "name": "Drive-by Compromise",
        "tactics": ["Initial Access"],
        "mitigations": ["M1048", "M1021"],
    },
    "CWE-89": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactics": ["Initial Access"],
        "mitigations": ["M1051", "M1030"],
    },
    "CWE-287": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactics": ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
        "mitigations": ["M1032", "M1036"],
    },
    "CWE-284": {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactics": ["Privilege Escalation"],
        "mitigations": ["M1042", "M1026"],
    },
    "CWE-639": {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactics": ["Privilege Escalation"],
        "mitigations": ["M1042", "M1032"],
    },
    "CWE-200": {
        "id": "T1592",
        "name": "Gather Victim Host Information",
        "tactics": ["Reconnaissance"],
        "mitigations": ["M1057", "M1041"],
    },
    "CWE-22": {
        "id": "T1006",
        "name": "Path Traversal",
        "tactics": ["Collection"],
        "mitigations": ["M1021", "M1041"],
    },
}

_KEYWORD_TO_ATTACK: list[tuple[tuple[str, ...], dict[str, Any]]] = [
    (
        ("sql injection", "sqli"),
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactics": ["Initial Access"],
            "mitigations": ["M1051", "M1030"],
        },
    ),
    (
        ("xss", "cross-site scripting"),
        {
            "id": "T1189",
            "name": "Drive-by Compromise",
            "tactics": ["Initial Access"],
            "mitigations": ["M1048", "M1021"],
        },
    ),
    (
        ("authentication bypass", "broken authentication", "credential stuffing", "valid account"),
        {
            "id": "T1078",
            "name": "Valid Accounts",
            "tactics": ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
            "mitigations": ["M1032", "M1036"],
        },
    ),
    (
        ("command injection", "rce", "remote code execution"),
        {
            "id": "T1190",
            "name": "Exploit Public-Facing Application",
            "tactics": ["Initial Access"],
            "mitigations": ["M1051", "M1030"],
        },
    ),
]

_ATTACK_DATA_PATH = Path(__file__).resolve().parents[2] / "shared" / "data" / "attack_enterprise_techniques.json"
_ATTACK_DATA_CACHE: Optional[dict[str, dict[str, Any]]] = None
ATTACK_SCHEMA_VERSION = "phase1.1"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _load_authoritative_techniques() -> dict[str, dict[str, Any]]:
    global _ATTACK_DATA_CACHE
    if _ATTACK_DATA_CACHE is not None:
        return _ATTACK_DATA_CACHE
    if not _ATTACK_DATA_PATH.exists():
        _ATTACK_DATA_CACHE = {}
        return _ATTACK_DATA_CACHE
    try:
        payload = json.loads(_ATTACK_DATA_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        _ATTACK_DATA_CACHE = {}
        return _ATTACK_DATA_CACHE

    techniques = payload.get("techniques") if isinstance(payload, dict) else []
    if not isinstance(techniques, list):
        _ATTACK_DATA_CACHE = {}
        return _ATTACK_DATA_CACHE

    output: dict[str, dict[str, Any]] = {}
    for item in techniques:
        if not isinstance(item, dict):
            continue
        technique_id = str(item.get("id") or "").strip().upper()
        if not technique_id:
            continue
        output[technique_id] = {
            "id": technique_id,
            "name": str(item.get("name") or "").strip() or technique_id,
            "tactics": [str(t).strip() for t in item.get("tactics", []) if str(t).strip()],
            "mitigations": [
                {
                    "id": str(m.get("id") or "").strip(),
                    "name": str(m.get("name") or "").strip(),
                }
                for m in item.get("mitigations", [])
                if isinstance(m, dict) and str(m.get("id") or "").strip()
            ],
        }
    _ATTACK_DATA_CACHE = output
    return _ATTACK_DATA_CACHE


def _normalize_cwe(value: Optional[str]) -> str:
    if not value:
        return ""
    text = str(value).strip().upper()
    if not text:
        return ""
    if text.startswith("CWE-"):
        return text
    if text.isdigit():
        return f"CWE-{text}"
    return text


def _coerce_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _infer_technique(*, cwe: str, title: str, description: str) -> tuple[dict[str, Any], float, str]:
    normalized_cwe = _normalize_cwe(cwe)
    if normalized_cwe and normalized_cwe in _CWE_TO_ATTACK:
        return _CWE_TO_ATTACK[normalized_cwe], 0.9, "cwe_map"

    text = f"{title} {description}".lower()
    for keywords, mapping in _KEYWORD_TO_ATTACK:
        if any(keyword in text for keyword in keywords):
            return mapping, 0.68, "keyword_map"

    return (
        {
            "id": "T1595",
            "name": "Active Scanning",
            "tactics": ["Reconnaissance"],
            "mitigations": ["M1042"],
        },
        0.35,
        "fallback",
    )


def _apply_authoritative_details(technique: dict[str, Any]) -> dict[str, Any]:
    technique_id = str(technique.get("id") or "").strip().upper()
    if not technique_id:
        return technique
    authoritative = _load_authoritative_techniques().get(technique_id)
    if not authoritative:
        return technique
    merged = dict(technique)
    merged["name"] = authoritative.get("name") or merged.get("name")
    tactics = authoritative.get("tactics")
    if isinstance(tactics, list) and tactics:
        merged["tactics"] = tactics
    mitigations = authoritative.get("mitigations")
    if isinstance(mitigations, list) and mitigations:
        merged["mitigations"] = mitigations
    return merged


def _criticality_weight(criticality: Optional[str]) -> int:
    if not criticality:
        return 6
    key = str(criticality).strip().lower()
    if key in {"alta", "high"}:
        return 20
    if key in {"media", "medium"}:
        return 12
    if key in {"baja", "low"}:
        return 6
    return 6


def _severity_weight(severity: Optional[str]) -> int:
    key = str(severity or "info").strip().lower()
    if key == "critical":
        return 18
    if key == "high":
        return 14
    if key == "medium":
        return 9
    if key == "low":
        return 4
    return 1


def _has_exploit_signals(text: str) -> bool:
    normalized = text.lower()
    return any(
        token in normalized
        for token in ("exploit", "metasploit", "poc", "weaponized", "remote code execution", "rce")
    )


def _risk_level(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _severity_floor_score(severity: Optional[str]) -> float:
    key = str(severity or "info").strip().lower()
    if key == "critical":
        return 85.0
    if key == "high":
        return 70.0
    if key == "medium":
        return 40.0
    if key == "low":
        return 10.0
    return 0.0


def build_attack_payload(
    *,
    title: str,
    severity: str,
    cvss_score: Optional[float],
    cwe: str,
    description: str,
    references: str,
    asset_criticality: Optional[str],
    source_tool: str,
) -> dict[str, Any]:
    technique, confidence, mapping_source = _infer_technique(cwe=cwe, title=title, description=description)
    technique = _apply_authoritative_details(technique)

    cvss_value = _coerce_float(cvss_score)
    cvss_component = max(0.0, min(10.0, cvss_value or 0.0)) * 6.0
    severity_component = float(_severity_weight(severity))
    criticality_component = float(_criticality_weight(asset_criticality))
    exploit_component = 8.0 if _has_exploit_signals(f"{title} {description} {references}") else 0.0
    exposure_component = 6.0 if source_tool in {"tenable_vm", "nuclei", "wapiti"} else 3.0
    confidence_component = confidence * 8.0

    score = min(
        100.0,
        round(
            cvss_component
            + severity_component
            + criticality_component
            + exploit_component
            + exposure_component
            + confidence_component,
            2,
        ),
    )
    score = max(score, _severity_floor_score(severity))

    risk_factors: dict[str, float] = {
        "cvss": round(cvss_component, 2),
        "severity": round(severity_component, 2),
        "asset_criticality": round(criticality_component, 2),
        "exploit_signal": round(exploit_component, 2),
        "exposure": round(exposure_component, 2),
        "mapping_confidence": round(confidence_component, 2),
    }

    return {
        "primary_technique": {
            "id": technique["id"],
            "name": technique["name"],
            "tactics": technique["tactics"],
        },
        "techniques": [
            {
                "id": technique["id"],
                "name": technique["name"],
                "tactics": technique["tactics"],
                "mitigations": technique["mitigations"],
            }
        ],
        "confidence": round(confidence, 2),
        "mapping_source": mapping_source,
        "risk": {
            "score": score,
            "level": _risk_level(score),
            "factors": risk_factors,
            "version": ATTACK_SCHEMA_VERSION,
        },
        "updated_at": _utc_now_iso(),
    }


def enrich_finding_raw(
    *,
    raw: Any,
    title: str,
    severity: str,
    cvss_score: Optional[float],
    cwe: str,
    description: str,
    references: str,
    asset_criticality: Optional[str],
    source_tool: str,
) -> dict[str, Any]:
    payload = dict(_as_dict(raw))
    payload["attack"] = build_attack_payload(
        title=title,
        severity=severity,
        cvss_score=cvss_score,
        cwe=cwe,
        description=description,
        references=references,
        asset_criticality=asset_criticality,
        source_tool=source_tool,
    )
    return payload
