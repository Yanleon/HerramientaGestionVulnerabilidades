import json
import logging
import os
import re
from typing import Any, Optional
from urllib import error, parse, request

from . import models


_LOG = logging.getLogger("ai_remediation")
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_CWE_HINTS: dict[str, dict[str, list[str]]] = {
    "CWE-79": {
        "patch": [
            "Implementar codificacion de salida contextual (HTML, JS, URL) en todas las vistas afectadas.",
            "Aplicar una politica CSP restrictiva y eliminar inline scripts donde sea posible.",
        ],
        "mitigate": [
            "Activar reglas WAF para payloads de XSS reflejado y almacenado.",
            "Deshabilitar temporalmente funcionalidades de entrada no esenciales en el modulo vulnerable.",
        ],
    },
    "CWE-89": {
        "patch": [
            "Reemplazar concatenacion SQL por consultas parametrizadas en los flujos afectados.",
            "Agregar validaciones de tipo/longitud antes de construir consultas a base de datos.",
        ],
        "mitigate": [
            "Aplicar reglas WAF para patrones comunes de SQLi mientras se despliega el fix definitivo.",
            "Reducir privilegios del usuario de base de datos usado por la aplicacion.",
        ],
    },
    "CWE-22": {
        "patch": [
            "Normalizar y validar rutas contra una allowlist antes de acceso a filesystem.",
            "Encapsular acceso a archivos con funciones seguras que bloqueen path traversal.",
        ],
        "mitigate": [
            "Restringir permisos del proceso para evitar lectura/escritura fuera de directorios permitidos.",
            "Bloquear requests con secuencias de traversal en el reverse proxy.",
        ],
    },
}


def _normalize_list(items: list[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        output.append(text)
    return output


def split_references(value: Optional[str]) -> list[str]:
    if not value:
        return []
    separators = ["\n", ",", ";"]
    parts = [value]
    for separator in separators:
        next_parts: list[str] = []
        for part in parts:
            next_parts.extend(part.split(separator))
        parts = next_parts
    return _normalize_list(parts)


def extract_cve_candidates(finding: models.Finding) -> list[str]:
    candidates: list[str] = []
    searchable = [finding.rule_id or "", finding.title or "", finding.description or "", finding.references or ""]
    for text in searchable:
        for match in _CVE_PATTERN.findall(text):
            candidates.append(match.upper())

    raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
    finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
    for field_name in ("cve", "cve_id", "cveId"):
        value = finding_payload.get(field_name)
        if value:
            candidates.append(str(value).upper())

    cve_list = finding_payload.get("cves")
    if isinstance(cve_list, list):
        for item in cve_list:
            if item:
                candidates.append(str(item).upper())
    return _normalize_list(candidates)


def _heuristic_payload(
    *,
    finding: models.Finding,
    asset: models.Asset,
    vuln_entry: Optional[models.VulnCatalog],
    operator_notes: Optional[str],
) -> dict[str, Any]:
    severity = (finding.severity or "info").lower()
    cwe = (finding.cwe or "").upper().strip()
    immediate_actions: list[str] = [
        f"Confirmar alcance en activo '{asset.name or asset.uri}' y validar reproducibilidad del hallazgo.",
        "Crear ticket de remediacion con owner tecnico, ventana de cambio y criterio de cierre.",
    ]
    if severity in {"critical", "high"}:
        immediate_actions.append("Aplicar contencion en menos de 24h por riesgo alto de explotacion.")
    else:
        immediate_actions.append("Planificar correccion en el siguiente ciclo de desarrollo con pruebas de regresion.")

    patch_actions: list[str] = []
    temporary_mitigations: list[str] = []
    cwe_hints = _CWE_HINTS.get(cwe)
    if cwe_hints:
        patch_actions.extend(cwe_hints.get("patch", []))
        temporary_mitigations.extend(cwe_hints.get("mitigate", []))

    if vuln_entry and vuln_entry.recommendation:
        patch_actions.insert(0, str(vuln_entry.recommendation).strip())
    else:
        patch_actions.append("Actualizar componente afectado a una version corregida recomendada por el fabricante.")

    if not temporary_mitigations:
        temporary_mitigations.extend(
            [
                "Restringir acceso al endpoint vulnerable con ACL o segmentacion de red.",
                "Incrementar monitoreo y alertas para detectar intentos de explotacion.",
            ]
        )

    validation_steps = [
        "Re-ejecutar el escaneo que detecto el hallazgo y verificar estado fixed/resolved.",
        "Ejecutar pruebas funcionales y de regresion del modulo impactado.",
        "Adjuntar evidencia tecnica del parche aplicado (commit, PR, changelog, ticket).",
    ]

    evidence_sources: list[str] = split_references(finding.references)
    if vuln_entry and vuln_entry.references:
        evidence_sources.extend(split_references(vuln_entry.references))

    confidence = 0.45
    if cwe:
        confidence += 0.15
    if finding.cvss_score is not None:
        confidence += 0.1
    if vuln_entry:
        confidence += 0.15
    if evidence_sources:
        confidence += 0.1
    if operator_notes and operator_notes.strip():
        confidence += 0.05
    confidence = max(0.0, min(0.99, confidence))
    summary = f"Plan de remediacion para '{finding.title}'" if finding.title else "Plan de remediacion generado"

    return {
        "summary": summary,
        "immediate_actions": _normalize_list(immediate_actions),
        "patch_actions": _normalize_list(patch_actions),
        "temporary_mitigations": _normalize_list(temporary_mitigations),
        "validation_steps": _normalize_list(validation_steps),
        "confidence": confidence,
        "evidence_sources": _normalize_list(evidence_sources),
        "generation_method": "heuristic-v1",
        "llm_model": None,
        "prompt_version": "v1",
    }


def _json_from_text(text: str) -> dict[str, Any]:
    cleaned = (text or "").strip()
    if not cleaned:
        return {}
    try:
        loaded = json.loads(cleaned)
        return loaded if isinstance(loaded, dict) else {}
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        loaded = json.loads(cleaned[start : end + 1])
        return loaded if isinstance(loaded, dict) else {}
    except json.JSONDecodeError:
        return {}


def _as_float(value: Any, default: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(0.99, parsed))


def _normalize_payload(payload: dict[str, Any], fallback: dict[str, Any]) -> dict[str, Any]:
    return {
        "summary": str(payload.get("summary") or fallback["summary"]).strip() or fallback["summary"],
        "immediate_actions": _normalize_list(list(payload.get("immediate_actions") or fallback["immediate_actions"])),
        "patch_actions": _normalize_list(list(payload.get("patch_actions") or fallback["patch_actions"])),
        "temporary_mitigations": _normalize_list(
            list(payload.get("temporary_mitigations") or fallback["temporary_mitigations"])
        ),
        "validation_steps": _normalize_list(list(payload.get("validation_steps") or fallback["validation_steps"])),
        "confidence": _as_float(payload.get("confidence"), fallback["confidence"]),
        "evidence_sources": _normalize_list(list(payload.get("evidence_sources") or fallback["evidence_sources"])),
    }


def _build_context_block(
    *,
    finding: models.Finding,
    asset: models.Asset,
    vuln_entry: Optional[models.VulnCatalog],
    operator_notes: Optional[str],
) -> str:
    context = {
        "finding": {
            "title": finding.title,
            "severity": finding.severity,
            "status": finding.status,
            "cwe": finding.cwe,
            "owasp": finding.owasp,
            "cvss_score": finding.cvss_score,
            "description": finding.description,
            "references": split_references(finding.references),
        },
        "asset": {
            "name": asset.name,
            "uri": asset.uri,
            "type": asset.type,
            "environment": asset.environment,
            "criticality": asset.criticality,
        },
        "catalog": {
            "cve_id": vuln_entry.cve_id if vuln_entry else None,
            "recommendation": vuln_entry.recommendation if vuln_entry else None,
            "references": split_references(vuln_entry.references) if vuln_entry and vuln_entry.references else [],
        },
        "operator_notes": (operator_notes or "").strip(),
    }
    return json.dumps(context, ensure_ascii=False)


def _llm_prompt(context_block: str) -> str:
    return (
        "Genera una recomendacion de remediacion de ciberseguridad en JSON estricto. "
        "No agregues texto extra fuera del JSON. Campos requeridos: "
        "summary (string), immediate_actions (array[1..5]), patch_actions (array[1..6]), "
        "temporary_mitigations (array[1..5]), validation_steps (array[1..5]), "
        "confidence (float 0.0-0.99), evidence_sources (array[0..8]). "
        "Prioriza acciones concretas, seguras y verificables. Contexto: "
        f"{context_block}"
    )


def _generate_with_openai(prompt: str, model: Optional[str], api_key_override: Optional[str] = None) -> tuple[dict[str, Any], str]:
    from openai import OpenAI

    api_key = (api_key_override or os.environ.get("OPENAI_API_KEY") or "").strip()
    if not api_key:
        raise ValueError("OPENAI_API_KEY no configurada")
    selected_model = (model or os.environ.get("OPENAI_MODEL") or "gpt-4.1-mini").strip()
    client = OpenAI(api_key=api_key)
    completion = client.chat.completions.create(
        model=selected_model,
        temperature=0.2,
        response_format={"type": "json_object"},
        messages=[
            {
                "role": "system",
                "content": "Eres un analista senior de seguridad. Responde solo JSON valido.",
            },
            {"role": "user", "content": prompt},
        ],
    )
    content = completion.choices[0].message.content if completion.choices else ""
    return _json_from_text(content or ""), selected_model


def _generate_with_anthropic(
    prompt: str,
    model: Optional[str],
    api_key_override: Optional[str] = None,
) -> tuple[dict[str, Any], str]:
    from anthropic import Anthropic

    api_key = (api_key_override or os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if not api_key:
        raise ValueError("ANTHROPIC_API_KEY no configurada")
    selected_model = (model or os.environ.get("ANTHROPIC_MODEL") or "claude-3-5-sonnet-latest").strip()
    client = Anthropic(api_key=api_key)
    response = client.messages.create(
        model=selected_model,
        max_tokens=1200,
        temperature=0.2,
        system="Responde solo JSON valido.",
        messages=[{"role": "user", "content": prompt}],
    )
    parts: list[str] = []
    for block in response.content:
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
    return _json_from_text("\n".join(parts)), selected_model


def _generate_with_gemini(prompt: str, model: Optional[str], api_key_override: Optional[str] = None) -> tuple[dict[str, Any], str]:
    api_key = (api_key_override or os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        raise ValueError("GEMINI_API_KEY no configurada")

    selected_model = (model or os.environ.get("GEMINI_MODEL") or "gemini-2.5-flash").strip()
    encoded_model = parse.quote(selected_model, safe="")
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/{encoded_model}:generateContent"
        f"?key={parse.quote(api_key, safe='')}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
        },
    }
    req = request.Request(
        endpoint,
        method="POST",
        headers={"Content-Type": "application/json"},
        data=json.dumps(payload).encode("utf-8"),
    )
    try:
        with request.urlopen(req, timeout=45) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        raise ValueError(f"Gemini respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Gemini: {exc.reason}") from exc

    decoded = _json_from_text(raw)
    candidates = decoded.get("candidates") if isinstance(decoded, dict) else None
    if not isinstance(candidates, list) or not candidates:
        return {}, selected_model
    first = candidates[0] if isinstance(candidates[0], dict) else {}
    content = first.get("content") if isinstance(first.get("content"), dict) else {}
    parts = content.get("parts") if isinstance(content.get("parts"), list) else []
    text_parts: list[str] = []
    for item in parts:
        if isinstance(item, dict) and item.get("text"):
            text_parts.append(str(item.get("text")))
    return _json_from_text("\n".join(text_parts)), selected_model


def build_recommendation_payload(
    *,
    finding: models.Finding,
    asset: models.Asset,
    vuln_entry: Optional[models.VulnCatalog],
    operator_notes: Optional[str],
    provider_override: Optional[str] = None,
    model_override: Optional[str] = None,
    api_key_override: Optional[str] = None,
) -> dict[str, Any]:
    fallback = _heuristic_payload(
        finding=finding,
        asset=asset,
        vuln_entry=vuln_entry,
        operator_notes=operator_notes,
    )

    provider = (provider_override or os.environ.get("AI_REMEDIATION_PROVIDER") or "auto").strip().lower()
    if provider in {"heuristic", "none", "off", "disabled"}:
        return fallback

    context_block = _build_context_block(
        finding=finding,
        asset=asset,
        vuln_entry=vuln_entry,
        operator_notes=operator_notes,
    )
    prompt = _llm_prompt(context_block)

    attempts: list[str]
    if provider == "openai":
        attempts = ["openai"]
    elif provider == "gemini":
        attempts = ["gemini"]
    elif provider == "anthropic":
        attempts = ["anthropic"]
    else:
        attempts = ["openai", "gemini", "anthropic"]

    for candidate in attempts:
        try:
            if candidate == "openai":
                llm_payload, llm_model = _generate_with_openai(
                    prompt,
                    model_override,
                    api_key_override=api_key_override,
                )
                normalized = _normalize_payload(llm_payload, fallback)
                normalized.update(
                    {
                        "generation_method": "llm-openai",
                        "llm_model": llm_model,
                        "prompt_version": "v2",
                    }
                )
                return normalized

            if candidate == "gemini":
                llm_payload, llm_model = _generate_with_gemini(
                    prompt,
                    model_override,
                    api_key_override=api_key_override,
                )
                normalized = _normalize_payload(llm_payload, fallback)
                normalized.update(
                    {
                        "generation_method": "llm-gemini",
                        "llm_model": llm_model,
                        "prompt_version": "v2",
                    }
                )
                return normalized

            llm_payload, llm_model = _generate_with_anthropic(
                prompt,
                model_override,
                api_key_override=api_key_override,
            )
            normalized = _normalize_payload(llm_payload, fallback)
            normalized.update(
                {
                    "generation_method": "llm-anthropic",
                    "llm_model": llm_model,
                    "prompt_version": "v2",
                }
            )
            return normalized
        except Exception as exc:
            _LOG.warning("Proveedor LLM %s fallo, se usa fallback heuristico: %s", candidate, exc)

    return fallback


def test_provider_connection(
    *,
    provider: str,
    model: Optional[str],
    api_key: str,
) -> tuple[str, str]:
    provider_key = (provider or "").strip().lower()
    if provider_key not in {"openai", "gemini", "anthropic"}:
        raise ValueError("Proveedor no soportado para prueba. Usa openai, gemini o anthropic")

    prompt = (
        "Responde exactamente este JSON: "
        '{"summary":"ok","immediate_actions":["ok"],"patch_actions":["ok"],'
        '"temporary_mitigations":["ok"],"validation_steps":["ok"],'
        '"confidence":0.5,"evidence_sources":[]}'
    )

    if provider_key == "openai":
        payload, selected_model = _generate_with_openai(prompt, model, api_key_override=api_key)
        if not payload:
            raise ValueError("OpenAI no devolvio un JSON valido")
        return selected_model, "Conexión exitosa con OpenAI"

    if provider_key == "gemini":
        payload, selected_model = _generate_with_gemini(prompt, model, api_key_override=api_key)
        if not payload:
            raise ValueError("Gemini no devolvio un JSON valido")
        return selected_model, "Conexión exitosa con Gemini"

    payload, selected_model = _generate_with_anthropic(prompt, model, api_key_override=api_key)
    if not payload:
        raise ValueError("Anthropic no devolvio un JSON valido")
    return selected_model, "Conexión exitosa con Anthropic"


TRANSLATION_LANGUAGE_NAMES = {"es": "espanol", "en": "ingles"}


def _translation_batch_prompt(items: list[dict[str, Any]], target_language_name: str) -> str:
    return (
        f"Traduce los campos title, description y recommendation de cada hallazgo de ciberseguridad al idioma: "
        f"{target_language_name}. Si el texto de un campo ya esta en ese idioma, devuelvelo sin cambios. "
        "Preserva EXACTAMENTE sin traducir: identificadores CVE, CWE, OWASP, nombres de producto, versiones "
        "de software, fragmentos de codigo, URLs, nombres de parametros y rutas tecnicas. "
        'Responde SOLO un JSON estricto con la forma {"items": [{"id": <mismo id de entrada>, "title": "...", '
        '"description": "...", "recommendation": "..."}, ...]}, manteniendo el mismo orden y la misma cantidad '
        f"de elementos que la entrada. Hallazgos: {json.dumps(items, ensure_ascii=False)}"
    )


def translate_findings_batch(
    items: list[dict[str, Any]],
    target_language: str,
    *,
    provider_override: Optional[str] = None,
    model_override: Optional[str] = None,
    api_key_override: Optional[str] = None,
) -> dict[int, dict[str, str]]:
    if not items:
        return {}
    target_language_name = TRANSLATION_LANGUAGE_NAMES.get(target_language)
    if not target_language_name:
        return {}

    provider = (provider_override or os.environ.get("AI_REMEDIATION_PROVIDER") or "auto").strip().lower()
    if provider in {"heuristic", "none", "off", "disabled"}:
        return {}

    prompt = _translation_batch_prompt(items, target_language_name)
    attempts = ["openai", "gemini", "anthropic"] if provider == "auto" else [provider]

    for candidate in attempts:
        try:
            if candidate == "openai":
                payload, _ = _generate_with_openai(prompt, model_override, api_key_override=api_key_override)
            elif candidate == "gemini":
                payload, _ = _generate_with_gemini(prompt, model_override, api_key_override=api_key_override)
            elif candidate == "anthropic":
                payload, _ = _generate_with_anthropic(prompt, model_override, api_key_override=api_key_override)
            else:
                continue

            raw_items = payload.get("items") if isinstance(payload, dict) else None
            if not isinstance(raw_items, list) or not raw_items:
                continue

            result: dict[int, dict[str, str]] = {}
            for entry in raw_items:
                if not isinstance(entry, dict):
                    continue
                try:
                    entry_id = int(entry.get("id"))
                except (TypeError, ValueError):
                    continue
                result[entry_id] = {
                    "title": str(entry.get("title") or "").strip(),
                    "description": str(entry.get("description") or "").strip(),
                    "recommendation": str(entry.get("recommendation") or "").strip(),
                }
            if result:
                return result
        except Exception as exc:
            _LOG.warning("Traduccion batch con %s fallo: %s", candidate, exc)

    return {}
