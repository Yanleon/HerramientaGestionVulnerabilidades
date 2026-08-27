import base64
import hashlib
import json
import os
import re
import time
from typing import Any
from urllib import error, parse, request

from cryptography.fernet import Fernet, InvalidToken


DEFAULT_TENABLE_BASE_URL = "https://cloud.tenable.com"
ACTIVE_JOB_PATTERN = re.compile(r"job_uuid=([0-9a-fA-F-]{36})")
ADVANCED_NETWORK_SCAN_TITLE = "Advanced Network Scan"


def normalize_base_url(value: str | None) -> str:
    candidate = (value or DEFAULT_TENABLE_BASE_URL).strip()
    if not candidate:
        candidate = DEFAULT_TENABLE_BASE_URL
    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parts = parse.urlsplit(candidate)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("La URL base de Tenable debe usar http o https")
    if not parts.hostname:
        raise ValueError("La URL base de Tenable es inválida")

    netloc = parts.hostname
    if parts.port:
        netloc = f"{parts.hostname}:{parts.port}"
    path = (parts.path or "").rstrip("/")
    return parse.urlunsplit((parts.scheme.lower(), netloc, path, "", ""))


def encrypt_value(value: str | None) -> str | None:
    normalized = (value or "").strip()
    if not normalized:
        return None
    return _get_fernet().encrypt(normalized.encode("utf-8")).decode("utf-8")


def decrypt_value(value: str | None) -> str:
    if not value:
        return ""
    try:
        return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("No se pudo descifrar la credencial almacenada de Tenable VM") from exc


def mask_value(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * max(4, len(value) - 8)}{value[-4:]}"


def test_connection(*, base_url: str, access_key: str, secret_key: str, timeout: int = 15) -> str:
    endpoint = f"{normalize_base_url(base_url)}/scanners"
    req = request.Request(
        endpoint,
        headers={
            "Accept": "application/json",
            "User-Agent": "CYWEX-TenableVM/1.0",
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            payload = _read_json_payload(response.read())
    except error.HTTPError as exc:
        detail = _extract_http_error_detail(exc)
        raise ValueError(f"Tenable respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Tenable: {exc.reason}") from exc

    scanners = payload.get("scanners")
    if isinstance(scanners, list):
        return f"Conexión exitosa. Scanners visibles: {len(scanners)}."
    return "Conexión exitosa con la API de Tenable."


def fetch_inventory_snapshot(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    scan_uuid: str | None = None,
    last_scan_id: str | None = None,
    include_fixed: bool = True,
    timeout: int = 30,
    wait_timeout: int = 180,
) -> dict[str, Any]:
    normalized_base_url = normalize_base_url(base_url)
    asset_filters: dict[str, Any] = {}
    vuln_filters: dict[str, Any] = {
        "state": ["OPEN", "REOPENED", "FIXED"] if include_fixed else ["OPEN", "REOPENED"],
    }
    if last_scan_id:
        asset_filters["last_scan_id"] = last_scan_id
    if scan_uuid:
        vuln_filters["scan_uuid"] = scan_uuid
    else:
        vuln_filters["since"] = 0

    asset_export_uuid = _start_export_job(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        request_path="/assets/v2/export",
        payload={
            "chunk_size": 500,
            "filters": asset_filters,
        },
        timeout=timeout,
    )
    vuln_export_uuid = _start_export_job(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        request_path="/vulns/export",
        payload={
            "num_assets": 500,
            "include_unlicensed": False,
            "filters": vuln_filters,
        },
        timeout=timeout,
    )
    assets = _wait_for_export_chunks(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        job_path="/assets/export",
        export_uuid=asset_export_uuid,
        timeout=timeout,
        wait_timeout=wait_timeout,
    )
    vulnerabilities = _wait_for_export_chunks(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        job_path="/vulns/export",
        export_uuid=vuln_export_uuid,
        timeout=timeout,
        wait_timeout=wait_timeout,
    )
    snapshot: dict[str, Any] = {
        "assets": assets,
        "vulnerabilities": vulnerabilities,
    }
    try:
        was_snapshot = fetch_was_vulnerabilities_snapshot(
            base_url=normalized_base_url,
            access_key=access_key,
            secret_key=secret_key,
            timeout=timeout,
        )
        snapshot["was_vulnerabilities"] = was_snapshot["vulnerabilities"]
    except ValueError as exc:
        snapshot["was_error"] = str(exc)
    return snapshot


def fetch_was_vulnerabilities_snapshot(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    timeout: int = 30,
    limit: int = 200,
) -> dict[str, list[dict[str, Any]]]:
    normalized_base_url = normalize_base_url(base_url)
    page_limit = max(1, min(int(limit or 200), 200))
    offset = 0
    vulnerabilities: list[dict[str, Any]] = []

    while True:
        payload = _request_json_payload(
            method="POST",
            url=f"{normalized_base_url}/was/v2/vulnerabilities/search?limit={page_limit}&offset={offset}",
            access_key=access_key,
            secret_key=secret_key,
            timeout=timeout,
            payload={},
        )
        items = payload.get("items") if isinstance(payload.get("items"), list) else []
        vulnerabilities.extend([item for item in items if isinstance(item, dict)])

        pagination = payload.get("pagination") if isinstance(payload.get("pagination"), dict) else {}
        current_offset = _safe_int(pagination.get("offset"), offset)
        current_limit = _safe_int(pagination.get("limit"), len(items) or page_limit)
        total = _safe_int(pagination.get("total"), len(vulnerabilities))
        if not items or current_offset + current_limit >= total:
            break
        offset = current_offset + current_limit

    plugins_by_id: dict[str, dict[str, Any]] = {}
    for vuln in vulnerabilities:
        plugin_id = str(vuln.get("plugin_id") or "").strip()
        if not plugin_id:
            continue
        if plugin_id not in plugins_by_id:
            try:
                plugins_by_id[plugin_id] = _request_json_payload(
                    method="GET",
                    url=f"{normalized_base_url}/was/v2/plugins/{plugin_id}",
                    access_key=access_key,
                    secret_key=secret_key,
                    timeout=timeout,
                )
            except ValueError:
                plugins_by_id[plugin_id] = {}
        vuln["plugin"] = plugins_by_id[plugin_id]

    return {
        "assets": [],
        "vulnerabilities": vulnerabilities,
    }


def create_and_launch_scan(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    scan_name: str,
    target: str,
    timeout: int = 30,
) -> dict[str, Any]:
    normalized_base_url = normalize_base_url(base_url)
    template_uuid = _get_scan_template_uuid(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        title=ADVANCED_NETWORK_SCAN_TITLE,
        timeout=timeout,
    )
    preferred_scanner = _get_preferred_scanner(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    created = _request_json_payload(
        method="POST",
        url=f"{normalized_base_url}/scans",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
        payload={
            "uuid": template_uuid,
            "settings": {
                "name": scan_name,
                "text_targets": target,
                "scanner_id": preferred_scanner["id"],
            },
        },
    )
    scan_document = created.get("scan") if isinstance(created.get("scan"), dict) else created
    scan_id = scan_document.get("id")
    scan_uuid = scan_document.get("uuid")
    if not scan_id:
        raise ValueError("Tenable no devolvió el id del scan creado")

    launched = _request_json_payload(
        method="POST",
        url=f"{normalized_base_url}/scans/{scan_id}/launch",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    history_uuid = _first_non_empty_string(
        launched.get("scan_uuid"),
        launched.get("uuid"),
        launched.get("history_uuid"),
    )
    return {
        "scan_id": int(scan_id),
        "scan_uuid": scan_uuid or "",
        "history_uuid": history_uuid,
        "target": target,
        "scanner_id": preferred_scanner["id"],
        "scanner_name": preferred_scanner["name"],
    }


def create_and_launch_remediation_scan(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    scan_name: str,
    targets: list[str],
    plugin_ids: list[str],
    timeout: int = 30,
) -> dict[str, Any]:
    normalized_targets = list(
        dict.fromkeys(str(target).strip() for target in targets if str(target).strip())
    )
    normalized_plugins = list(
        dict.fromkeys(str(plugin_id).strip() for plugin_id in plugin_ids if str(plugin_id).strip())
    )
    if not scan_name.strip():
        raise ValueError("El scan de remediación requiere un nombre")
    if not normalized_targets:
        raise ValueError("El scan de remediación requiere al menos un objetivo")
    if any("," in target or "\n" in target or "\r" in target for target in normalized_targets):
        raise ValueError("Los objetivos del scan de remediación no tienen un formato válido")
    if not normalized_plugins or any(not re.fullmatch(r"[1-9][0-9]*", plugin_id) for plugin_id in normalized_plugins):
        raise ValueError("El scan de remediación requiere plugin IDs numéricos válidos")

    normalized_base_url = normalize_base_url(base_url)
    template_uuid = _get_remediation_template_uuid(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    preferred_scanner = _get_preferred_scanner(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    scanner_uuid = str(preferred_scanner.get("uuid") or "").strip()
    if not scanner_uuid:
        raise ValueError("El scanner seleccionado en Tenable VM no tiene UUID válido")

    created = _request_json_payload(
        method="POST",
        url=f"{normalized_base_url}/scans/remediation",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
        payload={
            "uuid": template_uuid,
            "settings": {
                "name": scan_name.strip(),
                "description": "Validación dirigida de hallazgos seleccionados desde CYWEX.",
                "enabled": False,
                "text_targets": ",".join(normalized_targets),
                "scanner_id": scanner_uuid,
            },
            "enabled_plugins": normalized_plugins,
        },
    )
    scan_document = created.get("scan") if isinstance(created.get("scan"), dict) else created
    scan_id = scan_document.get("id")
    schedule_uuid = _first_non_empty_string(scan_document.get("uuid"))
    if not scan_id:
        raise ValueError("Tenable no devolvió el id del scan de remediación creado")
    if not schedule_uuid:
        raise ValueError("Tenable no devolvió el UUID del scan de remediación creado")

    launched = _request_json_payload(
        method="POST",
        url=f"{normalized_base_url}/scans/{scan_id}/launch",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
        payload={},
    )
    launch_uuid = _first_non_empty_string(
        launched.get("scan_uuid"),
        launched.get("uuid"),
        launched.get("history_uuid"),
    )
    if not launch_uuid:
        raise ValueError("Tenable no confirmó el lanzamiento del scan de remediación")

    return {
        "scan_id": int(scan_id),
        "schedule_uuid": schedule_uuid,
        "launch_uuid": launch_uuid,
        "scan_name": scan_name.strip(),
        "template_uuid": template_uuid,
        "targets": normalized_targets,
        "plugin_ids": normalized_plugins,
        "scanner_id": preferred_scanner["id"],
        "scanner_uuid": scanner_uuid,
        "scanner_name": preferred_scanner["name"],
    }


def wait_for_scan_completion(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    scan_id: int,
    timeout: int = 1800,
    poll_interval: int = 10,
) -> dict[str, Any]:
    normalized_base_url = normalize_base_url(base_url)
    deadline = time.monotonic() + timeout
    while True:
        payload = _request_json_payload(
            method="GET",
            url=f"{normalized_base_url}/scans/{scan_id}",
            access_key=access_key,
            secret_key=secret_key,
            timeout=min(max(poll_interval, 10), 60),
        )
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        status = str(info.get("status") or payload.get("status") or "").strip().lower()
        if status in {"completed", "complete", "published", "imported"}:
            return payload
        if status in {"canceled", "cancelled", "aborted", "stopped", "paused", "empty"}:
            raise ValueError(f"El scan remoto de Tenable terminó en estado {status}")
        if time.monotonic() >= deadline:
            raise ValueError("El scan remoto de Tenable excedió el tiempo de espera")
        time.sleep(poll_interval)


def delete_scan(*, base_url: str, access_key: str, secret_key: str, scan_id: int, timeout: int = 30) -> None:
    normalized_base_url = normalize_base_url(base_url)
    req = request.Request(
        f"{normalized_base_url}/scans/{scan_id}",
        method="DELETE",
        headers={
            "Accept": "application/json",
            "User-Agent": "CYWEX-TenableVM/1.0",
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout):
            return
    except error.HTTPError as exc:
        if exc.code == 404:
            return
        raw_body = exc.read().decode("utf-8", errors="ignore").strip()
        detail = _extract_http_error_detail_from_raw(raw_body, exc.reason)
        raise ValueError(f"Tenable respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Tenable: {exc.reason}") from exc


def _extract_http_error_detail(exc: error.HTTPError) -> str:
    raw_body = exc.read().decode("utf-8", errors="ignore").strip()
    return _extract_http_error_detail_from_raw(raw_body, exc.reason)


def _extract_http_error_detail_from_raw(raw_body: str, reason: object) -> str:
    if raw_body:
        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError:
            return raw_body[:300]
        for key in ("error", "message", "detail", "error_msg"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return str(reason or "Error desconocido")


def _read_json_payload(raw_body: bytes) -> dict:
    if not raw_body:
        return {}
    text = raw_body.decode("utf-8", errors="ignore").strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("La respuesta de Tenable no es JSON válido") from exc
    if not isinstance(payload, dict):
        raise ValueError("La respuesta de Tenable no tiene el formato esperado")
    return payload


def _read_json_document(raw_body: bytes) -> dict | list:
    if not raw_body:
        return {}
    text = raw_body.decode("utf-8", errors="ignore").strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("La respuesta de Tenable no es JSON válido") from exc
    if not isinstance(payload, (dict, list)):
        raise ValueError("La respuesta de Tenable no tiene el formato esperado")
    return payload


def _request_json_payload(
    *,
    method: str,
    url: str,
    access_key: str,
    secret_key: str,
    timeout: int,
    payload: dict[str, Any] | None = None,
) -> dict:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/json",
        "User-Agent": "CYWEX-TenableVM/1.0",
        "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = request.Request(url, data=body, method=method.upper(), headers=headers)
    try:
        with request.urlopen(req, timeout=timeout) as response:
            return _read_json_payload(response.read())
    except error.HTTPError as exc:
        raw_body = exc.read().decode("utf-8", errors="ignore").strip()
        detail = _extract_http_error_detail_from_raw(raw_body, exc.reason)
        raise ValueError(f"Tenable respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Tenable: {exc.reason}") from exc


def _get_scan_template_uuid(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    title: str,
    timeout: int,
) -> str:
    payload = _request_json_payload(
        method="GET",
        url=f"{base_url}/editor/scan/templates",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    templates = payload.get("templates") if isinstance(payload.get("templates"), list) else []
    normalized_title = title.strip().lower()
    for template in templates:
        if not isinstance(template, dict):
            continue
        if str(template.get("title") or "").strip().lower() == normalized_title:
            uuid = template.get("uuid")
            if isinstance(uuid, str) and uuid.strip():
                return uuid.strip()
    raise ValueError(f"No se encontró el template '{title}' en Tenable VM")


def _get_remediation_template_uuid(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    timeout: int,
) -> str:
    payload = _request_json_payload(
        method="GET",
        url=f"{base_url}/editor/remediation/templates",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    templates = payload.get("templates") if isinstance(payload.get("templates"), list) else []
    for template in templates:
        if not isinstance(template, dict) or template.get("unsupported") or template.get("is_agent"):
            continue
        template_uuid = _first_non_empty_string(template.get("uuid"))
        if template_uuid:
            return template_uuid
    raise ValueError("No se encontró un template de remediación compatible en Tenable VM")


def _get_preferred_scanner(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    timeout: int,
) -> dict[str, Any]:
    payload = _request_json_payload(
        method="GET",
        url=f"{base_url}/scanners",
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )
    scanners = payload.get("scanners") if isinstance(payload.get("scanners"), list) else []
    active_scanners = [item for item in scanners if isinstance(item, dict) and str(item.get("status") or "").lower() == "on"]
    if not active_scanners:
        raise ValueError("No hay scanners activos visibles en Tenable VM")

    def is_internal_name(scanner: dict[str, Any]) -> bool:
        name = str(scanner.get("name") or "").strip().lower()
        return "internal scanner" in name or ("internal" in name and "cloud" not in name)

    def is_managed(scanner: dict[str, Any]) -> bool:
        return str(scanner.get("type") or "").strip().lower() == "managed"

    def is_dedicated(scanner: dict[str, Any]) -> bool:
        return not scanner.get("group") and not scanner.get("pool")

    preferred = next((scanner for scanner in active_scanners if is_internal_name(scanner)), None)
    if preferred is None:
        preferred = next((scanner for scanner in active_scanners if is_managed(scanner) and is_dedicated(scanner)), None)
    if preferred is None:
        preferred = next((scanner for scanner in active_scanners if is_managed(scanner)), None)
    if preferred is None:
        preferred = next((scanner for scanner in active_scanners if is_dedicated(scanner)), None)
    if preferred is None:
        preferred = active_scanners[0]

    scanner_id = preferred.get("id")
    if scanner_id is None:
        raise ValueError("El scanner seleccionado en Tenable VM no tiene id válido")
    return {
        "id": int(scanner_id),
        "uuid": _first_non_empty_string(preferred.get("uuid"), preferred.get("scanner_uuid")),
        "name": str(preferred.get("name") or f"scanner-{scanner_id}"),
        "type": str(preferred.get("type") or ""),
    }


def list_agents(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    timeout: int = 30,
    limit: int = 1000,
) -> dict[str, Any]:
    normalized_base_url = normalize_base_url(base_url)
    scanner = _get_preferred_scanner(
        base_url=normalized_base_url,
        access_key=access_key,
        secret_key=secret_key,
        timeout=timeout,
    )

    page_limit = max(1, min(int(limit or 1000), 1000))
    offset = 0
    agents: list[dict[str, Any]] = []

    while True:
        payload = _request_json_payload(
            method="GET",
            url=f"{normalized_base_url}/scanners/{scanner['id']}/agents?offset={offset}&limit={page_limit}",
            access_key=access_key,
            secret_key=secret_key,
            timeout=timeout,
        )
        items = payload.get("agents") if isinstance(payload.get("agents"), list) else []
        agents.extend([item for item in items if isinstance(item, dict)])

        pagination = payload.get("pagination") if isinstance(payload.get("pagination"), dict) else {}
        current_offset = _safe_int(pagination.get("offset"), offset)
        current_limit = _safe_int(pagination.get("limit"), len(items) or page_limit)
        total = _safe_int(pagination.get("total"), len(agents))
        if not items or current_offset + current_limit >= total:
            break
        offset = current_offset + current_limit

    return {
        "agents": agents,
        "scanner_id": scanner["id"],
        "scanner_name": scanner["name"],
    }


def _first_non_empty_string(*values: object) -> str:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _safe_int(value: object, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _start_export_job(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    request_path: str,
    payload: dict[str, Any],
    timeout: int,
) -> str:
    endpoint = f"{base_url}{request_path}"
    body = json.dumps(payload).encode("utf-8")
    req = request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "CYWEX-TenableVM/1.0",
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            payload = _read_json_payload(response.read())
    except error.HTTPError as exc:
        raw_body = exc.read().decode("utf-8", errors="ignore").strip()
        detail = _extract_http_error_detail_from_raw(raw_body, exc.reason)
        if exc.code in {409, 429}:
            try:
                conflict_payload = json.loads(raw_body) if raw_body else {}
            except json.JSONDecodeError:
                conflict_payload = {}
            active_job_id = conflict_payload.get("active_job_id") or conflict_payload.get("export_uuid")
            if isinstance(active_job_id, str) and active_job_id.strip():
                return active_job_id.strip()
            match = ACTIVE_JOB_PATTERN.search(raw_body)
            if match:
                return match.group(1)
        raise ValueError(f"Tenable respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Tenable: {exc.reason}") from exc

    export_uuid = payload.get("export_uuid") or payload.get("uuid")
    if not isinstance(export_uuid, str) or not export_uuid.strip():
        raise ValueError("Tenable no devolvió un export_uuid válido")
    return export_uuid.strip()


def _wait_for_export_chunks(
    *,
    base_url: str,
    access_key: str,
    secret_key: str,
    job_path: str,
    export_uuid: str,
    timeout: int,
    wait_timeout: int,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + wait_timeout
    sleep_seconds = 1
    while True:
        status_payload = _request_json_document(
            url=f"{base_url}{job_path}/{export_uuid}/status",
            access_key=access_key,
            secret_key=secret_key,
            timeout=timeout,
        )
        if not isinstance(status_payload, dict):
            raise ValueError("Tenable devolvió un estado de exportación inválido")

        status = str(status_payload.get("status") or "").upper()
        if status == "FINISHED":
            chunks = status_payload.get("chunks_available") or []
            if not isinstance(chunks, list):
                raise ValueError("Tenable devolvió chunks inválidos para la exportación")

            records: list[dict[str, Any]] = []
            for chunk_id in sorted(chunks):
                chunk_payload = _request_json_document(
                    url=f"{base_url}{job_path}/{export_uuid}/chunks/{chunk_id}",
                    access_key=access_key,
                    secret_key=secret_key,
                    timeout=timeout,
                )
                records.extend(_coerce_chunk_records(chunk_payload))
            return records

        if status in {"ERROR", "CANCELLED"}:
            detail = status_payload.get("error") or status_payload.get("message") or "Export falló"
            raise ValueError(f"La exportación de Tenable terminó en estado {status}: {detail}")

        if time.monotonic() >= deadline:
            raise ValueError("La exportación de Tenable excedió el tiempo de espera")

        time.sleep(sleep_seconds)
        sleep_seconds = min(sleep_seconds + 1, 5)


def _request_json_document(
    *,
    url: str,
    access_key: str,
    secret_key: str,
    timeout: int,
) -> dict | list:
    req = request.Request(
        url,
        headers={
            "User-Agent": "CYWEX-TenableVM/1.0",
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            return _read_json_document(response.read())
    except error.HTTPError as exc:
        raw_body = exc.read().decode("utf-8", errors="ignore").strip()
        detail = _extract_http_error_detail_from_raw(raw_body, exc.reason)
        raise ValueError(f"Tenable respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Tenable: {exc.reason}") from exc


def _coerce_chunk_records(payload: dict | list) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("items", "data", "assets", "vulnerabilities"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [payload]
    return []


def _get_fernet() -> Fernet:
    jwt_secret = os.environ.get("JWT_SECRET", "").strip()
    if not jwt_secret:
        raise RuntimeError("JWT_SECRET es obligatorio para proteger credenciales de Tenable VM")
    key = base64.urlsafe_b64encode(hashlib.sha256(jwt_secret.encode("utf-8")).digest())
    return Fernet(key)
