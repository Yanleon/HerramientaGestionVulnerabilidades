import json
import ipaddress
import logging
import os
import re
from datetime import date as date_type
from datetime import datetime, time
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

import csv
import io
import secrets
from hashlib import sha256
from datetime import timedelta

import redis
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import case, desc, func, or_, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from . import ai_remediation, attack, branding, crud, models, reporting, schemas, tenable, wazuh
from .auth import (
    create_access_token,
    create_refresh_token,
    get_current_user,
    get_user_from_refresh,
    hash_password,
    oauth2_scheme,
    password_expired,
    verify_password,
)
from .auth_principal import Principal, ensure_project_access, ensure_role, require_user, resolve_principal
from .db import Base, engine, get_db
from .middleware import AuditLogMiddleware, CSRFMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware

logger = logging.getLogger(__name__)

if os.environ.get("DEV_MODE", "false").lower() == "true":
    Base.metadata.create_all(bind=engine)
    logging.getLogger("db").warning("create_all() ejecutado en dev mode. Usar Alembic en producción.")

app = FastAPI(title="CYWEX Gestion de Vulnerabilidades API", version="0.2.0")

redis_url = os.environ.get("REDIS_URL", "redis://redis:6379/0")
redis_client = redis.Redis.from_url(redis_url)

COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() == "true"
COOKIE_SAMESITE = os.environ.get("COOKIE_SAMESITE", "lax")
COOKIE_DOMAIN = os.environ.get("COOKIE_DOMAIN") or None
ACCESS_TOKEN_MAX_AGE = int(os.environ.get("JWT_EXPIRES_MIN", "60")) * 60
REFRESH_TOKEN_MAX_AGE = int(os.environ.get("JWT_REFRESH_DAYS", "7")) * 24 * 60 * 60
ACCESS_TOKEN_COOKIE_PATH = "/"
REFRESH_TOKEN_COOKIE_PATH = "/auth/refresh"

cors_origins = [origin.strip() for origin in os.environ.get("CORS_ORIGINS", "").split(",") if origin.strip()]

rate_limit = int(os.environ.get("RATE_LIMIT_PER_MIN", "120"))
app.add_middleware(CSRFMiddleware, allowed_origins=cors_origins)
app.add_middleware(RateLimitMiddleware, limit_per_minute=rate_limit)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuditLogMiddleware)
if cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-CSRF-Token"],
    )


def _require_auth(
    request: Request,
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> models.User | None:
    cookie_token = request.cookies.get("access_token")
    return get_current_user(token=cookie_token or token, db=db)


def _hash_token(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


def _require_project_id(project_id: Optional[int]) -> int:
    if project_id is None:
        raise HTTPException(status_code=400, detail="project_id es obligatorio")
    return project_id


def _parse_json_list(value: Optional[str], default: Optional[list] = None) -> list:
    if not value:
        return default or []
    try:
        parsed = json.loads(value)
        if isinstance(parsed, list):
            return parsed
    except json.JSONDecodeError:
        return default or []
    return default or []


def _set_auth_cookies(response: JSONResponse, access_token: str, refresh_token: str) -> JSONResponse:
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=ACCESS_TOKEN_MAX_AGE,
        path=ACCESS_TOKEN_COOKIE_PATH,
        domain=COOKIE_DOMAIN,
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=REFRESH_TOKEN_MAX_AGE,
        path=REFRESH_TOKEN_COOKIE_PATH,
        domain=COOKIE_DOMAIN,
    )
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=ACCESS_TOKEN_MAX_AGE,
        path="/",
        domain=COOKIE_DOMAIN,
    )
    return response


def _clear_auth_cookies(response: JSONResponse) -> JSONResponse:
    response.delete_cookie("access_token", path=ACCESS_TOKEN_COOKIE_PATH, domain=COOKIE_DOMAIN)
    response.delete_cookie("refresh_token", path=REFRESH_TOKEN_COOKIE_PATH, domain=COOKIE_DOMAIN)
    response.delete_cookie("refresh_token", path="/", domain=COOKIE_DOMAIN)
    response.delete_cookie("csrf_token", path="/", domain=COOKIE_DOMAIN)
    return response


def _normalize_asset_uri(uri: Optional[str]) -> str:
    if not uri or "://" not in uri:
        return uri or ""
    parts = urlsplit(uri.strip())
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    if hostname == "host.docker.internal":
        hostname = "localhost"
    port = parts.port
    if port and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    netloc = hostname
    if port:
        netloc = f"{hostname}:{port}"
    path = parts.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))


SHELL_INJECTION_PATTERN = re.compile(r"[;&|`$(){}<>\n\r\\\\]")


def _validate_scan_args(args: dict) -> None:
    target_url = args.get("target_url", "")
    if target_url:
        parts = urlsplit(target_url)
        if parts.scheme not in ("http", "https", ""):
            raise HTTPException(status_code=400, detail=f"URL scheme no permitido: {parts.scheme}")
        if SHELL_INJECTION_PATTERN.search(target_url):
            raise HTTPException(status_code=400, detail="URL contiene caracteres no permitidos")

    target_path = args.get("target_path", "")
    if target_path:
        if ".." in target_path or SHELL_INJECTION_PATTERN.search(target_path):
            raise HTTPException(status_code=400, detail="Path contiene caracteres no permitidos")


def _require_project_context(
    project_id: int,
    principal: Principal,
    db: Session,
    *,
    require_admin: bool = False,
) -> tuple[models.User, models.Project]:
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")

    ensure_project_access(principal, project_id)
    user = require_user(principal, db)

    if require_admin and "superadmin" not in principal.roles:
        role = crud.get_membership_role(db, user.id, project.organization_id)
        if role not in {"admin", "owner"}:
            raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    return user, project


def _require_org_context(
    org_id: int,
    principal: Principal,
    db: Session,
    *,
    require_admin: bool = False,
) -> tuple[models.User, models.Organization]:
    org = db.get(models.Organization, org_id)
    if not org:
        raise HTTPException(status_code=404, detail="Cliente no encontrado")

    user = require_user(principal, db)
    if "superadmin" not in principal.roles:
        role = crud.get_membership_role(db, user.id, org_id)
        if not role:
            raise HTTPException(status_code=403, detail="Acceso denegado")
        if require_admin and role not in {"admin", "owner"}:
            raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    return user, org


def _build_tenable_vm_response(project: models.Project) -> schemas.TenableVmIntegrationOut:
    try:
        access_key = tenable.decrypt_value(project.tenable_vm_access_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return schemas.TenableVmIntegrationOut(
        project_id=project.id,
        enabled=bool(project.tenable_vm_enabled),
        configured=bool(access_key and project.tenable_vm_secret_key_encrypted),
        base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
        sync_enabled=bool(project.tenable_vm_sync_enabled),
        sync_interval_minutes=_tenable_sync_interval_minutes(project),
        access_key_masked=tenable.mask_value(access_key),
        has_secret_key=bool(project.tenable_vm_secret_key_encrypted),
        last_test_status=project.tenable_vm_last_test_status,
        last_test_message=project.tenable_vm_last_test_message,
        last_tested_at=project.tenable_vm_last_tested_at,
        last_sync_status=project.tenable_vm_last_sync_status,
        last_sync_message=project.tenable_vm_last_sync_message,
        last_synced_at=project.tenable_vm_last_synced_at,
        updated_at=project.tenable_vm_updated_at,
    )


def _wazuh_mode(project: models.Project) -> str:
    mode = (project.wazuh_mode or "api").strip().lower()
    return mode if mode in {"api", "agent"} else "api"


def _wazuh_api_configured(project: models.Project) -> bool:
    return bool(project.wazuh_api_base_url and project.wazuh_api_username and project.wazuh_api_password_encrypted)


def _wazuh_agent_configured(project: models.Project) -> bool:
    return bool(project.wazuh_agent_manager_address and (project.wazuh_agent_name or project.wazuh_agent_id))


def _wazuh_configured(project: models.Project) -> bool:
    return _wazuh_api_configured(project) if _wazuh_mode(project) == "api" else _wazuh_agent_configured(project)


def _build_wazuh_response(project: models.Project) -> schemas.WazuhIntegrationOut:
    try:
        api_password = wazuh.decrypt_value(project.wazuh_api_password_encrypted)
        agent_password = wazuh.decrypt_value(project.wazuh_agent_registration_password_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return schemas.WazuhIntegrationOut(
        project_id=project.id,
        enabled=bool(project.wazuh_enabled),
        mode=_wazuh_mode(project),
        configured=_wazuh_configured(project),
        api=schemas.WazuhApiSettingsOut(
            base_url=project.wazuh_api_base_url or wazuh.DEFAULT_WAZUH_API_BASE_URL,
            username=project.wazuh_api_username or "",
            verify_tls=bool(project.wazuh_api_verify_tls),
            password_masked=wazuh.mask_value(api_password),
            has_password=bool(project.wazuh_api_password_encrypted),
        ),
        agent=schemas.WazuhAgentSettingsOut(
            manager_address=project.wazuh_agent_manager_address or "",
            agent_name=project.wazuh_agent_name or "",
            agent_group=project.wazuh_agent_group or "",
            agent_id=project.wazuh_agent_id or "",
            registration_password_masked=wazuh.mask_value(agent_password),
            has_registration_password=bool(project.wazuh_agent_registration_password_encrypted),
        ),
        last_test_status=project.wazuh_last_test_status,
        last_test_message=project.wazuh_last_test_message,
        last_tested_at=project.wazuh_last_tested_at,
        updated_at=project.wazuh_updated_at,
    )


def _ai_provider_normalized(project: models.Project) -> str:
    provider = (project.ai_remediation_provider or "auto").strip().lower()
    if provider not in {"auto", "openai", "gemini", "anthropic", "heuristic"}:
        return "auto"
    return provider


def _build_ai_remediation_response(project: models.Project) -> schemas.AIRemediationIntegrationOut:
    try:
        api_key = tenable.decrypt_value(project.ai_remediation_api_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    provider = _ai_provider_normalized(project)
    has_api_key = bool(project.ai_remediation_api_key_encrypted)
    configured = provider in {"auto", "heuristic"} or has_api_key

    return schemas.AIRemediationIntegrationOut(
        project_id=project.id,
        enabled=bool(project.ai_remediation_enabled),
        configured=configured,
        provider=provider,
        model=project.ai_remediation_model or "",
        api_key_masked=tenable.mask_value(api_key),
        has_api_key=has_api_key,
        last_test_status=project.ai_remediation_last_test_status,
        last_test_message=project.ai_remediation_last_test_message,
        last_tested_at=project.ai_remediation_last_tested_at,
        updated_at=project.ai_remediation_updated_at,
    )


def _save_project(db: Session, project: models.Project) -> models.Project:
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


TENABLE_VM_SOURCE_TOOL = "tenable_vm"
TENABLE_WAS_SOURCE_TOOL = "tenable_was"
TENABLE_SOURCE_TOOL = TENABLE_VM_SOURCE_TOOL
TENABLE_SYNC_TAG = "tenable"
TENABLE_WAS_TAG = "tenable_was"
TENABLE_UUID_TAG_PREFIX = "tenable_uuid:"
TENABLE_WAS_ID_TAG_PREFIX = "tenable_was_id:"
TENABLE_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
UUID_LIKE_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
TENABLE_PLUGIN_ID_PATTERN = re.compile(r"^[1-9][0-9]{0,9}$")
TENABLE_HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
TENABLE_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.azure.internal",
    "instance-data.ec2.internal",
}


def _normalize_tenable_remediation_target(value: object) -> str:
    candidate = str(value or "").strip()
    if not candidate or len(candidate) > 253:
        raise ValueError("objetivo vacío o demasiado largo")
    if any(character.isspace() for character in candidate):
        raise ValueError("el objetivo contiene espacios")
    if any(token in candidate for token in (",", "/", "\\", "*", "?", "#", "@", "[", "]")):
        raise ValueError("el objetivo contiene caracteres no permitidos")

    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        normalized = candidate.rstrip(".").lower()
        numeric_labels = normalized.split(".")
        if (
            ":" in normalized
            or normalized.isdigit()
            or (len(numeric_labels) == 4 and all(label.isdigit() for label in numeric_labels))
            or UUID_LIKE_PATTERN.fullmatch(normalized)
        ):
            raise ValueError("el objetivo no es una IP o hostname válido")
        if any(
            normalized == blocked or normalized.endswith(f".{blocked}")
            for blocked in TENABLE_BLOCKED_HOSTNAMES
        ):
            raise ValueError("el hostname no está permitido")
        if not TENABLE_HOSTNAME_PATTERN.fullmatch(normalized):
            raise ValueError("el hostname no tiene un formato válido")
        return normalized

    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise ValueError("la dirección IP no está permitida")
    return str(address)


def _resolve_tenable_remediation_finding(
    finding: models.Finding,
    asset: models.Asset,
) -> tuple[str, str]:
    raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
    source_payload = raw_payload.get("source") if isinstance(raw_payload.get("source"), dict) else {}
    if str(source_payload.get("tool") or "").strip().lower() != TENABLE_VM_SOURCE_TOOL:
        raise HTTPException(
            status_code=400,
            detail=f"El hallazgo #{finding.id} no proviene de Tenable VM y no admite un scan dirigido",
        )

    plugin_id = str(finding.rule_id or "").strip()
    source_plugin_id = str(source_payload.get("rule_id") or "").strip()
    if (
        not TENABLE_PLUGIN_ID_PATTERN.fullmatch(plugin_id)
        or source_plugin_id != plugin_id
        or not TENABLE_PLUGIN_ID_PATTERN.fullmatch(source_plugin_id)
    ):
        raise HTTPException(
            status_code=400,
            detail=f"El hallazgo #{finding.id} no tiene un plugin ID de Tenable válido",
        )

    source_asset_uuid = str(source_payload.get("asset_uuid") or "").strip()
    expected_asset_tag = f"{TENABLE_UUID_TAG_PREFIX}{source_asset_uuid}"
    if not source_asset_uuid or expected_asset_tag not in (asset.tags or []):
        raise HTTPException(
            status_code=400,
            detail=f"El hallazgo #{finding.id} no conserva una identidad de activo Tenable válida",
        )
    if asset.type != "host":
        raise HTTPException(
            status_code=400,
            detail=f"El activo del hallazgo #{finding.id} no es compatible con Tenable VM",
        )

    asset_payload = raw_payload.get("asset") if isinstance(raw_payload.get("asset"), dict) else {}
    for candidate in (asset_payload.get("ip"), asset_payload.get("hostname")):
        if not str(candidate or "").strip():
            continue
        try:
            return _normalize_tenable_remediation_target(candidate), plugin_id
        except ValueError:
            continue
    raise HTTPException(
        status_code=400,
        detail=f"El hallazgo #{finding.id} no tiene una IP o hostname válido importado desde Tenable",
    )


def _tenable_remediation_error_detail(exc: ValueError) -> str:
    message = str(exc)
    normalized = message.lower()
    if "401" in normalized or "credencial" in normalized:
        return "Tenable rechazó las credenciales configuradas para el proyecto"
    if "403" in normalized:
        return "Tenable rechazó la creación del scan. Verifica el rol Scan Operator y el límite de scans"
    if "429" in normalized:
        return "Tenable alcanzó el límite temporal de scans activos. Intenta nuevamente más tarde"
    if any(token in normalized for token in ("template de remediación", "scanners activos", "scanner seleccionado")):
        return message
    if "no se pudo conectar" in normalized:
        return "No se pudo conectar con Tenable para crear el scan de remediación"
    return "Tenable no pudo crear o lanzar el scan de remediación"


def _is_system_principal(principal: Principal) -> bool:
    return principal.kind == "api_key" and bool(principal.roles.intersection({"worker", "system"}))


def _tenable_sync_interval_minutes(project: models.Project) -> int:
    try:
        value = int(project.tenable_vm_sync_interval_minutes or 60)
    except (TypeError, ValueError):
        value = 60
    return max(5, min(value, 10080))


def _tenable_sync_configured(project: models.Project) -> bool:
    return bool(project.tenable_vm_enabled and project.tenable_vm_access_key_encrypted and project.tenable_vm_secret_key_encrypted)


def _record_tenable_sync_result(
    db: Session,
    *,
    project: models.Project,
    status: str,
    message: str,
    synced_at: datetime,
) -> models.Project:
    project.tenable_vm_last_sync_status = status
    project.tenable_vm_last_sync_message = message
    project.tenable_vm_last_synced_at = synced_at
    if not project.tenable_vm_updated_at:
        project.tenable_vm_updated_at = synced_at
    return _save_project(db, project)


def _list_due_tenable_sync_projects(db: Session) -> list[models.Project]:
    now = datetime.utcnow()
    projects = (
        db.execute(
            select(models.Project)
            .where(models.Project.tenable_vm_enabled.is_(True))
            .where(models.Project.tenable_vm_sync_enabled.is_(True))
        )
        .scalars()
        .all()
    )
    due: list[models.Project] = []
    for project in projects:
        if not _tenable_sync_configured(project):
            continue
        last_synced_at = project.tenable_vm_last_synced_at
        interval = timedelta(minutes=_tenable_sync_interval_minutes(project))
        if last_synced_at and last_synced_at > (now - interval):
            continue
        due.append(project)
    return due


def _resolve_tenable_sync_context(
    project_id: int,
    principal: Principal,
    db: Session,
) -> tuple[Optional[models.User], models.Project]:
    if _is_system_principal(principal):
        project = db.get(models.Project, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="Proyecto no encontrado")
        ensure_project_access(principal, project_id)
        return None, project
    return _require_project_context(project_id, principal, db, require_admin=True)


def _resolve_tenable_scan_context(
    project_id: int,
    principal: Principal,
    db: Session,
) -> tuple[Optional[models.User], models.Project]:
    if _is_system_principal(principal):
        project = db.get(models.Project, project_id)
        if not project:
            raise HTTPException(status_code=404, detail="Proyecto no encontrado")
        ensure_project_access(principal, project_id)
        return None, project
    user, project = _require_project_context(project_id, principal, db)
    return user, project


def _run_tenable_vm_sync(
    db: Session,
    *,
    project: models.Project,
    scan_id: int | None = None,
) -> schemas.TenableVmSyncOut:
    synced_at = datetime.utcnow()

    if scan_id is not None:
        scan = db.get(models.Scan, scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        if scan.project_id != project.id:
            raise HTTPException(status_code=400, detail="El escaneo no pertenece a este proyecto")

    if not project.tenable_vm_enabled:
        message = "La integración de Tenable VM no está habilitada para este proyecto"
        _record_tenable_sync_result(db, project=project, status="failed", message=message, synced_at=synced_at)
        raise HTTPException(status_code=400, detail=message)

    try:
        access_key = tenable.decrypt_value(project.tenable_vm_access_key_encrypted)
        secret_key = tenable.decrypt_value(project.tenable_vm_secret_key_encrypted)
    except ValueError as exc:
        _record_tenable_sync_result(db, project=project, status="failed", message=str(exc), synced_at=synced_at)
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if not access_key or not secret_key:
        message = "No hay credenciales configuradas para Tenable VM"
        _record_tenable_sync_result(db, project=project, status="failed", message=message, synced_at=synced_at)
        raise HTTPException(status_code=400, detail=message)

    try:
        snapshot = tenable.fetch_inventory_snapshot(
            base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
            access_key=access_key,
            secret_key=secret_key,
        )
        result = _sync_tenable_vm_snapshot(db, project=project, snapshot=snapshot, scan_id=scan_id)
        was_vulnerabilities = [
            item for item in snapshot.get("was_vulnerabilities", []) if isinstance(item, dict)
        ]
        if was_vulnerabilities:
            was_result = _sync_tenable_was_snapshot(
                db,
                project=project,
                vulnerabilities=was_vulnerabilities,
                scan_id=scan_id,
            )
            result = _combine_tenable_sync_results(result, was_result)
        if snapshot.get("was_error"):
            result = _combine_tenable_sync_results(result, was_error=str(snapshot["was_error"]))
    except ValueError as exc:
        db.rollback()
        _record_tenable_sync_result(db, project=project, status="failed", message=str(exc), synced_at=synced_at)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        message = "No se pudo guardar la sincronización de Tenable VM por un conflicto de datos"
        _record_tenable_sync_result(db, project=project, status="failed", message=message, synced_at=synced_at)
        raise HTTPException(status_code=400, detail=message) from exc

    try:
        agents_created, agents_updated = _sync_tenable_agents(
            db, project=project, access_key=access_key, secret_key=secret_key
        )
        result.agents_created = agents_created
        result.agents_updated = agents_updated
    except ValueError:
        db.rollback()
        # Los agentes son un dato adicional: si Tenable rechaza la llamada (p.ej. sin scanners
        # visibles con esa API key) no se debe tumbar la sincronización de assets/findings/software.
        pass

    _record_tenable_sync_result(db, project=project, status="success", message=result.message, synced_at=synced_at)
    return result


def _run_tenable_vm_remote_scan(
    db: Session,
    *,
    project: models.Project,
    asset: models.Asset,
    scan_id: int,
) -> schemas.TenableVmSyncOut:
    if asset.project_id != project.id:
        raise HTTPException(status_code=400, detail="El activo no pertenece al proyecto")
    if asset.type not in {"host", "web_app", "api", "network_range"}:
        raise HTTPException(status_code=400, detail="El tipo de activo no es compatible con Advanced Network Scan")

    target = (asset.uri or asset.name or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="El activo no tiene un objetivo válido para escanear en Tenable")

    try:
        access_key = tenable.decrypt_value(project.tenable_vm_access_key_encrypted)
        secret_key = tenable.decrypt_value(project.tenable_vm_secret_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if not access_key or not secret_key:
        raise HTTPException(status_code=400, detail="No hay credenciales configuradas para Tenable VM")

    remote_scan: dict[str, Any] | None = None
    try:
        remote_scan = tenable.create_and_launch_scan(
            base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
            access_key=access_key,
            secret_key=secret_key,
            scan_name=f"{project.name} - {asset.name or asset.uri} - CYWEX",
            target=target,
        )
        tenable.wait_for_scan_completion(
            base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
            access_key=access_key,
            secret_key=secret_key,
            scan_id=remote_scan["scan_id"],
        )
        tenant_snapshot = tenable.fetch_inventory_snapshot(
            base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
            access_key=access_key,
            secret_key=secret_key,
        )
        snapshot = _filter_tenable_snapshot_for_asset(tenant_snapshot, asset)
        result = _sync_tenable_vm_snapshot(
            db,
            project=project,
            snapshot=snapshot,
            scan_id=scan_id,
            partial=True,
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="No se pudo guardar el resultado del scan remoto de Tenable VM",
        ) from exc

    return schemas.TenableVmSyncOut(
        message=f"Scan remoto de Tenable completado para {asset.name or asset.uri}. {result.message}",
        remote_scan_id=int(remote_scan["scan_id"]) if remote_scan and remote_scan.get("scan_id") else None,
        remote_scan_uuid=remote_scan.get("scan_uuid") if remote_scan else None,
        remote_scanner_name=remote_scan.get("scanner_name") if remote_scan else None,
        assets_total=result.assets_total,
        assets_created=result.assets_created,
        assets_updated=result.assets_updated,
        findings_total=result.findings_total,
        findings_created=result.findings_created,
        findings_updated=result.findings_updated,
        findings_fixed=result.findings_fixed,
    )


def _clip_text(value: object, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit]


def _coerce_string_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (int, float)):
        text = str(value).strip()
        return [text] if text else []
    if isinstance(value, dict):
        values: list[str] = []
        for key in ("name", "value", "id", "title", "display"):
            values.extend(_coerce_string_list(value.get(key)))
        return values
    if isinstance(value, (list, tuple, set)):
        values: list[str] = []
        for item in value:
            values.extend(_coerce_string_list(item))
        return values
    return []


def _unique_strings(values: list[str]) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        output.append(text)
    return output


def _first_string(*values: object) -> str:
    for value in values:
        items = _coerce_string_list(value)
        if items:
            return items[0]
    return ""


def _parse_float(value: object) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _first_float(*values: object) -> Optional[float]:
    for value in values:
        parsed = _parse_float(value)
        if parsed is not None:
            return parsed
    return None


def _merge_tags(existing: object, additions: object) -> list[str]:
    return _unique_strings(_coerce_string_list(existing) + _coerce_string_list(additions))


def _looks_like_uuid(value: object) -> bool:
    text = str(value or "").strip()
    return bool(text and UUID_LIKE_PATTERN.fullmatch(text))


def _tenable_asset_value_is_placeholder(value: object, external_id: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return True
    if external_id and text == external_id:
        return True
    return _looks_like_uuid(text)


def _merge_tenable_asset_profile(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    external_id = existing.get("external_id") or incoming.get("external_id") or ""
    existing["external_id"] = external_id

    if incoming.get("hostname") and not _tenable_asset_value_is_placeholder(incoming.get("hostname"), external_id):
        existing["hostname"] = incoming["hostname"]
    elif "hostname" not in existing:
        existing["hostname"] = incoming.get("hostname") or ""

    if incoming.get("ip") and not _tenable_asset_value_is_placeholder(incoming.get("ip"), external_id):
        existing["ip"] = incoming["ip"]
    elif "ip" not in existing:
        existing["ip"] = incoming.get("ip") or ""

    current_name = existing.get("name") or ""
    incoming_name = incoming.get("name") or ""
    if incoming_name and (
        _tenable_asset_value_is_placeholder(current_name, external_id)
        or current_name == existing.get("uri")
    ):
        existing["name"] = incoming_name

    current_uri = existing.get("uri") or ""
    incoming_uri = incoming.get("uri") or ""
    if incoming_uri and _tenable_asset_value_is_placeholder(current_uri, external_id):
        existing["uri"] = incoming_uri

    existing["tags"] = _merge_tags(existing.get("tags"), incoming.get("tags"))
    merged_details = dict(existing.get("details") or {})
    merged_details.update(incoming.get("details") or {})
    existing["details"] = merged_details
    return existing


def _filter_tenable_snapshot_for_asset(
    snapshot: dict[str, list[dict[str, Any]]],
    asset: models.Asset,
) -> dict[str, list[dict[str, Any]]]:
    target_tokens = {
        str(asset.uri or "").strip().lower(),
        str(asset.name or "").strip().lower(),
    }
    for tag in asset.tags or []:
        if isinstance(tag, str) and tag.startswith(TENABLE_UUID_TAG_PREFIX):
            target_tokens.add(tag[len(TENABLE_UUID_TAG_PREFIX):].strip().lower())
    target_tokens.discard("")

    def matches(raw_asset: dict[str, Any], fallback_id: str = "") -> bool:
        profile = _extract_tenable_asset_profile(raw_asset, fallback_id=fallback_id)
        candidates = {
            str(profile.get("external_id") or "").strip().lower(),
            str(profile.get("hostname") or "").strip().lower(),
            str(profile.get("ip") or "").strip().lower(),
            str(profile.get("name") or "").strip().lower(),
            str(profile.get("uri") or "").strip().lower(),
        }
        candidates.discard("")
        return bool(candidates.intersection(target_tokens))

    assets = [
        item for item in snapshot.get("assets", [])
        if isinstance(item, dict) and matches(item)
    ]
    vulnerabilities = [
        item for item in snapshot.get("vulnerabilities", [])
        if isinstance(item, dict)
        and matches(
            item.get("asset") if isinstance(item.get("asset"), dict) else {},
            fallback_id=_first_string(
                item.get("asset_uuid"),
                (item.get("asset") or {}).get("uuid") if isinstance(item.get("asset"), dict) else "",
                (item.get("asset") or {}).get("id") if isinstance(item.get("asset"), dict) else "",
            ),
        )
    ]
    return {
        "assets": assets,
        "vulnerabilities": vulnerabilities,
    }


def _dedupe_tenable_asset_profiles(
    asset_profiles_by_id: dict[str, dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    deduped_profiles: dict[str, dict[str, Any]] = {}
    canonical_id_by_key: dict[str, str] = {}
    canonical_id_by_external_id: dict[str, str] = {}

    for external_id in sorted(asset_profiles_by_id):
        profile = asset_profiles_by_id[external_id]
        key = (profile.get("uri") or profile.get("name") or external_id or "").strip().lower()
        canonical_external_id = canonical_id_by_key.get(key)
        if canonical_external_id:
            _merge_tenable_asset_profile(deduped_profiles[canonical_external_id], profile)
            canonical_id_by_external_id[external_id] = canonical_external_id
            continue

        canonical_id_by_key[key] = external_id
        canonical_id_by_external_id[external_id] = external_id
        deduped_profiles[external_id] = dict(profile)

    return deduped_profiles, canonical_id_by_external_id


def _merge_duplicate_project_assets(
    db: Session,
    *,
    source_asset: models.Asset,
    target_asset: models.Asset,
) -> models.Asset:
    if source_asset.id == target_asset.id:
        return target_asset

    findings = db.execute(select(models.Finding).where(models.Finding.asset_id == source_asset.id)).scalars().all()
    for finding in findings:
        finding.asset_id = target_asset.id
        finding.updated_at = datetime.utcnow()
        db.add(finding)

    target_asset.tags = _merge_tags(target_asset.tags, source_asset.tags)
    if _tenable_asset_value_is_placeholder(target_asset.name, "") and source_asset.name:
        target_asset.name = source_asset.name
    db.add(target_asset)
    db.flush()
    db.delete(source_asset)
    db.flush()
    return target_asset


def _replace_deleted_asset_references(
    *,
    asset_by_tenable_uuid: dict[str, models.Asset],
    asset_by_uri: dict[str, models.Asset],
    deleted_asset_id: int,
    surviving_asset: models.Asset,
) -> None:
    for external_id, mapped_asset in list(asset_by_tenable_uuid.items()):
        if mapped_asset.id == deleted_asset_id:
            asset_by_tenable_uuid[external_id] = surviving_asset

    for uri, mapped_asset in list(asset_by_uri.items()):
        if mapped_asset.id == deleted_asset_id:
            asset_by_uri[uri] = surviving_asset


def _normalize_tenable_severity(value: object) -> str:
    normalized = _first_string(value).lower()
    mapping = {
        "0": "info",
        "1": "low",
        "2": "medium",
        "3": "high",
        "4": "critical",
        "info": "info",
        "informational": "info",
        "none": "info",
        "low": "low",
        "medium": "medium",
        "med": "medium",
        "high": "high",
        "critical": "critical",
        "crit": "critical",
    }
    return mapping.get(normalized, "info")


def _stronger_severity(current: str, candidate: str) -> str:
    current_value = TENABLE_SEVERITY_ORDER.get(current or "info", 0)
    candidate_value = TENABLE_SEVERITY_ORDER.get(candidate or "info", 0)
    return candidate if candidate_value > current_value else current


def _normalize_tenable_status(value: object) -> str:
    normalized = _first_string(value).lower()
    if normalized in {"fixed", "closed"}:
        return "fixed"
    return "open"


def _normalize_tenable_source_state(value: object) -> str:
    normalized = _first_string(value).lower()
    mapping = {
        "open": "open",
        "active": "open",
        "reopened": "reopened",
        "resurfaced": "reopened",
        "fixed": "fixed",
        "closed": "fixed",
    }
    return mapping.get(normalized, "open")


def _extract_tenable_asset_profile(raw_asset: dict[str, Any], fallback_id: str = "") -> dict[str, Any]:
    external_id = _first_string(raw_asset.get("id"), raw_asset.get("uuid"), raw_asset.get("asset_uuid"), fallback_id)
    network = raw_asset.get("network") if isinstance(raw_asset.get("network"), dict) else {}
    scan = raw_asset.get("scan") if isinstance(raw_asset.get("scan"), dict) else {}
    network_interfaces = network.get("network_interfaces") if isinstance(network.get("network_interfaces"), list) else []
    hostnames = _unique_strings(
        _coerce_string_list(raw_asset.get("hostname"))
        + _coerce_string_list(raw_asset.get("hostnames"))
        + _coerce_string_list(raw_asset.get("fqdn"))
        + _coerce_string_list(raw_asset.get("display_fqdn"))
        + _coerce_string_list(raw_asset.get("display_name"))
        + _coerce_string_list(raw_asset.get("netbios_name"))
        + _coerce_string_list(raw_asset.get("agent_name"))
        + _coerce_string_list(raw_asset.get("name"))
        + _coerce_string_list(network.get("hostnames"))
        + _coerce_string_list(network.get("fqdns"))
        + _coerce_string_list([item.get("hostnames") for item in network_interfaces if isinstance(item, dict)])
        + _coerce_string_list([item.get("fqdns") for item in network_interfaces if isinstance(item, dict)])
    )
    ip_addresses = _unique_strings(
        _coerce_string_list(raw_asset.get("ipv4"))
        + _coerce_string_list(raw_asset.get("display_ipv4"))
        + _coerce_string_list(raw_asset.get("ip"))
        + _coerce_string_list(raw_asset.get("ip_address"))
        + _coerce_string_list(raw_asset.get("public_ip"))
        + _coerce_string_list(raw_asset.get("public_ipv4"))
        + _coerce_string_list(raw_asset.get("private_ipv4"))
        + _coerce_string_list(raw_asset.get("ipv6"))
        + _coerce_string_list(raw_asset.get("display_ipv6"))
        + _coerce_string_list(network.get("ipv4s"))
        + _coerce_string_list(network.get("ipv6s"))
        + _coerce_string_list([item.get("ipv4s") for item in network_interfaces if isinstance(item, dict)])
        + _coerce_string_list([item.get("ipv6s") for item in network_interfaces if isinstance(item, dict)])
        + _coerce_string_list(scan.get("last_scan_target"))
    )
    preferred_hostname = hostnames[0] if hostnames else ""
    preferred_ip = ip_addresses[0] if ip_addresses else ""
    name = _clip_text(preferred_hostname or preferred_ip or external_id or "Activo Tenable", 255)
    # `uri` carries the network address (IP). It must never fall back to the hostname:
    # doing so used to duplicate the hostname into both `name` and `uri`, which made the
    # frontend's "no reliable identity" heuristic (name == uri) misfire for hosts that
    # actually have a real hostname but simply weren't assigned an IP by Tenable.
    uri = _clip_text(preferred_ip or external_id or name, 1024)

    operating_systems = _unique_strings(
        _coerce_string_list(raw_asset.get("operating_system"))
        + _coerce_string_list(raw_asset.get("operating_systems"))
    )
    system_types = _unique_strings(
        _coerce_string_list(raw_asset.get("system_type"))
        + _coerce_string_list(raw_asset.get("system_types"))
    )
    agent_names = _unique_strings(
        _coerce_string_list(raw_asset.get("agent_name"))
        + _coerce_string_list(raw_asset.get("agent_names"))
    )
    mac_addresses = _unique_strings(
        _coerce_string_list(raw_asset.get("mac_address"))
        + _coerce_string_list(raw_asset.get("mac_addresses"))
        + _coerce_string_list([item.get("mac_addresses") for item in network_interfaces if isinstance(item, dict)])
    )
    network_name = _first_string(network.get("name"), raw_asset.get("network_name"))
    last_seen = _first_string(
        raw_asset.get("last_seen"),
        raw_asset.get("last_scan_time"),
        raw_asset.get("last_authenticated_scan_date"),
        raw_asset.get("last_licensed_scan_date"),
    )
    details: dict[str, Any] = {}
    if operating_systems:
        details["operating_systems"] = operating_systems
    if system_types:
        details["system_types"] = system_types
    if agent_names:
        details["agent_names"] = agent_names
    if mac_addresses:
        details["mac_addresses"] = mac_addresses
    if network_name:
        details["network_name"] = network_name
    if last_seen:
        details["last_seen"] = last_seen
    if len(hostnames) > 1:
        details["all_hostnames"] = hostnames
    if len(ip_addresses) > 1:
        details["all_ip_addresses"] = ip_addresses

    tags = [TENABLE_SYNC_TAG]
    if external_id:
        tags.append(f"{TENABLE_UUID_TAG_PREFIX}{external_id}")
    return {
        "external_id": external_id,
        "hostname": preferred_hostname,
        "ip": preferred_ip,
        "name": name,
        "uri": uri,
        "tags": tags,
        "details": details,
    }


TENABLE_CPE_PART_LABELS = {
    "a": "Application",
    "o": "Operating System",
    "h": "Hardware",
}
TENABLE_CPE_PATTERN = re.compile(r"^cpe:/(?P<part>[aoh]):(?P<vendor>[^:]*):(?P<product>[^:]*)(?::(?P<version>[^:]*))?")


def _parse_tenable_cpe_entries(raw_entries: object) -> list[dict[str, str]]:
    """Parse Tenable's `installed_software` field: a list of CPE 2.2 URIs like
    `cpe:/a:vendor:product:version`. The CPE "part" (a/o/h) maps directly to the
    Application/Operating System/Hardware categories Tenable's own UI shows."""
    entries = raw_entries if isinstance(raw_entries, list) else []
    parsed: dict[tuple[str, str, str], dict[str, str]] = {}
    for entry in entries:
        text = str(entry or "").strip()
        if not text:
            continue
        match = TENABLE_CPE_PATTERN.match(text)
        if not match:
            continue
        vendor = (match.group("vendor") or "").replace("_", " ").strip()
        product = (match.group("product") or "").replace("_", " ").strip()
        version = (match.group("version") or "").strip()
        if not product:
            continue
        key = (vendor.lower(), product.lower(), version.lower())
        parsed[key] = {
            "vendor": _clip_text(vendor, 255),
            "product": _clip_text(product, 255),
            "version": _clip_text(version, 128),
            "product_type": TENABLE_CPE_PART_LABELS.get(match.group("part"), "Application"),
        }
    return list(parsed.values())


def _build_tenable_finding_snapshot(raw_vuln: dict[str, Any], asset_profile: dict[str, Any]) -> Optional[dict[str, Any]]:
    plugin = raw_vuln.get("plugin") if isinstance(raw_vuln.get("plugin"), dict) else {}
    plugin_id = _first_string(plugin.get("id"), raw_vuln.get("plugin_id"))
    title = _clip_text(
        _first_string(plugin.get("name"), raw_vuln.get("plugin_name"), raw_vuln.get("name"), f"Plugin {plugin_id}"),
        512,
    )
    if not asset_profile.get("external_id") or not plugin_id or not title:
        return None

    description = _first_string(plugin.get("description"), raw_vuln.get("description"), plugin.get("synopsis"), raw_vuln.get("synopsis"))
    recommendation = _first_string(plugin.get("solution"), raw_vuln.get("solution"), raw_vuln.get("recommendation"))
    references_values = _unique_strings(
        _coerce_string_list(plugin.get("see_also"))
        + _coerce_string_list(plugin.get("xref"))
        + _coerce_string_list(plugin.get("cve"))
        + _coerce_string_list(raw_vuln.get("see_also"))
        + _coerce_string_list(raw_vuln.get("cve"))
    )
    cwe = _clip_text(
        ", ".join(_unique_strings(_coerce_string_list(plugin.get("cwe")) + _coerce_string_list(raw_vuln.get("cwe")))),
        64,
    )
    owasp = _clip_text(
        ", ".join(_unique_strings(_coerce_string_list(plugin.get("owasp")) + _coerce_string_list(raw_vuln.get("owasp")))),
        64,
    )
    severity = _normalize_tenable_severity(
        raw_vuln.get("severity") or raw_vuln.get("severity_id") or plugin.get("risk_factor")
    )
    status = _normalize_tenable_status(raw_vuln.get("state") or raw_vuln.get("status") or plugin.get("vulnerability_state"))
    source_state = _normalize_tenable_source_state(raw_vuln.get("state") or raw_vuln.get("status") or plugin.get("vulnerability_state"))
    fingerprint = "sha256:" + sha256(
        f"{TENABLE_SOURCE_TOOL}|{asset_profile['external_id']}|{plugin_id}".encode("utf-8")
    ).hexdigest()
    return {
        "fingerprint": fingerprint,
        "external_asset_id": asset_profile["external_id"],
        "rule_id": _clip_text(plugin_id, 255),
        "title": title,
        "severity": severity,
        "status": status,
        "source_state": source_state,
        "cwe": cwe,
        "owasp": owasp,
        "cvss_score": _first_float(
            plugin.get("cvss3_base_score"),
            raw_vuln.get("cvss3_base_score"),
            plugin.get("cvss_base_score"),
            raw_vuln.get("cvss_base_score"),
            raw_vuln.get("cvss_score"),
        ),
        "cvss_vector": _clip_text(
            _first_string(
                plugin.get("cvss3_vector"),
                raw_vuln.get("cvss3_vector"),
                plugin.get("cvss_vector"),
                raw_vuln.get("cvss_vector"),
            ),
            128,
        ),
        "description": description,
        "recommendation": recommendation,
        "references_values": references_values,
        "ports": _unique_strings(_coerce_string_list(raw_vuln.get("port")) + _coerce_string_list(raw_vuln.get("plugin_port"))),
        "protocols": _unique_strings(_coerce_string_list(raw_vuln.get("protocol")) + _coerce_string_list(raw_vuln.get("transport"))),
        "outputs": _unique_strings(_coerce_string_list(raw_vuln.get("plugin_output")) + _coerce_string_list(raw_vuln.get("output"))),
        "first_found": _first_string(raw_vuln.get("first_found"), raw_vuln.get("first_seen")),
        "last_found": _first_string(raw_vuln.get("last_found"), raw_vuln.get("last_seen")),
        "last_fixed": _first_string(raw_vuln.get("last_fixed")),
        "asset_name": asset_profile.get("name") or "",
        "asset_uri": asset_profile.get("uri") or "",
        "asset_hostname": asset_profile.get("hostname") or "",
        "asset_ip": asset_profile.get("ip") or "",
    }


def _merge_tenable_finding_snapshot(target: dict[str, Any], raw_vuln: dict[str, Any]) -> None:
    plugin = raw_vuln.get("plugin") if isinstance(raw_vuln.get("plugin"), dict) else {}
    candidate_severity = _normalize_tenable_severity(
        raw_vuln.get("severity") or raw_vuln.get("severity_id") or plugin.get("risk_factor")
    )
    target["severity"] = _stronger_severity(target.get("severity", "info"), candidate_severity)
    target["status"] = _normalize_tenable_status(raw_vuln.get("state") or raw_vuln.get("status"))
    target["source_state"] = _normalize_tenable_source_state(raw_vuln.get("state") or raw_vuln.get("status"))
    target["references_values"] = _unique_strings(
        target.get("references_values", [])
        + _coerce_string_list(plugin.get("see_also"))
        + _coerce_string_list(plugin.get("xref"))
        + _coerce_string_list(plugin.get("cve"))
        + _coerce_string_list(raw_vuln.get("see_also"))
        + _coerce_string_list(raw_vuln.get("cve"))
    )
    target["ports"] = _unique_strings(
        target.get("ports", [])
        + _coerce_string_list(raw_vuln.get("port"))
        + _coerce_string_list(raw_vuln.get("plugin_port"))
    )
    target["protocols"] = _unique_strings(
        target.get("protocols", [])
        + _coerce_string_list(raw_vuln.get("protocol"))
        + _coerce_string_list(raw_vuln.get("transport"))
    )
    target["outputs"] = _unique_strings(
        target.get("outputs", [])
        + _coerce_string_list(raw_vuln.get("plugin_output"))
        + _coerce_string_list(raw_vuln.get("output"))
    )

    if target.get("cvss_score") is None:
        target["cvss_score"] = _first_float(
            plugin.get("cvss3_base_score"),
            raw_vuln.get("cvss3_base_score"),
            plugin.get("cvss_base_score"),
            raw_vuln.get("cvss_base_score"),
            raw_vuln.get("cvss_score"),
        )
    if not target.get("cvss_vector"):
        target["cvss_vector"] = _clip_text(
            _first_string(
                plugin.get("cvss3_vector"),
                raw_vuln.get("cvss3_vector"),
                plugin.get("cvss_vector"),
                raw_vuln.get("cvss_vector"),
            ),
            128,
        )
    if not target.get("description"):
        target["description"] = _first_string(
            plugin.get("description"),
            raw_vuln.get("description"),
            plugin.get("synopsis"),
            raw_vuln.get("synopsis"),
        )
    if not target.get("recommendation"):
        target["recommendation"] = _first_string(
            plugin.get("solution"),
            raw_vuln.get("solution"),
            raw_vuln.get("recommendation"),
        )
    if not target.get("first_found"):
        target["first_found"] = _first_string(raw_vuln.get("first_found"), raw_vuln.get("first_seen"))
    if _first_string(raw_vuln.get("last_found"), raw_vuln.get("last_seen")):
        target["last_found"] = _first_string(raw_vuln.get("last_found"), raw_vuln.get("last_seen"))
    if _first_string(raw_vuln.get("last_fixed")):
        target["last_fixed"] = _first_string(raw_vuln.get("last_fixed"))


def _finalize_tenable_finding_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    description = snapshot.get("description") or "Hallazgo importado desde Tenable VM."
    ports = snapshot.get("ports") or []
    protocols = snapshot.get("protocols") or []
    if ports:
        description = f"{description}\n\nPuertos observados: {', '.join(ports)}."
    recommendation = snapshot.get("recommendation") or None
    references_values = snapshot.get("references_values") or []
    references = "\n".join(references_values) if references_values else None
    raw_payload = {
        "source": {
            "tool": TENABLE_SOURCE_TOOL,
            "rule_id": snapshot["rule_id"],
            "asset_uuid": snapshot["external_asset_id"],
            "state": str(snapshot.get("source_state") or "open").upper(),
        },
        "asset": {
            "name": snapshot.get("asset_name") or "",
            "uri": snapshot.get("asset_uri") or "",
            "type": "host",
            "hostname": snapshot.get("asset_hostname") or "",
            "ip": snapshot.get("asset_ip") or "",
        },
        "finding": {
            "title": snapshot["title"],
            "severity": snapshot["severity"],
            "status": snapshot["status"],
            "cwe": snapshot.get("cwe") or "",
            "owasp": snapshot.get("owasp") or "",
            "description": description,
            "recommendation": recommendation or "",
            "references": references or "",
            "fingerprint": snapshot["fingerprint"],
            "cvss": {
                "score": snapshot.get("cvss_score"),
                "vector": snapshot.get("cvss_vector") or "",
            },
            "ports": ports,
            "protocols": protocols,
            "plugin_output": snapshot.get("outputs") or [],
            "first_found": snapshot.get("first_found") or "",
            "last_found": snapshot.get("last_found") or "",
            "last_fixed": snapshot.get("last_fixed") or "",
        },
    }
    return {
        "fingerprint": snapshot["fingerprint"],
        "external_asset_id": snapshot["external_asset_id"],
        "rule_id": snapshot["rule_id"],
        "title": snapshot["title"],
        "severity": snapshot["severity"],
        "status": snapshot["status"],
        "cwe": snapshot.get("cwe") or "",
        "owasp": snapshot.get("owasp") or "",
        "cvss_score": snapshot.get("cvss_score"),
        "cvss_vector": snapshot.get("cvss_vector") or "",
        "description": description,
        "recommendation": recommendation,
        "references": references,
        "raw": raw_payload,
    }


def _sync_tenable_vm_snapshot(
    db: Session,
    *,
    project: models.Project,
    snapshot: dict[str, Any],
    scan_id: int | None = None,
    partial: bool = False,
) -> schemas.TenableVmSyncOut:
    raw_assets = [item for item in snapshot.get("assets", []) if isinstance(item, dict)]
    raw_vulnerabilities = [item for item in snapshot.get("vulnerabilities", []) if isinstance(item, dict)]

    asset_profiles_by_id: dict[str, dict[str, Any]] = {}
    for raw_asset in raw_assets:
        asset_profile = _extract_tenable_asset_profile(raw_asset)
        if asset_profile.get("external_id"):
            asset_profiles_by_id[asset_profile["external_id"]] = asset_profile

    finding_snapshots: dict[str, dict[str, Any]] = {}
    for raw_vuln in raw_vulnerabilities:
        raw_asset = raw_vuln.get("asset") if isinstance(raw_vuln.get("asset"), dict) else {}
        fallback_asset_id = _first_string(raw_vuln.get("asset_uuid"), raw_asset.get("uuid"), raw_asset.get("id"))
        incoming_asset_profile = _extract_tenable_asset_profile(raw_asset, fallback_id=fallback_asset_id)
        if not incoming_asset_profile.get("external_id"):
            continue
        existing_asset_profile = asset_profiles_by_id.get(incoming_asset_profile["external_id"])
        if existing_asset_profile:
            asset_profile = _merge_tenable_asset_profile(existing_asset_profile, incoming_asset_profile)
        else:
            asset_profile = incoming_asset_profile
            asset_profiles_by_id[incoming_asset_profile["external_id"]] = asset_profile

        finding_snapshot = _build_tenable_finding_snapshot(raw_vuln, asset_profile)
        if not finding_snapshot:
            continue
        existing_snapshot = finding_snapshots.get(finding_snapshot["fingerprint"])
        if existing_snapshot:
            _merge_tenable_finding_snapshot(existing_snapshot, raw_vuln)
        else:
            finding_snapshots[finding_snapshot["fingerprint"]] = finding_snapshot

    asset_profiles_by_id, canonical_asset_id_by_external_id = _dedupe_tenable_asset_profiles(asset_profiles_by_id)

    project_assets = db.execute(select(models.Asset).where(models.Asset.project_id == project.id)).scalars().all()
    existing_assets_by_tenable_uuid: dict[str, models.Asset] = {}
    existing_assets_by_uri: dict[str, models.Asset] = {}
    for asset in project_assets:
        if asset.uri:
            existing_assets_by_uri[asset.uri] = asset
        for tag in asset.tags or []:
            if isinstance(tag, str) and tag.startswith(TENABLE_UUID_TAG_PREFIX):
                existing_assets_by_tenable_uuid[tag[len(TENABLE_UUID_TAG_PREFIX):]] = asset
                break

    db_assets_by_tenable_uuid: dict[str, models.Asset] = {}
    assets_created = 0
    assets_updated = 0
    touched_asset_ids: set[int] = set()

    for external_id in sorted(asset_profiles_by_id):
        asset_profile = asset_profiles_by_id[external_id]
        uuid_matched_asset = existing_assets_by_tenable_uuid.get(external_id)
        uri_matched_asset = existing_assets_by_uri.get(asset_profile["uri"]) if asset_profile.get("uri") else None
        matched_by_uri = uri_matched_asset is not None

        if uuid_matched_asset and uri_matched_asset and uuid_matched_asset.id != uri_matched_asset.id:
            deleted_asset_id = uuid_matched_asset.id
            existing_asset = _merge_duplicate_project_assets(
                db,
                source_asset=uuid_matched_asset,
                target_asset=uri_matched_asset,
            )
            _replace_deleted_asset_references(
                asset_by_tenable_uuid=existing_assets_by_tenable_uuid,
                asset_by_uri=existing_assets_by_uri,
                deleted_asset_id=deleted_asset_id,
                surviving_asset=existing_asset,
            )
            existing_assets_by_uri[existing_asset.uri] = existing_asset
            existing_assets_by_tenable_uuid[external_id] = existing_asset
        else:
            existing_asset = uri_matched_asset or uuid_matched_asset

        if existing_asset:
            changed = False
            managed_by_tenable = not matched_by_uri or any(
                isinstance(tag, str) and tag == f"{TENABLE_UUID_TAG_PREFIX}{external_id}"
                for tag in (existing_asset.tags or [])
            )
            desired_name = asset_profile.get("name") or existing_asset.name
            if desired_name and managed_by_tenable and existing_asset.name != desired_name:
                existing_asset.name = desired_name
                changed = True
            elif desired_name and matched_by_uri and existing_asset.name in {"", existing_asset.uri}:
                existing_asset.name = desired_name
                changed = True
            if asset_profile.get("uri") and existing_asset.uri != asset_profile["uri"]:
                existing_asset.uri = asset_profile["uri"]
                changed = True
            if existing_asset.type != "host":
                existing_asset.type = "host"
                changed = True

            merged_tags = _merge_tags(existing_asset.tags, asset_profile.get("tags"))
            if merged_tags != (existing_asset.tags or []):
                existing_asset.tags = merged_tags
                changed = True
            incoming_details = asset_profile.get("details") or {}
            if incoming_details:
                merged_details = dict(existing_asset.tenable_details or {})
                merged_details.update(incoming_details)
                if merged_details != (existing_asset.tenable_details or {}):
                    existing_asset.tenable_details = merged_details
                    changed = True
            if changed:
                db.add(existing_asset)
                assets_updated += 1
            if existing_asset.uri:
                existing_assets_by_uri[existing_asset.uri] = existing_asset
            existing_assets_by_tenable_uuid[external_id] = existing_asset
            db_assets_by_tenable_uuid[external_id] = existing_asset
            touched_asset_ids.add(existing_asset.id)
            continue

        created_asset = models.Asset(
            name=asset_profile.get("name") or "Activo Tenable",
            uri=asset_profile.get("uri") or external_id,
            type="host",
            owner_email=None,
            environment=None,
            criticality=None,
            tags=asset_profile.get("tags") or [TENABLE_SYNC_TAG],
            tenable_details=asset_profile.get("details") or None,
            project_id=project.id,
        )
        db.add(created_asset)
        db.flush()
        db_assets_by_tenable_uuid[external_id] = created_asset
        touched_asset_ids.add(created_asset.id)
        assets_created += 1

    software_created = 0
    software_updated = 0
    existing_software_by_key: dict[tuple[int, str, str], models.AssetSoftware] = {}
    for row in (
        db.execute(
            select(models.AssetSoftware)
            .join(models.Asset, models.Asset.id == models.AssetSoftware.asset_id)
            .where(models.Asset.project_id == project.id)
        )
        .scalars()
        .all()
    ):
        existing_software_by_key[(row.asset_id, (row.product or "").lower(), (row.version or "").lower())] = row

    now_software = datetime.utcnow()
    for raw_asset in raw_assets:
        raw_external_id = _first_string(raw_asset.get("id"), raw_asset.get("uuid"), raw_asset.get("asset_uuid"))
        if not raw_external_id:
            continue
        canonical_external_id = canonical_asset_id_by_external_id.get(raw_external_id, raw_external_id)
        target_asset = db_assets_by_tenable_uuid.get(canonical_external_id)
        if not target_asset:
            continue
        for entry in _parse_tenable_cpe_entries(raw_asset.get("installed_software")):
            key = (target_asset.id, entry["product"].lower(), entry["version"].lower())
            existing_row = existing_software_by_key.get(key)
            if existing_row:
                existing_row.last_seen = now_software
                if entry["vendor"] and existing_row.vendor != entry["vendor"]:
                    existing_row.vendor = entry["vendor"]
                if existing_row.product_type != entry["product_type"]:
                    existing_row.product_type = entry["product_type"]
                db.add(existing_row)
                software_updated += 1
            else:
                new_row = models.AssetSoftware(
                    asset_id=target_asset.id,
                    product=entry["product"],
                    vendor=entry["vendor"] or None,
                    version=entry["version"] or None,
                    product_type=entry["product_type"],
                    source=TENABLE_SOURCE_TOOL,
                    first_seen=now_software,
                    last_seen=now_software,
                )
                db.add(new_row)
                existing_software_by_key[key] = new_row
                software_created += 1

    existing_tenable_findings = (
        db.execute(
            select(models.Finding)
            .join(models.Asset, models.Asset.id == models.Finding.asset_id)
            .where(models.Asset.project_id == project.id)
            .where(models.Finding.raw["source"]["tool"].as_string() == TENABLE_SOURCE_TOOL)
        )
        .scalars()
        .all()
    )
    existing_findings_by_fingerprint: dict[str, models.Finding] = {}
    for finding in existing_tenable_findings:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        fingerprint = _first_string(finding_payload.get("fingerprint"))
        if fingerprint:
            existing_findings_by_fingerprint[fingerprint] = finding

    findings_created = 0
    findings_updated = 0
    findings_fixed = 0
    current_fingerprints: set[str] = set()
    now = datetime.utcnow()

    for fingerprint in sorted(finding_snapshots):
        finalized = _finalize_tenable_finding_snapshot(finding_snapshots[fingerprint])
        finalized["external_asset_id"] = canonical_asset_id_by_external_id.get(
            finalized["external_asset_id"], finalized["external_asset_id"]
        )
        asset = db_assets_by_tenable_uuid.get(finalized["external_asset_id"])
        if not asset:
            continue

        current_fingerprints.add(finalized["fingerprint"])
        existing_finding = existing_findings_by_fingerprint.get(finalized["fingerprint"])
        if existing_finding:
            changed = False
            for field in (
                "rule_id",
                "title",
                "severity",
                "status",
                "cwe",
                "owasp",
                "cvss_score",
                "cvss_vector",
                "description",
                "recommendation",
                "references",
            ):
                if getattr(existing_finding, field) != finalized[field]:
                    setattr(existing_finding, field, finalized[field])
                    changed = True
            if existing_finding.asset_id != asset.id:
                existing_finding.asset_id = asset.id
                changed = True
            if scan_id is not None and existing_finding.scan_id != scan_id:
                existing_finding.scan_id = scan_id
                changed = True
            if existing_finding.raw != finalized["raw"]:
                existing_finding.raw = finalized["raw"]
                changed = True
            if changed:
                existing_finding.updated_at = now
                db.add(existing_finding)
                findings_updated += 1
            continue

        db.add(
            models.Finding(
                rule_id=finalized["rule_id"],
                title=finalized["title"],
                severity=finalized["severity"],
                status=finalized["status"],
                cwe=finalized["cwe"],
                owasp=finalized["owasp"],
                cvss_score=finalized["cvss_score"],
                cvss_vector=finalized["cvss_vector"],
                description=finalized["description"],
                recommendation=finalized["recommendation"],
                references=finalized["references"],
                raw=finalized["raw"],
                asset_id=asset.id,
                scan_id=scan_id,
                assignee_user_id=None,
                created_at=now,
                updated_at=now,
            )
        )
        findings_created += 1

    for finding in existing_tenable_findings:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        fingerprint = _first_string(finding_payload.get("fingerprint"))
        if not fingerprint or fingerprint in current_fingerprints or finding.status == "fixed":
            continue
        if partial and finding.asset_id not in touched_asset_ids:
            continue
        finding.status = "fixed"
        if isinstance(raw_payload.get("source"), dict):
            raw_payload["source"]["state"] = "FIXED"
        if isinstance(finding_payload, dict):
            finding_payload["status"] = "fixed"
            finding_payload["last_fixed"] = now.isoformat()
        if scan_id is not None:
            finding.scan_id = scan_id
        finding.raw = raw_payload
        finding.updated_at = now
        db.add(finding)
        findings_fixed += 1

    db.commit()
    return schemas.TenableVmSyncOut(
        message=(
            f"Sincronización Tenable completada: {len(asset_profiles_by_id)} activos y "
            f"{len(finding_snapshots)} hallazgos activos procesados."
        ),
        assets_total=len(asset_profiles_by_id),
        assets_created=assets_created,
        assets_updated=assets_updated,
        findings_total=len(finding_snapshots),
        findings_created=findings_created,
        findings_updated=findings_updated,
        findings_fixed=findings_fixed,
        software_created=software_created,
        software_updated=software_updated,
    )


def _sync_tenable_agents(
    db: Session,
    *,
    project: models.Project,
    access_key: str,
    secret_key: str,
) -> tuple[int, int]:
    """Best-effort agent sync: returns (created, updated). Raises ValueError on API failure,
    left to the caller to decide whether that should fail the whole sync."""
    result = tenable.list_agents(
        base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
        access_key=access_key,
        secret_key=secret_key,
    )
    scanner_name = result.get("scanner_name") or ""

    project_assets_by_tenable_uuid: dict[str, models.Asset] = {}
    for asset in db.execute(select(models.Asset).where(models.Asset.project_id == project.id)).scalars().all():
        for tag in asset.tags or []:
            if isinstance(tag, str) and tag.startswith(TENABLE_UUID_TAG_PREFIX):
                project_assets_by_tenable_uuid[tag[len(TENABLE_UUID_TAG_PREFIX):]] = asset
                break

    existing_agents_by_uuid: dict[str, models.TenableAgent] = {
        agent.tenable_agent_id: agent
        for agent in db.execute(
            select(models.TenableAgent).where(models.TenableAgent.project_id == project.id)
        ).scalars().all()
    }

    created = 0
    updated = 0
    now = datetime.utcnow()
    for raw_agent in result.get("agents", []):
        agent_uuid = _first_string(raw_agent.get("uuid"))
        if not agent_uuid:
            continue
        last_connect_raw = raw_agent.get("last_connect")
        last_connect = (
            datetime.utcfromtimestamp(int(last_connect_raw)) if isinstance(last_connect_raw, (int, float)) else None
        )
        asset_uuid = _first_string(raw_agent.get("asset_uuid"))
        linked_asset = project_assets_by_tenable_uuid.get(asset_uuid) if asset_uuid else None

        existing = existing_agents_by_uuid.get(agent_uuid)
        if existing:
            existing.name = _first_string(raw_agent.get("name")) or existing.name
            existing.platform = _first_string(raw_agent.get("platform")) or existing.platform
            existing.ip = _first_string(raw_agent.get("ip")) or existing.ip
            existing.version = _first_string(raw_agent.get("core_version")) or existing.version
            existing.status = _first_string(raw_agent.get("status")) or existing.status
            existing.last_connect = last_connect or existing.last_connect
            existing.scanner_name = scanner_name or existing.scanner_name
            existing.asset_id = linked_asset.id if linked_asset else existing.asset_id
            existing.updated_at = now
            db.add(existing)
            updated += 1
        else:
            db.add(
                models.TenableAgent(
                    project_id=project.id,
                    tenable_agent_id=agent_uuid,
                    name=_first_string(raw_agent.get("name")),
                    platform=_first_string(raw_agent.get("platform")) or None,
                    ip=_first_string(raw_agent.get("ip")) or None,
                    version=_first_string(raw_agent.get("core_version")) or None,
                    status=_first_string(raw_agent.get("status")) or None,
                    last_connect=last_connect,
                    scanner_name=scanner_name or None,
                    asset_id=linked_asset.id if linked_asset else None,
                    created_at=now,
                    updated_at=now,
                )
            )
            created += 1

    db.commit()
    return created, updated


def _combine_tenable_sync_results(
    primary: schemas.TenableVmSyncOut,
    secondary: schemas.TenableVmSyncOut | None = None,
    *,
    was_error: str | None = None,
) -> schemas.TenableVmSyncOut:
    message_parts = [primary.message]
    if secondary:
        message_parts.append(secondary.message)
    if was_error:
        message_parts.append(f"Tenable WAS omitido: {was_error}")

    return schemas.TenableVmSyncOut(
        message=" ".join(part for part in message_parts if part),
        remote_scan_id=primary.remote_scan_id,
        remote_scan_uuid=primary.remote_scan_uuid,
        remote_scanner_name=primary.remote_scanner_name,
        assets_total=primary.assets_total + (secondary.assets_total if secondary else 0),
        assets_created=primary.assets_created + (secondary.assets_created if secondary else 0),
        assets_updated=primary.assets_updated + (secondary.assets_updated if secondary else 0),
        findings_total=primary.findings_total + (secondary.findings_total if secondary else 0),
        findings_created=primary.findings_created + (secondary.findings_created if secondary else 0),
        findings_updated=primary.findings_updated + (secondary.findings_updated if secondary else 0),
        findings_fixed=primary.findings_fixed + (secondary.findings_fixed if secondary else 0),
        software_created=primary.software_created + (secondary.software_created if secondary else 0),
        software_updated=primary.software_updated + (secondary.software_updated if secondary else 0),
        agents_created=primary.agents_created,
        agents_updated=primary.agents_updated,
    )


def _was_asset_external_id(uri: str) -> str:
    return "was:" + sha256(uri.encode("utf-8")).hexdigest()


def _normalize_was_asset_uri(raw_uri: str) -> str:
    normalized = _normalize_asset_uri(raw_uri)
    if "://" not in normalized:
        return _clip_text(normalized, 1024)
    parts = urlsplit(normalized)
    path = parts.path or "/"
    return _clip_text(urlunsplit((parts.scheme, parts.netloc, path, "", "")), 1024)


def _was_asset_name(uri: str) -> str:
    parts = urlsplit(uri)
    if parts.netloc:
        path = parts.path if parts.path and parts.path != "/" else ""
        return _clip_text(f"{parts.netloc}{path}" or uri, 255)
    return _clip_text(uri, 255)


def _extract_tenable_was_asset_profile(raw_vuln: dict[str, Any]) -> Optional[dict[str, Any]]:
    raw_uri = _first_string(raw_vuln.get("uri"), raw_vuln.get("found_on_url"), raw_vuln.get("url"))
    uri = _normalize_was_asset_uri(raw_uri)
    if not uri:
        return None
    external_id = _was_asset_external_id(uri)
    return {
        "external_id": external_id,
        "name": _was_asset_name(uri),
        "uri": uri,
        "tags": [TENABLE_SYNC_TAG, TENABLE_WAS_TAG, f"{TENABLE_WAS_ID_TAG_PREFIX}{external_id}"],
    }


def _build_was_description(plugin: dict[str, Any], raw_vuln: dict[str, Any]) -> str:
    details = raw_vuln.get("details") if isinstance(raw_vuln.get("details"), dict) else {}
    description = _first_string(plugin.get("description"), plugin.get("synopsis"), raw_vuln.get("description"))
    if not description:
        description = "Hallazgo importado desde Tenable WAS."
    evidence = _unique_strings(
        _coerce_string_list(details.get("output"))
        + _coerce_string_list(details.get("proof"))
        + _coerce_string_list(details.get("payload"))
        + _coerce_string_list(details.get("selector_url"))
    )
    if evidence:
        description = f"{description}\n\nEvidencia WAS: {' | '.join(evidence[:4])}"
    return description


def _build_tenable_was_finding_snapshot(
    raw_vuln: dict[str, Any],
    asset_profile: dict[str, Any],
) -> Optional[dict[str, Any]]:
    plugin = raw_vuln.get("plugin") if isinstance(raw_vuln.get("plugin"), dict) else {}
    plugin_id = _first_string(plugin.get("plugin_id"), raw_vuln.get("plugin_id"))
    vuln_id = _first_string(raw_vuln.get("vuln_id"), raw_vuln.get("id"))
    title = _clip_text(_first_string(plugin.get("name"), raw_vuln.get("name"), f"WAS Plugin {plugin_id}"), 512)
    if not plugin_id or not vuln_id or not title:
        return None

    references_values = _unique_strings(
        _coerce_string_list(plugin.get("see_also"))
        + _coerce_string_list(plugin.get("cves"))
        + _coerce_string_list(plugin.get("cwe"))
        + _coerce_string_list(plugin.get("owasp"))
    )
    cwe = _clip_text(
        ", ".join(_unique_strings(_coerce_string_list(plugin.get("cwe")) + _coerce_string_list(raw_vuln.get("cwe")))),
        64,
    )
    owasp = _clip_text(
        ", ".join(_unique_strings(_coerce_string_list(plugin.get("owasp")) + _coerce_string_list(raw_vuln.get("owasp")))),
        64,
    )
    severity = _normalize_tenable_severity(
        raw_vuln.get("severity") or raw_vuln.get("original_severity") or plugin.get("risk_factor")
    )
    created_at = _first_string(raw_vuln.get("created_at"), raw_vuln.get("first_seen"), raw_vuln.get("last_seen"))
    fingerprint = "sha256:" + sha256(
        f"{TENABLE_WAS_SOURCE_TOOL}|{asset_profile['external_id']}|{vuln_id}".encode("utf-8")
    ).hexdigest()
    return {
        "fingerprint": fingerprint,
        "external_asset_id": asset_profile["external_id"],
        "vuln_id": vuln_id,
        "scan_id": _first_string(raw_vuln.get("scan_id")),
        "rule_id": _clip_text(plugin_id, 255),
        "title": title,
        "severity": severity,
        "status": "open",
        "source_state": "open",
        "cwe": cwe,
        "owasp": owasp,
        "cvss_score": _first_float(
            plugin.get("cvss4_base_score"),
            plugin.get("cvss3_base_score"),
            plugin.get("cvss_base_score"),
        ),
        "cvss_vector": _clip_text(
            _first_string(plugin.get("cvss4_vector"), plugin.get("cvss3_vector"), plugin.get("cvss_vector")),
            128,
        ),
        "description": _build_was_description(plugin, raw_vuln),
        "recommendation": _first_string(plugin.get("solution"), raw_vuln.get("solution")) or None,
        "references": "\n".join(references_values) if references_values else None,
        "first_found": created_at,
        "last_found": created_at,
        "asset_name": asset_profile.get("name") or "",
        "asset_uri": asset_profile.get("uri") or "",
        "raw_details": raw_vuln.get("details") if isinstance(raw_vuln.get("details"), dict) else {},
    }


def _finalize_tenable_was_finding_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    raw_payload = {
        "source": {
            "tool": TENABLE_WAS_SOURCE_TOOL,
            "rule_id": snapshot["rule_id"],
            "asset_uuid": snapshot["external_asset_id"],
            "vuln_id": snapshot["vuln_id"],
            "scan_id": snapshot.get("scan_id") or "",
            "state": "OPEN",
        },
        "asset": {
            "name": snapshot.get("asset_name") or "",
            "uri": snapshot.get("asset_uri") or "",
            "type": "web_app",
        },
        "finding": {
            "title": snapshot["title"],
            "severity": snapshot["severity"],
            "status": snapshot["status"],
            "cwe": snapshot.get("cwe") or "",
            "owasp": snapshot.get("owasp") or "",
            "description": snapshot["description"],
            "recommendation": snapshot.get("recommendation") or "",
            "references": snapshot.get("references") or "",
            "fingerprint": snapshot["fingerprint"],
            "cvss": {
                "score": snapshot.get("cvss_score"),
                "vector": snapshot.get("cvss_vector") or "",
            },
            "first_found": snapshot.get("first_found") or "",
            "last_found": snapshot.get("last_found") or "",
        },
        "evidence": snapshot.get("raw_details") or {},
    }
    return {
        "fingerprint": snapshot["fingerprint"],
        "external_asset_id": snapshot["external_asset_id"],
        "rule_id": snapshot["rule_id"],
        "title": snapshot["title"],
        "severity": snapshot["severity"],
        "status": snapshot["status"],
        "cwe": snapshot.get("cwe") or "",
        "owasp": snapshot.get("owasp") or "",
        "cvss_score": snapshot.get("cvss_score"),
        "cvss_vector": snapshot.get("cvss_vector") or "",
        "description": snapshot["description"],
        "recommendation": snapshot.get("recommendation"),
        "references": snapshot.get("references"),
        "raw": raw_payload,
    }


def _sync_tenable_was_snapshot(
    db: Session,
    *,
    project: models.Project,
    vulnerabilities: list[dict[str, Any]],
    scan_id: int | None = None,
    partial: bool = False,
) -> schemas.TenableVmSyncOut:
    asset_profiles_by_id: dict[str, dict[str, Any]] = {}
    finding_snapshots: dict[str, dict[str, Any]] = {}

    for raw_vuln in vulnerabilities:
        asset_profile = _extract_tenable_was_asset_profile(raw_vuln)
        if not asset_profile:
            continue
        asset_profiles_by_id[asset_profile["external_id"]] = asset_profile
        finding_snapshot = _build_tenable_was_finding_snapshot(raw_vuln, asset_profile)
        if finding_snapshot:
            finding_snapshots[finding_snapshot["fingerprint"]] = finding_snapshot

    project_assets = db.execute(select(models.Asset).where(models.Asset.project_id == project.id)).scalars().all()
    existing_assets_by_was_id: dict[str, models.Asset] = {}
    existing_assets_by_uri: dict[str, models.Asset] = {}
    for asset in project_assets:
        if asset.uri:
            existing_assets_by_uri[asset.uri] = asset
        for tag in asset.tags or []:
            if isinstance(tag, str) and tag.startswith(TENABLE_WAS_ID_TAG_PREFIX):
                existing_assets_by_was_id[tag[len(TENABLE_WAS_ID_TAG_PREFIX):]] = asset
                break

    db_assets_by_was_id: dict[str, models.Asset] = {}
    assets_created = 0
    assets_updated = 0
    touched_asset_ids: set[int] = set()

    for external_id in sorted(asset_profiles_by_id):
        asset_profile = asset_profiles_by_id[external_id]
        existing_asset = existing_assets_by_was_id.get(external_id) or existing_assets_by_uri.get(asset_profile["uri"])
        if existing_asset:
            changed = False
            desired_name = asset_profile.get("name") or existing_asset.name
            if desired_name and existing_asset.name in {"", existing_asset.uri}:
                existing_asset.name = desired_name
                changed = True
            if existing_asset.type not in {"web_app", "api"}:
                existing_asset.type = "web_app"
                changed = True
            merged_tags = _merge_tags(existing_asset.tags, asset_profile.get("tags"))
            if merged_tags != (existing_asset.tags or []):
                existing_asset.tags = merged_tags
                changed = True
            if changed:
                db.add(existing_asset)
                assets_updated += 1
            existing_assets_by_was_id[external_id] = existing_asset
            db_assets_by_was_id[external_id] = existing_asset
            touched_asset_ids.add(existing_asset.id)
            continue

        created_asset = models.Asset(
            name=asset_profile.get("name") or "Aplicación web Tenable WAS",
            uri=asset_profile.get("uri") or external_id,
            type="web_app",
            owner_email=None,
            environment=None,
            criticality=None,
            tags=asset_profile.get("tags") or [TENABLE_SYNC_TAG, TENABLE_WAS_TAG],
            project_id=project.id,
        )
        db.add(created_asset)
        db.flush()
        db_assets_by_was_id[external_id] = created_asset
        touched_asset_ids.add(created_asset.id)
        assets_created += 1

    existing_was_findings = (
        db.execute(
            select(models.Finding)
            .join(models.Asset, models.Asset.id == models.Finding.asset_id)
            .where(models.Asset.project_id == project.id)
            .where(models.Finding.raw["source"]["tool"].as_string() == TENABLE_WAS_SOURCE_TOOL)
        )
        .scalars()
        .all()
    )
    existing_findings_by_fingerprint: dict[str, models.Finding] = {}
    for finding in existing_was_findings:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        fingerprint = _first_string(finding_payload.get("fingerprint"))
        if fingerprint:
            existing_findings_by_fingerprint[fingerprint] = finding

    findings_created = 0
    findings_updated = 0
    findings_fixed = 0
    current_fingerprints: set[str] = set()
    now = datetime.utcnow()

    for fingerprint in sorted(finding_snapshots):
        finalized = _finalize_tenable_was_finding_snapshot(finding_snapshots[fingerprint])
        asset = db_assets_by_was_id.get(finalized["external_asset_id"])
        if not asset:
            continue
        current_fingerprints.add(finalized["fingerprint"])
        existing_finding = existing_findings_by_fingerprint.get(finalized["fingerprint"])
        if existing_finding:
            changed = False
            for field in (
                "rule_id",
                "title",
                "severity",
                "status",
                "cwe",
                "owasp",
                "cvss_score",
                "cvss_vector",
                "description",
                "recommendation",
                "references",
            ):
                if getattr(existing_finding, field) != finalized[field]:
                    setattr(existing_finding, field, finalized[field])
                    changed = True
            if existing_finding.asset_id != asset.id:
                existing_finding.asset_id = asset.id
                changed = True
            if scan_id is not None and existing_finding.scan_id != scan_id:
                existing_finding.scan_id = scan_id
                changed = True
            if existing_finding.raw != finalized["raw"]:
                existing_finding.raw = finalized["raw"]
                changed = True
            if changed:
                existing_finding.updated_at = now
                db.add(existing_finding)
                findings_updated += 1
            continue

        db.add(
            models.Finding(
                rule_id=finalized["rule_id"],
                title=finalized["title"],
                severity=finalized["severity"],
                status=finalized["status"],
                cwe=finalized["cwe"],
                owasp=finalized["owasp"],
                cvss_score=finalized["cvss_score"],
                cvss_vector=finalized["cvss_vector"],
                description=finalized["description"],
                recommendation=finalized["recommendation"],
                references=finalized["references"],
                raw=finalized["raw"],
                asset_id=asset.id,
                scan_id=scan_id,
                assignee_user_id=None,
                created_at=now,
                updated_at=now,
            )
        )
        findings_created += 1

    for finding in existing_was_findings:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        finding_payload = raw_payload.get("finding") if isinstance(raw_payload.get("finding"), dict) else {}
        fingerprint = _first_string(finding_payload.get("fingerprint"))
        if not fingerprint or fingerprint in current_fingerprints or finding.status == "fixed":
            continue
        if partial and finding.asset_id not in touched_asset_ids:
            continue
        finding.status = "fixed"
        if isinstance(raw_payload.get("source"), dict):
            raw_payload["source"]["state"] = "FIXED"
        if isinstance(finding_payload, dict):
            finding_payload["status"] = "fixed"
            finding_payload["last_fixed"] = now.isoformat()
        if scan_id is not None:
            finding.scan_id = scan_id
        finding.raw = raw_payload
        finding.updated_at = now
        db.add(finding)
        findings_fixed += 1

    db.commit()
    return schemas.TenableVmSyncOut(
        message=(
            f"Sincronización Tenable WAS completada: {len(asset_profiles_by_id)} activos web y "
            f"{len(finding_snapshots)} hallazgos procesados."
        ),
        assets_total=len(asset_profiles_by_id),
        assets_created=assets_created,
        assets_updated=assets_updated,
        findings_total=len(finding_snapshots),
        findings_created=findings_created,
        findings_updated=findings_updated,
        findings_fixed=findings_fixed,
    )


def _build_org_branding_response(org: models.Organization) -> schemas.OrganizationBrandingOut:
    return schemas.OrganizationBrandingOut(
        org_id=org.id,
        organization_name=org.name,
        brand_name=org.brand_name or "",
        description=org.brand_description or "",
        website_url=org.brand_website_url or "",
        support_email=org.brand_support_email or "",
        accent_color=org.brand_accent_color or "",
        logo_data_url=org.brand_logo_data_url,
        favicon_data_url=org.brand_favicon_data_url,
        updated_at=org.brand_updated_at,
    )


def _get_or_create_platform_settings(db: Session) -> models.PlatformSettings:
    settings = db.get(models.PlatformSettings, 1)
    if not settings:
        settings = models.PlatformSettings(id=1)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


def _build_platform_branding_response(settings: models.PlatformSettings) -> schemas.PlatformBrandingOut:
    return schemas.PlatformBrandingOut(
        brand_name=settings.login_brand_name or "",
        logo_data_url=settings.login_logo_data_url,
        side_title=settings.login_side_title or "",
        side_copy=settings.login_side_copy or "",
        footer_primary=settings.login_footer_primary or "",
        footer_secondary=settings.login_footer_secondary or "",
        updated_at=settings.updated_at,
    )


def _save_org(db: Session, org: models.Organization) -> models.Organization:
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def _build_org_report_template_response(org: models.Organization) -> schemas.OrganizationReportTemplateOut:
    return schemas.OrganizationReportTemplateOut(
        org_id=org.id,
        organization_name=org.name,
        title=org.report_title or "",
        subtitle=org.report_subtitle or "",
        prepared_by=org.report_prepared_by or "",
        confidentiality_notice=org.report_confidentiality_notice or "",
        executive_summary=org.report_executive_summary or "",
        scope=org.report_scope or "",
        methodology=org.report_methodology or "",
        business_impact=org.report_business_impact or "",
        strategic_recommendations=org.report_strategic_recommendations or "",
        footer_note=org.report_footer_note or "",
        cover_background_data_url=org.report_cover_background_data_url,
        header_logo_data_url=org.report_header_logo_data_url,
        header_process_name=org.report_header_process_name or "",
        header_report_name=org.report_header_report_name or "",
        header_code=org.report_header_code or "",
        header_version=org.report_header_version or "",
        header_date=org.report_header_date or "",
        footer_contact=org.report_footer_contact or "",
        footer_website=org.report_footer_website or "",
        footer_logo_data_url=org.report_footer_logo_data_url,
        updated_at=org.report_updated_at,
    )


def _severity_counts(findings: list[models.Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        key = (finding.severity or "info").lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _status_counts(findings: list[models.Finding]) -> dict[str, int]:
    counts = {"open": 0, "triaged": 0, "accepted": 0, "fixed": 0, "false_positive": 0}
    for finding in findings:
        key = (finding.status or "open").lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _parse_multi_filter(value: Optional[str]) -> list[str]:
    if not value:
        return []
    return [item.strip().lower() for item in value.split(",") if item.strip()]


def _report_rows_for_project(
    db: Session,
    *,
    project_id: int,
    severity_filter: list[str],
    status_filter: list[str],
    date_from: date_type | None,
    date_to: date_type | None,
) -> list[tuple[models.Finding, models.Asset]]:
    stmt = (
        select(models.Finding, models.Asset)
        .join(models.Asset, models.Asset.id == models.Finding.asset_id)
        .where(models.Asset.project_id == project_id)
    )
    if severity_filter:
        stmt = stmt.where(models.Finding.severity.in_(severity_filter))
    if status_filter:
        stmt = stmt.where(models.Finding.status.in_(status_filter))
    if date_from:
        stmt = stmt.where(models.Finding.created_at >= datetime.combine(date_from, time.min))
    if date_to:
        stmt = stmt.where(models.Finding.created_at <= datetime.combine(date_to, time.max))
    stmt = stmt.order_by(models.Finding.created_at.desc(), models.Finding.id.desc())
    return db.execute(stmt).all()


def _validate_report_dates(date_from: date_type | None, date_to: date_type | None) -> None:
    if date_from and date_to and date_from > date_to:
        raise HTTPException(status_code=400, detail="date_from no puede ser mayor que date_to")


def _finding_attack_summary(finding: models.Finding) -> Optional[dict]:
    raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
    attack_payload = raw_payload.get("attack") if isinstance(raw_payload.get("attack"), dict) else None
    if not attack_payload:
        return None
    technique = attack_payload.get("primary_technique") or {}
    risk = attack_payload.get("risk") or {}
    if not technique and not risk:
        return None
    return {
        "technique_id": technique.get("id"),
        "technique_name": technique.get("name"),
        "tactics": technique.get("tactics") or [],
        "risk_score": risk.get("score"),
        "risk_level": risk.get("level"),
    }


def _serialize_report_findings(
    rows: list[tuple[models.Finding, models.Asset]],
    translations: dict[int, dict[str, str]] | None = None,
) -> list[dict]:
    items: list[dict] = []
    for finding, asset in rows:
        translation = (translations or {}).get(finding.id)
        items.append(
            {
                "id": finding.id,
                "title": (translation.get("title") if translation and translation.get("title") else None) or finding.title,
                "severity": finding.severity,
                "status": finding.status,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "cvss_score": finding.cvss_score,
                "rule_id": finding.rule_id,
                "description": (translation.get("description") if translation and translation.get("description") else None) or finding.description,
                "recommendation": (translation.get("recommendation") if translation and translation.get("recommendation") else None) or finding.recommendation,
                "references": finding.references,
                "asset_name": asset.name,
                "asset_uri": asset.uri,
                "asset_type": asset.type,
                "owner_email": asset.owner_email,
                "created_at": finding.created_at.isoformat() if finding.created_at else None,
                "updated_at": finding.updated_at.isoformat() if finding.updated_at else None,
                "attack": _finding_attack_summary(finding),
            }
        )
    return items


def _normalize_report_language(value: str | None) -> str:
    return "en" if str(value or "es").strip().lower().startswith("en") else "es"


def _translate_findings_for_report(
    db: Session,
    project: models.Project,
    rows: list[tuple[models.Finding, models.Asset]],
    language: str,
) -> dict[int, dict[str, str]]:
    lang = _normalize_report_language(language)
    if not project.ai_remediation_enabled:
        return {}

    cached: dict[int, dict[str, str]] = {}
    pending: list[models.Finding] = []
    for finding, _ in rows:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        finding_translations = raw_payload.get("translations") if isinstance(raw_payload.get("translations"), dict) else {}
        existing = finding_translations.get(lang)
        if isinstance(existing, dict) and existing.get("title"):
            cached[finding.id] = existing
        else:
            pending.append(finding)

    if not pending:
        return cached

    try:
        api_key_override = tenable.decrypt_value(project.ai_remediation_api_key_encrypted)
    except ValueError:
        api_key_override = None
    provider_override = _ai_provider_normalized(project)
    model_override = project.ai_remediation_model or None

    batch_size = 20
    changed = False
    for start in range(0, len(pending), batch_size):
        chunk = pending[start : start + batch_size]
        items = [
            {
                "id": finding.id,
                "title": finding.title or "",
                "description": finding.description or "",
                "recommendation": finding.recommendation or "",
            }
            for finding in chunk
        ]
        batch_result = ai_remediation.translate_findings_batch(
            items,
            lang,
            provider_override=provider_override,
            model_override=model_override,
            api_key_override=api_key_override,
        )
        for finding in chunk:
            translated = batch_result.get(finding.id)
            if not translated:
                continue
            raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
            finding_translations = dict(raw_payload.get("translations") or {})
            finding_translations[lang] = translated
            new_raw = dict(raw_payload)
            new_raw["translations"] = finding_translations
            finding.raw = new_raw
            db.add(finding)
            cached[finding.id] = translated
            changed = True

    if changed:
        db.commit()

    return cached


def _project_asset_coverage(db: Session, project_id: int) -> dict:
    assets_registered = (
        db.scalar(select(func.count(models.Asset.id)).where(models.Asset.project_id == project_id)) or 0
    )
    assets_with_findings = (
        db.scalar(
            select(func.count(func.distinct(models.Finding.asset_id)))
            .join(models.Asset, models.Asset.id == models.Finding.asset_id)
            .where(models.Asset.project_id == project_id)
        )
        or 0
    )
    coverage_pct = round((assets_with_findings / assets_registered) * 100, 1) if assets_registered else 0.0
    return {
        "assets_registered": assets_registered,
        "assets_with_findings": assets_with_findings,
        "coverage_pct": coverage_pct,
    }


def _report_scan_metadata(db: Session, findings: list[models.Finding]) -> dict:
    scan_ids = {finding.scan_id for finding in findings if finding.scan_id is not None}
    if not scan_ids:
        return {"tools": [], "date_from": None, "date_to": None, "scans_total": 0}
    scans = db.execute(select(models.Scan).where(models.Scan.id.in_(scan_ids))).scalars().all()
    tools = sorted({(scan.tool or "").strip() for scan in scans if scan.tool})
    starts = [scan.started_at for scan in scans if scan.started_at]
    ends = [scan.finished_at or scan.started_at for scan in scans if (scan.finished_at or scan.started_at)]
    return {
        "tools": tools,
        "date_from": min(starts).date().isoformat() if starts else None,
        "date_to": max(ends).date().isoformat() if ends else None,
        "scans_total": len(scans),
    }


def _build_report_metrics(rows: list[tuple[models.Finding, models.Asset]]) -> dict:
    findings = [finding for finding, _ in rows]
    scan_ids = {finding.scan_id for finding in findings if finding.scan_id is not None}
    assets_by_id: dict[int, dict] = {}
    asset_type_counts: dict[str, int] = {}
    asset_severity_breakdown: dict[int, dict] = {}
    for finding, asset in rows:
        asset_entry = assets_by_id.setdefault(
            asset.id,
            {"name": asset.name, "total": 0, "max_severity": finding.severity or "info", "type": asset.type or "unclassified"},
        )
        asset_entry["total"] += 1
        current_rank = reporting.SEVERITY_ORDER.get(asset_entry["max_severity"], 99)
        new_rank = reporting.SEVERITY_ORDER.get(finding.severity or "info", 99)
        if new_rank < current_rank:
            asset_entry["max_severity"] = finding.severity or "info"

        severity_key = (finding.severity or "info").lower()
        breakdown_entry = asset_severity_breakdown.setdefault(
            asset.id,
            {"name": asset.name, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        )
        if severity_key in breakdown_entry:
            breakdown_entry[severity_key] += 1

    for asset in assets_by_id.values():
        asset_type = asset.get("type") or "unclassified"
        asset_type_counts[asset_type] = asset_type_counts.get(asset_type, 0) + 1

    severity_counts = _severity_counts(findings)
    status_counts = _status_counts(findings)
    assets_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for asset in assets_by_id.values():
        severity = asset.get("max_severity") or "info"
        assets_by_severity[severity] = assets_by_severity.get(severity, 0) + 1
    open_total = sum(
        count
        for key, count in status_counts.items()
        if key in {"open", "triaged", "accepted"}
    )
    high_risk_total = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    top_assets = sorted(
        assets_by_id.values(),
        key=lambda item: (-item["total"], reporting.SEVERITY_ORDER.get(item["max_severity"], 99), item["name"]),
    )[:5]

    top_assets_critical = sorted(
        (entry for entry in asset_severity_breakdown.values() if entry["critical"] > 0),
        key=lambda entry: (-entry["critical"], entry["name"] or ""),
    )[:5]
    top_assets_high_medium = sorted(
        (entry for entry in asset_severity_breakdown.values() if entry["high"] + entry["medium"] > 0),
        key=lambda entry: (-(entry["high"] + entry["medium"]), entry["name"] or ""),
    )[:5]

    return {
        "assets_total": len(assets_by_id),
        "scans_total": len(scan_ids),
        "findings_total": len(findings),
        "open_total": open_total,
        "high_risk_total": high_risk_total,
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "assets_by_severity": assets_by_severity,
        "asset_type_counts": asset_type_counts,
        "top_assets": top_assets,
        "top_assets_critical": top_assets_critical,
        "top_assets_high_medium": top_assets_high_medium,
    }


REMEDIATION_SLA_DAYS = {"critical": 7, "high": 30, "medium": 60, "low": 90}
REMEDIATION_OPEN_STATUSES = {"open", "triaged", "accepted", "reopened"}


def _remediation_due_at(finding: models.Finding) -> datetime:
    severity = (finding.severity or "").lower()
    first_seen = finding.first_seen_at or finding.created_at or datetime.utcnow()
    return first_seen + timedelta(days=REMEDIATION_SLA_DAYS[severity])


def _remediation_action(status: str, overdue: bool, due_soon: bool, assigned: bool) -> str:
    if not assigned:
        return "Asignar responsable de remediacion"
    if overdue:
        return "Escalar por SLA vencido y solicitar plan de cierre"
    if due_soon:
        return "Confirmar avance antes del vencimiento del SLA"
    if status == "open":
        return "Triar y confirmar prioridad con el responsable"
    if status == "triaged":
        return "Definir ventana de remediacion y evidencia esperada"
    if status == "accepted":
        return "Monitorear excepcion aceptada y fecha de reevaluacion"
    return "Mantener seguimiento operativo"


def _build_remediation_control(
    project_id: int,
    rows: list[tuple[models.Finding, models.Asset, models.User | None]],
) -> schemas.RemediationControlOut:
    now = datetime.utcnow()
    severity_sla: dict[str, dict[str, int]] = {
        severity: {"total": 0, "overdue": 0, "due_soon": 0, "within_sla": 0}
        for severity in REMEDIATION_SLA_DAYS
    }
    owner_summary: dict[str, dict[str, int]] = {}
    next_actions: list[schemas.RemediationActionItem] = []
    open_total = overdue_total = due_soon_total = unassigned_total = high_risk_open = 0

    for finding, asset, assignee in rows:
        status = (finding.status or "open").lower()
        if status not in REMEDIATION_OPEN_STATUSES:
            continue

        severity = (finding.severity or "").lower()
        if severity not in severity_sla:
            continue
        due_at = _remediation_due_at(finding)
        days_delta = (due_at.date() - now.date()).days
        overdue = due_at < now
        due_soon = not overdue and days_delta <= 7
        assigned = finding.assignee_user_id is not None
        owner = (asset.owner_email or "Sin responsable del activo").strip() or "Sin responsable del activo"

        open_total += 1
        overdue_total += 1 if overdue else 0
        due_soon_total += 1 if due_soon else 0
        unassigned_total += 0 if assigned else 1
        high_risk_open += 1 if severity in {"critical", "high"} else 0

        severity_bucket = severity_sla[severity]
        severity_bucket["total"] += 1
        severity_bucket["overdue"] += 1 if overdue else 0
        severity_bucket["due_soon"] += 1 if due_soon else 0
        severity_bucket["within_sla"] += 0 if overdue else 1

        owner_bucket = owner_summary.setdefault(
            owner,
            {"total": 0, "overdue": 0, "due_soon": 0, "critical": 0, "high": 0},
        )
        owner_bucket["total"] += 1
        owner_bucket["overdue"] += 1 if overdue else 0
        owner_bucket["due_soon"] += 1 if due_soon else 0
        owner_bucket["critical"] += 1 if severity == "critical" else 0
        owner_bucket["high"] += 1 if severity == "high" else 0

        if overdue or due_soon or not assigned or severity in {"critical", "high"}:
            next_actions.append(
                schemas.RemediationActionItem(
                    finding_id=finding.id,
                    title=finding.title,
                    severity=severity,
                    status=status,
                    asset_name=asset.name or "Activo sin nombre",
                    asset_uri=asset.uri or "",
                    owner=owner,
                    assignee=assignee.email if assignee else None,
                    first_seen_at=finding.first_seen_at,
                    due_at=due_at,
                    days_overdue=max(0, -days_delta),
                    days_remaining=max(0, days_delta),
                    action=_remediation_action(status, overdue, due_soon, assigned),
                )
            )

    severity_rows = []
    for severity, data in severity_sla.items():
        total = data["total"]
        compliance = round((data["within_sla"] / total) * 100, 1) if total else 100.0
        severity_rows.append(
            schemas.RemediationSeveritySla(
                severity=severity,
                total=total,
                overdue=data["overdue"],
                due_soon=data["due_soon"],
                within_sla=data["within_sla"],
                sla_days=REMEDIATION_SLA_DAYS[severity],
                compliance=compliance,
            )
        )

    owners = [schemas.RemediationOwnerSummary(owner=owner, **data) for owner, data in owner_summary.items()]
    owners.sort(key=lambda item: (-item.overdue, -item.critical, -item.high, -item.total, item.owner))
    next_actions.sort(
        key=lambda item: (
            0 if item.days_overdue else 1,
            -item.days_overdue,
            reporting.SEVERITY_ORDER.get(item.severity, 99),
            item.days_remaining,
        )
    )
    sla_compliance = round(((open_total - overdue_total) / open_total) * 100, 1) if open_total else 100.0
    executive_brief = [
        f"{open_total} hallazgos abiertos requieren seguimiento de remediacion.",
        f"{overdue_total} hallazgos estan fuera de SLA y {due_soon_total} vencen en los proximos 7 dias.",
        f"{high_risk_open} hallazgos criticos/altos siguen abiertos; {unassigned_total} no tienen responsable asignado.",
    ]

    return schemas.RemediationControlOut(
        project_id=project_id,
        generated_at=now,
        kpis=schemas.RemediationSummaryKpis(
            total=open_total,
            open=open_total,
            overdue=overdue_total,
            due_soon=due_soon_total,
            unassigned=unassigned_total,
            high_risk_open=high_risk_open,
            sla_compliance=sla_compliance,
        ),
        severity_sla=severity_rows,
        owners=owners[:10],
        next_actions=next_actions[:25],
        executive_brief=executive_brief,
    )


REPORT_PRIORITY_LABELS = {
    "today": "Hoy (SLA vencido)",
    "this_week": "Esta semana",
    "next_cycle": "Proximo ciclo de mantenimiento",
}


def _report_priority_matrix(rows: list[tuple[models.Finding, models.Asset]]) -> dict:
    now = datetime.utcnow()
    buckets: dict[str, list[dict]] = {"today": [], "this_week": [], "next_cycle": []}
    for finding, asset in rows:
        severity = (finding.severity or "").lower()
        status = (finding.status or "open").lower()
        if status not in REMEDIATION_OPEN_STATUSES or severity not in REMEDIATION_SLA_DAYS:
            continue
        due_at = _remediation_due_at(finding)
        days_remaining = (due_at.date() - now.date()).days
        entry = {
            "finding_id": finding.id,
            "title": finding.title,
            "severity": severity,
            "asset_name": asset.name or "Activo sin nombre",
            "due_at": due_at.date().isoformat(),
            "days_remaining": days_remaining,
        }
        if due_at < now:
            buckets["today"].append(entry)
        elif days_remaining <= 7:
            buckets["this_week"].append(entry)
        else:
            buckets["next_cycle"].append(entry)

    for bucket in buckets.values():
        bucket.sort(key=lambda item: (reporting.SEVERITY_ORDER.get(item["severity"], 99), item["days_remaining"]))

    return {
        "counts": {key: len(items) for key, items in buckets.items()},
        "items": {
            "today": buckets["today"][:10],
            "this_week": buckets["this_week"][:10],
            "next_cycle": buckets["next_cycle"][:10],
        },
    }


def _report_trend(
    db: Session,
    *,
    project_id: int,
    severity_filter: list[str],
    status_filter: list[str],
    date_from: date_type | None,
    date_to: date_type | None,
    current_metrics: dict,
) -> Optional[dict]:
    if not date_from or not date_to:
        return None
    span = date_to - date_from
    previous_date_to = date_from - timedelta(days=1)
    previous_date_from = previous_date_to - span
    previous_rows = _report_rows_for_project(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=previous_date_from,
        date_to=previous_date_to,
    )
    previous_metrics = _build_report_metrics(previous_rows)

    def _delta_pct(current: int, previous: int) -> Optional[float]:
        if previous == 0:
            return None if current == 0 else 100.0
        return round(((current - previous) / previous) * 100, 1)

    return {
        "previous_period": {
            "date_from": previous_date_from.isoformat(),
            "date_to": previous_date_to.isoformat(),
        },
        "findings_total_previous": previous_metrics["findings_total"],
        "findings_total_delta_pct": _delta_pct(current_metrics["findings_total"], previous_metrics["findings_total"]),
        "high_risk_previous": previous_metrics["high_risk_total"],
        "high_risk_delta_pct": _delta_pct(current_metrics["high_risk_total"], previous_metrics["high_risk_total"]),
        "severity_counts_previous": previous_metrics["severity_counts"],
    }


def _shift_month(value: datetime, delta: int) -> datetime:
    month_index = value.month - 1 + delta
    year = value.year + month_index // 12
    month = month_index % 12 + 1
    return value.replace(year=year, month=month, day=1, hour=0, minute=0, second=0, microsecond=0)


MONTHLY_TREND_SEVERITIES = ("critical", "high", "medium", "low")


def _report_monthly_trend(
    db: Session,
    *,
    project_id: int,
    severity_filter: list[str],
    months: int = 6,
) -> dict:
    now = datetime.utcnow()
    current_month_start = _shift_month(now, 0)
    month_starts = [_shift_month(current_month_start, -offset) for offset in range(months - 1, -1, -1)]
    boundaries = [_shift_month(month_start, 1) for month_start in month_starts]

    rows = _report_rows_for_project(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=[],
        date_from=None,
        date_to=None,
    )

    series: dict[str, list[int]] = {key: [0] * months for key in MONTHLY_TREND_SEVERITIES}
    for finding, _asset in rows:
        severity = (finding.severity or "info").lower()
        if severity not in series:
            continue
        first_seen = finding.first_seen_at or finding.created_at
        if not first_seen or first_seen >= boundaries[-1]:
            continue
        fixed_at = finding.fixed_at
        for index, boundary in enumerate(boundaries):
            if first_seen < boundary and (fixed_at is None or fixed_at >= boundary):
                series[severity][index] += 1

    labels = [month_start.strftime("%b-%Y") for month_start in month_starts]
    return {"labels": labels, "series": series}


def _report_known_exploited(rows: list[tuple[models.Finding, models.Asset]], limit: int = 6) -> list[dict]:
    candidates: list[dict] = []
    for finding, asset in rows:
        raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
        attack_payload = raw_payload.get("attack") if isinstance(raw_payload.get("attack"), dict) else {}
        risk_payload = attack_payload.get("risk") if isinstance(attack_payload.get("risk"), dict) else {}
        factors = risk_payload.get("factors") if isinstance(risk_payload.get("factors"), dict) else {}
        exploit_signal = factors.get("exploit_signal") if isinstance(factors, dict) else None
        if not exploit_signal:
            continue
        candidates.append(
            {
                "title": finding.title,
                "severity": (finding.severity or "info").lower(),
                "asset_name": asset.name or "-",
                "cvss_score": finding.cvss_score,
                "recommendation": finding.recommendation,
            }
        )
    candidates.sort(
        key=lambda item: (
            reporting.SEVERITY_ORDER.get(item["severity"], 99),
            -(item["cvss_score"] or 0),
        )
    )
    return candidates[:limit]


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok"}


@app.post("/auth/register", response_model=schemas.AuthResponse)
def register_user(payload: schemas.UserCreate, db: Session = Depends(get_db)) -> JSONResponse:
    if os.environ.get("REGISTRATION_ENABLED", "true").lower() != "true":
        raise HTTPException(status_code=403, detail="Registro deshabilitado")
    if crud.get_user_by_email(db, payload.email):
        raise HTTPException(status_code=400, detail="El correo ya está registrado")
    if crud.get_organization_by_name(db, payload.organization):
        raise HTTPException(status_code=400, detail="El cliente ya existe")
    user = crud.create_user(db, payload.email, hash_password(payload.password))
    try:
        org = crud.create_organization(db, payload.organization)
    except IntegrityError:
        db.rollback()
        try:
            db.delete(user)
            db.commit()
        except Exception:
            db.rollback()
        raise HTTPException(status_code=400, detail="El cliente ya existe") from None
    crud.create_membership(db, user.id, org.id, role="owner")
    access_token = create_access_token(user.email)
    refresh_token = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {
                "id": user.id,
                "email": user.email,
                "profile_completed": user.profile_completed,
                "is_superadmin": user.is_superadmin,
            },
            "requires_profile": True,
        }
    )
    return _set_auth_cookies(response, access_token, refresh_token)


@app.post("/auth/login", response_model=schemas.AuthResponse)
def login_user(payload: schemas.LoginRequest, request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    ip = request.client.host if request.client else "unknown"
    block_window = datetime.utcnow() - timedelta(minutes=10)
    failed = crud.recent_failed_attempts(db, payload.email, ip, block_window)
    if failed >= int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5")):
        raise HTTPException(status_code=429, detail="Demasiados intentos")
    user = crud.get_user_by_email(db, payload.email)
    if not user or not verify_password(payload.password, user.password_hash):
        crud.create_auth_attempt(db, payload.email, ip, success=False)
        raise HTTPException(status_code=401, detail="Credenciales inválidas")
    crud.create_auth_attempt(db, payload.email, ip, success=True)
    if password_expired(user):
        raise HTTPException(
            status_code=403,
            detail={"code": "password_expired", "message": "Debe actualizar su contraseña"},
        )
    crud.create_user_activity(db, user_id=user.id, action="Inició sesión", ip=ip)
    access_token = create_access_token(user.email)
    refresh_token = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {
                "id": user.id,
                "email": user.email,
                "profile_completed": user.profile_completed,
                "is_superadmin": user.is_superadmin,
            },
            "requires_profile": not user.profile_completed,
        }
    )
    return _set_auth_cookies(response, access_token, refresh_token)


@app.post("/auth/logout")
def logout_user(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    try:
        token = request.cookies.get("access_token")
        if token:
            user = get_current_user(token=token, db=db)
            if user:
                ip = request.client.host if request.client else "unknown"
                crud.create_user_activity(db, user_id=user.id, action="Cerró sesión", ip=ip)
    except Exception:
        pass
    response = JSONResponse(content={"message": "Sesión cerrada"})
    return _clear_auth_cookies(response)


@app.post("/auth/refresh", response_model=schemas.AuthResponse)
def refresh_token(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    refresh = request.cookies.get("refresh_token")
    if not refresh:
        raise HTTPException(status_code=401, detail="No hay refresh token")
    user = get_user_from_refresh(refresh, db)
    access_token = create_access_token(user.email)
    new_refresh = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {
                "id": user.id,
                "email": user.email,
                "profile_completed": user.profile_completed,
                "is_superadmin": user.is_superadmin,
            },
            "requires_profile": not user.profile_completed,
        }
    )
    return _set_auth_cookies(response, access_token, new_refresh)


@app.get("/auth/me")
def auth_me(user: models.User | None = Depends(_require_auth)) -> dict:
    if not user:
        raise HTTPException(status_code=401, detail="Autenticación requerida")
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "profile_completed": user.profile_completed,
        "is_superadmin": user.is_superadmin,
    }


@app.post("/auth/rotate-password", response_model=schemas.AuthResponse)
def rotate_password(payload: schemas.AuthPasswordRotate, db: Session = Depends(get_db), request: Request = None) -> JSONResponse:
    user = crud.get_user_by_email(db, payload.email)
    if not user or not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")
    new_hash = hash_password(payload.new_password)
    crud.update_user_password(db, user, password_hash=new_hash, password_updated_at=datetime.utcnow())
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Cambió contraseña", ip=ip)
    access_token = create_access_token(user.email)
    refresh_token = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {
                "id": user.id,
                "email": user.email,
                "profile_completed": user.profile_completed,
            },
            "requires_profile": not user.profile_completed,
        }
    )
    return _set_auth_cookies(response, access_token, refresh_token)


@app.post("/auth/forgot-password", response_model=schemas.ForgotPasswordResponse)
def forgot_password(payload: schemas.ForgotPasswordRequest, db: Session = Depends(get_db)) -> schemas.ForgotPasswordResponse:
    user = crud.get_user_by_email(db, payload.email)
    if not user:
        return schemas.ForgotPasswordResponse(
            message="Si el correo existe, recibirás instrucciones para restablecer tu contraseña."
        )
    token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(minutes=30)
    crud.create_password_reset(db, user_id=user.id, token_hash=_hash_token(token), expires_at=expires_at)
    if os.environ.get("DEV_MODE", "false").lower() == "true":
        import logging

        logging.getLogger("auth").warning(f"[DEV] Reset token para {payload.email}: {token}")
    return schemas.ForgotPasswordResponse(
        message="Token generado para recuperación.",
        reset_token=token,
        expires_at=expires_at,
    )


@app.post("/auth/reset-password", response_model=schemas.AuthResponse)
def reset_password(payload: schemas.ResetPasswordRequest, db: Session = Depends(get_db), request: Request = None) -> JSONResponse:
    token_hash = _hash_token(payload.token)
    reset = crud.get_password_reset_by_hash(db, token_hash)
    if not reset or reset.used_at or reset.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Token inválido o expirado")
    user = db.get(models.User, reset.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    new_hash = hash_password(payload.new_password)
    crud.update_user_password(db, user, password_hash=new_hash, password_updated_at=datetime.utcnow())
    crud.mark_password_reset_used(db, reset, used_at=datetime.utcnow())
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Restableció contraseña", ip=ip)
    access_token = create_access_token(user.email)
    refresh_token = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {
                "id": user.id,
                "email": user.email,
                "profile_completed": user.profile_completed,
            },
            "requires_profile": not user.profile_completed,
        }
    )
    return _set_auth_cookies(response, access_token, refresh_token)


@app.get("/users/me", response_model=schemas.UserProfileOut)
def get_profile(
    user: models.User | None = Depends(_require_auth),
) -> schemas.UserProfileOut:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    return schemas.UserProfileOut.model_validate(user)


@app.patch("/users/me/profile", response_model=schemas.UserProfileOut)
def update_profile(
    payload: schemas.UserProfileUpdate,
    user: models.User | None = Depends(_require_auth),
    db: Session = Depends(get_db),
    request: Request = None,
) -> schemas.UserProfileOut:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    if payload.current_password:
        if not verify_password(payload.current_password, user.password_hash):
            raise HTTPException(status_code=401, detail="Contraseña actual inválida")

    full_name = payload.full_name.strip() if payload.full_name is not None else None
    phone = payload.phone.strip() if payload.phone is not None else None
    title = payload.title.strip() if payload.title is not None else None

    if not user.profile_completed:
        if not full_name or not phone or not title:
            raise HTTPException(status_code=400, detail="Nombre, celular y cargo son obligatorios")
    if user.full_name and full_name and full_name != user.full_name:
        raise HTTPException(status_code=400, detail="El nombre completo no es editable")

    updated_full_name = user.full_name or (full_name or "")
    updated_phone = phone if phone is not None else user.phone
    updated_title = title if title is not None else user.title
    completed = bool(updated_full_name and updated_phone and updated_title)

    updated = crud.update_user_profile(
        db,
        user,
        full_name=updated_full_name,
        phone=updated_phone,
        title=updated_title,
        profile_completed=completed,
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó perfil", ip=ip)
    return schemas.UserProfileOut.model_validate(updated)


@app.post("/users/me/password", response_model=schemas.UserProfileOut)
def change_password(
    payload: schemas.PasswordChangeRequest,
    user: models.User | None = Depends(_require_auth),
    db: Session = Depends(get_db),
    request: Request = None,
) -> schemas.UserProfileOut:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Contraseña actual inválida")
    new_hash = hash_password(payload.new_password)
    updated = crud.update_user_password(
        db,
        user,
        password_hash=new_hash,
        password_updated_at=datetime.utcnow(),
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó contraseña", ip=ip)
    return schemas.UserProfileOut.model_validate(updated)


@app.get("/users/me/activities", response_model=list[schemas.UserActivityOut])
def list_my_activities(
    limit: int = Query(default=10, ge=1, le=50),
    user: models.User | None = Depends(_require_auth),
    db: Session = Depends(get_db),
) -> list[schemas.UserActivityOut]:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    activities = crud.list_user_activities(db, user.id, limit=limit)
    return [schemas.UserActivityOut.model_validate(item) for item in activities]


@app.get("/users/me/notifications", response_model=schemas.NotificationPreferencesOut)
def get_my_notifications(
    user: models.User | None = Depends(_require_auth),
    db: Session = Depends(get_db),
) -> schemas.NotificationPreferencesOut:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    prefs = crud.get_notification_preferences(db, user.id)
    if not prefs:
        return schemas.NotificationPreferencesOut(
            criticalVulns=True,
            assignedVulns=True,
            statusUpdates=False,
            reports=True,
            systemAlerts=True,
            channel="email",
        )
    return schemas.NotificationPreferencesOut(
        criticalVulns=prefs.critical_vulns,
        assignedVulns=prefs.assigned_vulns,
        statusUpdates=prefs.status_updates,
        reports=prefs.reports,
        systemAlerts=prefs.system_alerts,
        channel=prefs.channel,
    )


@app.patch("/users/me/notifications", response_model=schemas.NotificationPreferencesOut)
def update_my_notifications(
    payload: schemas.NotificationPreferencesUpdate,
    user: models.User | None = Depends(_require_auth),
    db: Session = Depends(get_db),
    request: Request = None,
) -> schemas.NotificationPreferencesOut:
    if not user:
        raise HTTPException(status_code=403, detail="Se requiere token de usuario")
    existing = crud.get_notification_preferences(db, user.id)
    prefs = crud.upsert_notification_preferences(
        db,
        user_id=user.id,
        critical_vulns=payload.criticalVulns if payload.criticalVulns is not None else (existing.critical_vulns if existing else True),
        assigned_vulns=payload.assignedVulns if payload.assignedVulns is not None else (existing.assigned_vulns if existing else True),
        status_updates=payload.statusUpdates if payload.statusUpdates is not None else (existing.status_updates if existing else False),
        reports=payload.reports if payload.reports is not None else (existing.reports if existing else True),
        system_alerts=payload.systemAlerts if payload.systemAlerts is not None else (existing.system_alerts if existing else True),
        channel=payload.channel if payload.channel else (existing.channel if existing else "email"),
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó preferencias de notificación", ip=ip)
    return schemas.NotificationPreferencesOut(
        criticalVulns=prefs.critical_vulns,
        assignedVulns=prefs.assigned_vulns,
        statusUpdates=prefs.status_updates,
        reports=prefs.reports,
        systemAlerts=prefs.system_alerts,
        channel=prefs.channel,
    )


@app.get("/orgs", response_model=list[schemas.OrganizationOut])
def list_orgs(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.OrganizationOut]:
    user = require_user(principal, db)
    orgs = crud.list_orgs_for_user(db, user.id)
    return [schemas.OrganizationOut.model_validate(org) for org in orgs]


@app.post("/orgs", response_model=schemas.OrganizationOut)
def create_org(
    payload: schemas.OrganizationCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationOut:
    user = require_user(principal, db)
    try:
        org = crud.create_organization(db, payload.name)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="El cliente ya existe")
    crud.create_membership(db, user.id, org.id, role="owner")
    return schemas.OrganizationOut.model_validate(org)


@app.get("/admin/orgs", response_model=list[schemas.OrganizationOut])
def admin_list_orgs(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.OrganizationOut]:
    ensure_role(principal, {"superadmin"})
    orgs = crud.list_all_orgs(db)
    return [schemas.OrganizationOut.model_validate(org) for org in orgs]


@app.patch("/admin/orgs/{org_id}", response_model=schemas.OrganizationOut)
def admin_update_org(
    org_id: int,
    payload: schemas.OrganizationUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationOut:
    ensure_role(principal, {"superadmin"})
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="El nombre es obligatorio")
    try:
        org = crud.update_organization_name(db, org_id, name)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="El cliente ya existe") from None
    if not org:
        raise HTTPException(status_code=404, detail="Cliente no encontrado")
    return schemas.OrganizationOut.model_validate(org)


@app.delete("/orgs/{org_id}")
def delete_org(
    org_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    user, org = _require_org_context(org_id, principal, db, require_admin=True)
    if "superadmin" not in principal.roles:
        role = crud.get_membership_role(db, user.id, org_id)
        if role != "owner":
            raise HTTPException(status_code=403, detail="Se requiere rol de propietario")
    org_name = org.name
    try:
        crud.delete_organization(db, org)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="No se pudo eliminar el cliente por un conflicto de datos. Intenta de nuevo.",
        ) from exc
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Eliminó cliente",
        ip=ip,
        details={"organization_id": org_id, "organization_name": org_name},
    )
    return {"status": "removed"}


@app.get("/orgs/{org_id}/branding", response_model=schemas.OrganizationBrandingOut)
def get_org_branding(
    org_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationBrandingOut:
    _, org = _require_org_context(org_id, principal, db)
    return _build_org_branding_response(org)


@app.put("/orgs/{org_id}/branding", response_model=schemas.OrganizationBrandingOut)
def update_org_branding(
    org_id: int,
    payload: schemas.OrganizationBrandingUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationBrandingOut:
    user, org = _require_org_context(org_id, principal, db, require_admin=True)

    try:
        if payload.brand_name is not None:
            org.brand_name = branding.normalize_text(payload.brand_name, max_length=255, field_name="El nombre visual") or None
        if payload.description is not None:
            org.brand_description = branding.normalize_text(payload.description, max_length=500, field_name="La descripción") or None
        if payload.website_url is not None:
            org.brand_website_url = branding.normalize_website_url(payload.website_url) or None
        if payload.support_email is not None:
            org.brand_support_email = branding.normalize_email(payload.support_email) or None
        if payload.accent_color is not None:
            org.brand_accent_color = branding.normalize_color(payload.accent_color) or None
        if payload.logo_data_url is not None:
            org.brand_logo_data_url = branding.normalize_image_data_url(
                payload.logo_data_url,
                allowed_mime_types=branding.LOGO_MIME_TYPES,
                max_bytes=1024 * 1024,
                field_name="El logo",
            )
        if payload.favicon_data_url is not None:
            org.brand_favicon_data_url = branding.normalize_image_data_url(
                payload.favicon_data_url,
                allowed_mime_types=branding.FAVICON_MIME_TYPES,
                max_bytes=256 * 1024,
                field_name="El favicon",
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    org.brand_updated_at = datetime.utcnow()
    _save_org(db, org)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó diseño del cliente", ip=ip)
    return _build_org_branding_response(org)


@app.delete("/orgs/{org_id}/branding", response_model=schemas.OrganizationBrandingOut)
def reset_org_branding(
    org_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationBrandingOut:
    user, org = _require_org_context(org_id, principal, db, require_admin=True)
    org.brand_name = None
    org.brand_description = None
    org.brand_website_url = None
    org.brand_support_email = None
    org.brand_accent_color = None
    org.brand_logo_data_url = None
    org.brand_favicon_data_url = None
    org.brand_updated_at = datetime.utcnow()
    _save_org(db, org)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Restableció diseño del cliente", ip=ip)
    return _build_org_branding_response(org)


@app.get("/platform/branding", response_model=schemas.PlatformBrandingOut)
def get_platform_branding(db: Session = Depends(get_db)) -> schemas.PlatformBrandingOut:
    # Public: the login screen renders this before anyone is authenticated.
    settings = _get_or_create_platform_settings(db)
    return _build_platform_branding_response(settings)


@app.put("/platform/branding", response_model=schemas.PlatformBrandingOut)
def update_platform_branding(
    payload: schemas.PlatformBrandingUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PlatformBrandingOut:
    user = require_user(principal, db)
    ensure_role(principal, {"superadmin"})
    settings = _get_or_create_platform_settings(db)

    try:
        if payload.brand_name is not None:
            settings.login_brand_name = branding.normalize_text(payload.brand_name, max_length=255, field_name="El nombre visual") or None
        if payload.side_title is not None:
            settings.login_side_title = branding.normalize_text(payload.side_title, max_length=255, field_name="El título lateral") or None
        if payload.side_copy is not None:
            settings.login_side_copy = branding.normalize_text(payload.side_copy, max_length=500, field_name="El texto lateral") or None
        if payload.footer_primary is not None:
            settings.login_footer_primary = branding.normalize_text(payload.footer_primary, max_length=255, field_name="El primer texto del pie") or None
        if payload.footer_secondary is not None:
            settings.login_footer_secondary = branding.normalize_text(payload.footer_secondary, max_length=255, field_name="El segundo texto del pie") or None
        if payload.logo_data_url is not None:
            settings.login_logo_data_url = branding.normalize_image_data_url(
                payload.logo_data_url,
                allowed_mime_types=branding.LOGO_MIME_TYPES,
                max_bytes=1024 * 1024,
                field_name="El logo",
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    settings.updated_at = datetime.utcnow()
    db.add(settings)
    db.commit()
    db.refresh(settings)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó la marca del login", ip=ip)
    return _build_platform_branding_response(settings)


@app.delete("/platform/branding", response_model=schemas.PlatformBrandingOut)
def reset_platform_branding(
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PlatformBrandingOut:
    user = require_user(principal, db)
    ensure_role(principal, {"superadmin"})
    settings = _get_or_create_platform_settings(db)
    settings.login_brand_name = None
    settings.login_logo_data_url = None
    settings.login_side_title = None
    settings.login_side_copy = None
    settings.login_footer_primary = None
    settings.login_footer_secondary = None
    settings.updated_at = datetime.utcnow()
    db.add(settings)
    db.commit()
    db.refresh(settings)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Restableció la marca del login", ip=ip)
    return _build_platform_branding_response(settings)


@app.get("/orgs/{org_id}/report-template", response_model=schemas.OrganizationReportTemplateOut)
def get_org_report_template(
    org_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationReportTemplateOut:
    _, org = _require_org_context(org_id, principal, db)
    return _build_org_report_template_response(org)


@app.put("/orgs/{org_id}/report-template", response_model=schemas.OrganizationReportTemplateOut)
def update_org_report_template(
    org_id: int,
    payload: schemas.OrganizationReportTemplateUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationReportTemplateOut:
    user, org = _require_org_context(org_id, principal, db, require_admin=True)
    try:
        if payload.title is not None:
            org.report_title = branding.normalize_text(payload.title, max_length=255, field_name="El título") or None
        if payload.subtitle is not None:
            org.report_subtitle = branding.normalize_text(payload.subtitle, max_length=255, field_name="El subtítulo") or None
        if payload.prepared_by is not None:
            org.report_prepared_by = (
                branding.normalize_text(payload.prepared_by, max_length=255, field_name="El campo preparado por") or None
            )
        if payload.confidentiality_notice is not None:
            org.report_confidentiality_notice = (
                branding.normalize_text(
                    payload.confidentiality_notice,
                    max_length=255,
                    field_name="La nota de confidencialidad",
                )
                or None
            )
        if payload.executive_summary is not None:
            org.report_executive_summary = (
                branding.normalize_text(
                    payload.executive_summary,
                    max_length=4000,
                    field_name="El resumen ejecutivo",
                )
                or None
            )
        if payload.scope is not None:
            org.report_scope = branding.normalize_text(payload.scope, max_length=4000, field_name="El alcance") or None
        if payload.methodology is not None:
            org.report_methodology = (
                branding.normalize_text(
                    payload.methodology,
                    max_length=4000,
                    field_name="La metodología",
                )
                or None
            )
        if payload.business_impact is not None:
            org.report_business_impact = (
                branding.normalize_text(
                    payload.business_impact,
                    max_length=4000,
                    field_name="El impacto al negocio",
                )
                or None
            )
        if payload.strategic_recommendations is not None:
            org.report_strategic_recommendations = (
                branding.normalize_text(
                    payload.strategic_recommendations,
                    max_length=4000,
                    field_name="Las recomendaciones estratégicas",
                )
                or None
            )
        if payload.footer_note is not None:
            org.report_footer_note = branding.normalize_text(payload.footer_note, max_length=255, field_name="La nota de pie") or None
        if payload.cover_background_data_url is not None:
            org.report_cover_background_data_url = branding.normalize_image_data_url(
                payload.cover_background_data_url,
                allowed_mime_types=branding.LOGO_MIME_TYPES,
                max_bytes=2 * 1024 * 1024,
                field_name="La imagen de portada",
            )
        if payload.header_logo_data_url is not None:
            org.report_header_logo_data_url = branding.normalize_image_data_url(
                payload.header_logo_data_url,
                allowed_mime_types=branding.LOGO_MIME_TYPES,
                max_bytes=512 * 1024,
                field_name="El logo de encabezado",
            )
        if payload.header_process_name is not None:
            org.report_header_process_name = (
                branding.normalize_text(payload.header_process_name, max_length=255, field_name="El nombre del proceso") or None
            )
        if payload.header_report_name is not None:
            org.report_header_report_name = (
                branding.normalize_text(payload.header_report_name, max_length=255, field_name="El nombre del informe") or None
            )
        if payload.header_code is not None:
            org.report_header_code = branding.normalize_text(payload.header_code, max_length=64, field_name="El codigo") or None
        if payload.header_version is not None:
            org.report_header_version = (
                branding.normalize_text(payload.header_version, max_length=32, field_name="La version") or None
            )
        if payload.header_date is not None:
            org.report_header_date = branding.normalize_text(payload.header_date, max_length=32, field_name="La fecha") or None
        if payload.footer_contact is not None:
            org.report_footer_contact = (
                branding.normalize_text(payload.footer_contact, max_length=255, field_name="El contacto de pie") or None
            )
        if payload.footer_website is not None:
            org.report_footer_website = (
                branding.normalize_text(payload.footer_website, max_length=255, field_name="El sitio web de pie") or None
            )
        if payload.footer_logo_data_url is not None:
            org.report_footer_logo_data_url = branding.normalize_image_data_url(
                payload.footer_logo_data_url,
                allowed_mime_types=branding.LOGO_MIME_TYPES,
                max_bytes=512 * 1024,
                field_name="El logo de pie",
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    org.report_updated_at = datetime.utcnow()
    _save_org(db, org)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó plantilla de reporte", ip=ip)
    return _build_org_report_template_response(org)


@app.delete("/orgs/{org_id}/report-template", response_model=schemas.OrganizationReportTemplateOut)
def reset_org_report_template(
    org_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.OrganizationReportTemplateOut:
    user, org = _require_org_context(org_id, principal, db, require_admin=True)
    org.report_title = None
    org.report_subtitle = None
    org.report_prepared_by = None
    org.report_confidentiality_notice = None
    org.report_executive_summary = None
    org.report_scope = None
    org.report_methodology = None
    org.report_business_impact = None
    org.report_strategic_recommendations = None
    org.report_footer_note = None
    org.report_cover_background_data_url = None
    org.report_header_logo_data_url = None
    org.report_header_process_name = None
    org.report_header_report_name = None
    org.report_header_code = None
    org.report_header_version = None
    org.report_header_date = None
    org.report_footer_contact = None
    org.report_footer_website = None
    org.report_footer_logo_data_url = None
    org.report_updated_at = datetime.utcnow()
    _save_org(db, org)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Restableció plantilla de reporte", ip=ip)
    return _build_org_report_template_response(org)


@app.get("/admin/users", response_model=list[schemas.AdminUserOut])
def admin_list_users(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.AdminUserOut]:
    ensure_role(principal, {"superadmin"})
    users = crud.list_users(db)
    return [schemas.AdminUserOut.model_validate(user) for user in users]


@app.patch("/admin/users/{user_id}", response_model=schemas.AdminUserOut)
def admin_update_user(
    user_id: int,
    payload: schemas.AdminUserUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AdminUserOut:
    ensure_role(principal, {"superadmin"})
    target = db.get(models.User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    if payload.is_superadmin is False and principal.user_id == target.id:
        raise HTTPException(status_code=400, detail="No puedes quitar tu propio rol de superadmin")
    updated = crud.update_user_admin(
        db,
        target,
        full_name=payload.full_name,
        title=payload.title,
        profile_completed=payload.profile_completed,
        is_superadmin=payload.is_superadmin,
    )
    return schemas.AdminUserOut.model_validate(updated)


@app.patch("/admin/users/{user_id}/password")
def admin_reset_user_password(
    user_id: int,
    payload: schemas.AdminPasswordReset,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    ensure_role(principal, {"superadmin"})
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    new_password = payload.new_password.strip()
    if len(new_password) < 8:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 8 caracteres")
    crud.update_user_password(
        db,
        user,
        password_hash=hash_password(new_password),
        password_updated_at=datetime.utcnow(),
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Restableció su contraseña por superadmin",
        ip=ip,
    )
    return {"message": "Contraseña restablecida"}


@app.delete("/admin/users/{user_id}")
def admin_delete_user(
    user_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    ensure_role(principal, {"superadmin"})
    actor = require_user(principal, db)
    if actor.id == user_id:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propio usuario")
    target = db.get(models.User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    target_email = target.email
    crud.delete_user(db, target)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=actor.id,
        action="Eliminó usuario",
        ip=ip,
        details={"user_id": user_id, "email": target_email},
    )
    return {"status": "removed"}


@app.get("/orgs/{org_id}/members", response_model=schemas.PaginatedResponse)
def list_members(
    org_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    user = require_user(principal, db)
    if not crud.user_in_org(user, org_id):
        raise HTTPException(status_code=403, detail="Acceso denegado")
    total = db.execute(
        select(func.count()).select_from(models.Membership).where(models.Membership.organization_id == org_id)
    ).scalar_one()
    memberships = (
        db.query(models.Membership)
        .filter(models.Membership.organization_id == org_id)
        .offset(offset)
        .limit(limit)
        .all()
    )
    results = []
    for membership in memberships:
        member_user = db.get(models.User, membership.user_id)
        if not member_user:
            continue
        results.append(
            schemas.MemberOut(
                id=membership.id,
                user_id=membership.user_id,
                organization_id=membership.organization_id,
                role=membership.role,
                email=member_user.email,
            )
        )
    return schemas.PaginatedResponse(
        items=results,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.post("/orgs/{org_id}/members", response_model=schemas.MemberOut)
def add_member(
    org_id: int,
    payload: schemas.MemberCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.MemberOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    target = crud.get_user_by_email(db, payload.email)
    if not target:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    membership = crud.create_membership(db, target.id, org_id, role=payload.role)
    return schemas.MemberOut(
        id=membership.id,
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        role=membership.role,
        email=target.email,
    )


@app.patch("/orgs/{org_id}/members/{member_id}", response_model=schemas.MemberOut)
def update_member(
    org_id: int,
    member_id: int,
    payload: schemas.MemberUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.MemberOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    membership = crud.update_membership_role(db, member_id, payload.role)
    if not membership:
        raise HTTPException(status_code=404, detail="Membresía no encontrada")
    target = db.get(models.User, membership.user_id)
    return schemas.MemberOut(
        id=membership.id,
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        role=membership.role,
        email=target.email if target else "",
    )


@app.post("/orgs/{org_id}/invites", response_model=schemas.InvitationOut)
def create_invite(
    org_id: int,
    payload: schemas.InvitationCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.InvitationOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    token = secrets.token_urlsafe(32)
    expires_at = datetime.utcnow() + timedelta(days=7)
    invitation = crud.create_invitation(db, org_id, payload.email, payload.role, token, expires_at)
    return schemas.InvitationOut.model_validate(invitation)


@app.get("/orgs/{org_id}/invites", response_model=list[schemas.InvitationOut])
def list_invites(
    org_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.InvitationOut]:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    invites = crud.list_invitations(db, org_id)
    return [schemas.InvitationOut.model_validate(invite) for invite in invites]


@app.patch("/orgs/{org_id}/invites/{invite_id}", response_model=schemas.InvitationOut)
def update_invite(
    org_id: int,
    invite_id: int,
    payload: schemas.InvitationUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.InvitationOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    invitation = crud.disable_invitation(db, invite_id, payload.disabled)
    if not invitation:
        raise HTTPException(status_code=404, detail="Invitación no encontrada")
    return schemas.InvitationOut.model_validate(invitation)


@app.get("/invites/{token}", response_model=schemas.InvitationOut)
def get_invite(token: str, db: Session = Depends(get_db)) -> schemas.InvitationOut:
    invitation = crud.get_invitation_by_token(db, token)
    if not invitation:
        raise HTTPException(status_code=404, detail="Invitación no encontrada")
    if invitation.disabled:
        raise HTTPException(status_code=403, detail="Invitación deshabilitada")
    return schemas.InvitationOut.model_validate(invitation)


@app.post("/invites/{token}/accept", response_model=schemas.AuthResponse)
def accept_invite(token: str, payload: schemas.InvitationAccept, db: Session = Depends(get_db)) -> JSONResponse:
    invitation = crud.get_invitation_by_token(db, token)
    if not invitation or invitation.accepted_at or invitation.disabled:
        raise HTTPException(status_code=404, detail="Invitación no válida")
    if invitation.email.lower() != payload.email.lower():
        raise HTTPException(status_code=400, detail="El correo no coincide")
    if invitation.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="La invitación expiró")
    user = crud.get_user_by_email(db, payload.email)
    if not user:
        user = crud.create_user(db, payload.email, hash_password(payload.password))
    crud.create_membership(db, user.id, invitation.organization_id, role=invitation.role)
    crud.accept_invitation(db, invitation)
    access_token = create_access_token(user.email)
    refresh_token = create_refresh_token(user.email)
    response = JSONResponse(
        content={
            "user": {"id": user.id, "email": user.email},
            "requires_profile": not user.profile_completed,
        }
    )
    return _set_auth_cookies(response, access_token, refresh_token)


@app.delete("/orgs/{org_id}/members/{member_id}")
def remove_member(
    org_id: int,
    member_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    if not crud.remove_membership(db, member_id):
        raise HTTPException(status_code=404, detail="Membresía no encontrada")
    return {"status": "removed"}


@app.get("/audit-logs", response_model=schemas.PaginatedResponse)
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    require_user(principal, db)
    stmt = select(models.AuditLog).order_by(models.AuditLog.id.desc())
    total = db.execute(select(func.count()).select_from(models.AuditLog)).scalar_one()
    logs = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    items = [schemas.AuditLogOut.model_validate(log) for log in logs]
    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/users", response_model=list[schemas.UserOut])
def list_users(
    org_id: Optional[int] = Query(default=None),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.UserOut]:
    user = require_user(principal, db)
    if org_id is None:
        raise HTTPException(status_code=400, detail="org_id es obligatorio")
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    users = crud.list_users(db)
    return [schemas.UserOut.model_validate(item) for item in users]


@app.post("/orgs/{org_id}/projects", response_model=schemas.ProjectOut)
def create_project(
    org_id: int,
    payload: schemas.ProjectCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ProjectOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    project = crud.create_project(db, org_id, payload.name)
    return schemas.ProjectOut.model_validate(project)


@app.delete("/projects/{project_id}")
def delete_project(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    org_id = project.organization_id
    project_name = project.name
    try:
        crud.delete_project(db, project)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="No se pudo eliminar el proyecto por un conflicto de datos. Intenta de nuevo.",
        ) from exc
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Eliminó proyecto",
        ip=ip,
        details={"organization_id": org_id, "project_id": project_id, "project_name": project_name},
    )
    return {"status": "removed"}


@app.post("/api-keys")
def create_api_key(
    payload: schemas.ApiKeyCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, payload.org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    raw_key = secrets.token_urlsafe(32)
    key_hash = sha256(raw_key.encode("utf-8")).hexdigest()
    api_key = models.ApiKey(
        name=payload.name,
        key_hash=key_hash,
        org_id=payload.org_id,
        project_ids=json.dumps(payload.project_ids) if payload.project_ids else None,
        roles=json.dumps(payload.roles) if payload.roles else json.dumps(["viewer"]),
        created_by=user.id,
        expires_at=payload.expires_at,
    )
    db.add(api_key)
    db.commit()
    return {
        "id": api_key.id,
        "name": api_key.name,
        "key": raw_key,
        "message": "Guarda esta key, no se mostrará de nuevo",
    }


@app.get("/api-keys", response_model=list[schemas.ApiKeyOut])
def list_api_keys(
    org_id: Optional[int] = Query(default=None),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.ApiKeyOut]:
    user = require_user(principal, db)
    memberships = db.query(models.Membership).filter(models.Membership.user_id == user.id).all()
    admin_org_ids = {m.organization_id for m in memberships if m.role in {"admin", "owner"}}
    if org_id is not None:
        if org_id not in admin_org_ids:
            raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
        org_filter = org_id
    else:
        if not admin_org_ids:
            raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
        org_filter = None
    stmt = db.query(models.ApiKey).filter(models.ApiKey.is_active.is_(True))
    if org_filter is not None:
        stmt = stmt.filter(models.ApiKey.org_id == org_filter)
    else:
        stmt = stmt.filter(models.ApiKey.org_id.in_(list(admin_org_ids)))
    keys = stmt.order_by(models.ApiKey.created_at.desc()).all()
    output = []
    for key in keys:
        output.append(
            schemas.ApiKeyOut(
                id=key.id,
                name=key.name,
                org_id=key.org_id,
                project_ids=_parse_json_list(key.project_ids),
                roles=_parse_json_list(key.roles, default=["viewer"]),
                is_active=key.is_active,
                last_used_at=key.last_used_at,
                expires_at=key.expires_at,
                created_at=key.created_at,
            )
        )
    return output


@app.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    user = require_user(principal, db)
    key = db.get(models.ApiKey, key_id)
    if not key:
        raise HTTPException(status_code=404, detail="API key no encontrada")
    role = crud.get_membership_role(db, user.id, key.org_id) if key.org_id else None
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    key.is_active = False
    db.add(key)
    db.commit()
    return {"detail": "API key revocada"}


@app.get("/orgs/{org_id}/projects", response_model=list[schemas.ProjectOut])
def list_projects(
    org_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.ProjectOut]:
    user = require_user(principal, db)
    if "superadmin" not in principal.roles and not crud.user_in_org(user, org_id):
        raise HTTPException(status_code=403, detail="Acceso denegado")
    projects = crud.list_projects(db, org_id)
    return [schemas.ProjectOut.model_validate(project) for project in projects]


@app.get("/projects/{project_id}/integrations/tenable-vm", response_model=schemas.TenableVmIntegrationOut)
def get_tenable_vm_integration(
    project_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmIntegrationOut:
    _, project = _require_project_context(project_id, principal, db)
    return _build_tenable_vm_response(project)


@app.put("/projects/{project_id}/integrations/tenable-vm", response_model=schemas.TenableVmIntegrationOut)
def update_tenable_vm_integration(
    project_id: int,
    payload: schemas.TenableVmIntegrationUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    changed = False
    connection_changed = False

    try:
        normalized_base_url = tenable.normalize_base_url(
            payload.base_url if payload.base_url is not None else project.tenable_vm_base_url
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if project.tenable_vm_base_url != normalized_base_url:
        project.tenable_vm_base_url = normalized_base_url
        changed = True
        connection_changed = True

    if payload.access_key is not None and payload.access_key.strip():
        project.tenable_vm_access_key_encrypted = tenable.encrypt_value(payload.access_key)
        changed = True
        connection_changed = True

    if payload.secret_key is not None and payload.secret_key.strip():
        project.tenable_vm_secret_key_encrypted = tenable.encrypt_value(payload.secret_key)
        changed = True
        connection_changed = True

    if payload.enabled is not None and project.tenable_vm_enabled != payload.enabled:
        project.tenable_vm_enabled = payload.enabled
        changed = True
        connection_changed = True

    if payload.sync_enabled is not None and project.tenable_vm_sync_enabled != payload.sync_enabled:
        project.tenable_vm_sync_enabled = payload.sync_enabled
        changed = True

    if (
        payload.sync_interval_minutes is not None
        and project.tenable_vm_sync_interval_minutes != payload.sync_interval_minutes
    ):
        project.tenable_vm_sync_interval_minutes = payload.sync_interval_minutes
        changed = True

    if project.tenable_vm_enabled and (
        not project.tenable_vm_access_key_encrypted or not project.tenable_vm_secret_key_encrypted
    ):
        raise HTTPException(
            status_code=400,
            detail="Debes guardar access key y secret key antes de habilitar la integración",
        )

    if project.tenable_vm_sync_enabled and not project.tenable_vm_enabled:
        raise HTTPException(status_code=400, detail="Debes habilitar la integración antes de activar la sincronización automática")

    if changed:
        if connection_changed:
            project.tenable_vm_last_test_status = None
            project.tenable_vm_last_test_message = None
            project.tenable_vm_last_tested_at = None
            project.tenable_vm_last_sync_status = None
            project.tenable_vm_last_sync_message = None
            project.tenable_vm_last_synced_at = None
        project.tenable_vm_updated_at = datetime.utcnow()
        _save_project(db, project)
        ip = request.client.host if request and request.client else "unknown"
        crud.create_user_activity(db, user_id=user.id, action="Actualizó integración Tenable VM", ip=ip)

    return _build_tenable_vm_response(project)


@app.post(
    "/projects/{project_id}/integrations/tenable-vm/test",
    response_model=schemas.TenableVmConnectionTestOut,
)
def test_tenable_vm_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmConnectionTestOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)

    try:
        access_key = tenable.decrypt_value(project.tenable_vm_access_key_encrypted)
        secret_key = tenable.decrypt_value(project.tenable_vm_secret_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if not access_key or not secret_key:
        raise HTTPException(status_code=400, detail="No hay credenciales configuradas para Tenable VM")

    tested_at = datetime.utcnow()
    base_url = project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL
    try:
        message = tenable.test_connection(
            base_url=base_url,
            access_key=access_key,
            secret_key=secret_key,
        )
    except ValueError as exc:
        project.tenable_vm_last_test_status = "failed"
        project.tenable_vm_last_test_message = str(exc)
        project.tenable_vm_last_tested_at = tested_at
        _save_project(db, project)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    project.tenable_vm_last_test_status = "success"
    project.tenable_vm_last_test_message = message
    project.tenable_vm_last_tested_at = tested_at
    if not project.tenable_vm_updated_at:
        project.tenable_vm_updated_at = tested_at
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Probó integración Tenable VM", ip=ip)
    return schemas.TenableVmConnectionTestOut(
        message=message,
        integration=_build_tenable_vm_response(project),
    )


@app.delete("/projects/{project_id}/integrations/tenable-vm", response_model=schemas.TenableVmIntegrationOut)
def delete_tenable_vm_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    project.tenable_vm_enabled = False
    project.tenable_vm_base_url = tenable.DEFAULT_TENABLE_BASE_URL
    project.tenable_vm_access_key_encrypted = None
    project.tenable_vm_secret_key_encrypted = None
    project.tenable_vm_sync_enabled = False
    project.tenable_vm_sync_interval_minutes = 60
    project.tenable_vm_last_test_status = None
    project.tenable_vm_last_test_message = None
    project.tenable_vm_last_tested_at = None
    project.tenable_vm_last_sync_status = None
    project.tenable_vm_last_sync_message = None
    project.tenable_vm_last_synced_at = None
    project.tenable_vm_updated_at = datetime.utcnow()
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Eliminó integración Tenable VM", ip=ip)
    return _build_tenable_vm_response(project)


@app.get(
    "/integrations/tenable-vm/sync/due",
    response_model=list[schemas.TenableVmAutoSyncProjectOut],
)
def list_due_tenable_vm_sync_projects(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.TenableVmAutoSyncProjectOut]:
    ensure_role(principal, {"worker", "system", "superadmin"})
    projects = _list_due_tenable_sync_projects(db)
    return [
        schemas.TenableVmAutoSyncProjectOut(
            project_id=project.id,
            project_name=project.name,
            sync_interval_minutes=_tenable_sync_interval_minutes(project),
            last_synced_at=project.tenable_vm_last_synced_at,
        )
        for project in projects
    ]


@app.post(
    "/projects/{project_id}/integrations/tenable-vm/sync",
    response_model=schemas.TenableVmSyncOut,
)
def sync_tenable_vm_integration(
    project_id: int,
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmSyncOut:
    user, project = _resolve_tenable_sync_context(project_id, principal, db)
    result = _run_tenable_vm_sync(db, project=project, scan_id=scan_id)

    if user:
        ip = request.client.host if request and request.client else "unknown"
        crud.create_user_activity(db, user_id=user.id, action="Sincronizó Tenable VM", ip=ip)
    return result


@app.post(
    "/projects/{project_id}/integrations/tenable-vm/execute-scan",
    response_model=schemas.TenableVmSyncOut,
)
def execute_tenable_vm_scan(
    project_id: int,
    request: Request,
    scan_id: int = Query(...),
    asset_id: int = Query(...),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmSyncOut:
    user, project = _resolve_tenable_scan_context(project_id, principal, db)
    asset = db.get(models.Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    result = _run_tenable_vm_remote_scan(db, project=project, asset=asset, scan_id=scan_id)

    if user:
        ip = request.client.host if request and request.client else "unknown"
        crud.create_user_activity(db, user_id=user.id, action="Ejecutó scan Tenable VM", ip=ip)
    return result


@app.post(
    "/projects/{project_id}/integrations/tenable-vm/remediation-scans",
    response_model=schemas.TenableVmRemediationScanOut,
    status_code=202,
)
def launch_tenable_vm_remediation_scan(
    project_id: int,
    payload: schemas.TenableVmRemediationScanRequest,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.TenableVmRemediationScanOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    if not project.tenable_vm_enabled:
        raise HTTPException(
            status_code=400,
            detail="La integración de Tenable VM no está habilitada para este proyecto",
        )

    try:
        access_key = tenable.decrypt_value(project.tenable_vm_access_key_encrypted)
        secret_key = tenable.decrypt_value(project.tenable_vm_secret_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if not access_key or not secret_key:
        raise HTTPException(status_code=400, detail="No hay credenciales configuradas para Tenable VM")

    finding_ids = payload.finding_ids
    rows = db.execute(
        select(models.Finding, models.Asset)
        .join(models.Asset, models.Asset.id == models.Finding.asset_id)
        .where(models.Asset.project_id == project.id)
        .where(models.Finding.id.in_(finding_ids))
    ).all()
    rows_by_id = {finding.id: (finding, asset) for finding, asset in rows}
    missing_ids = [finding_id for finding_id in finding_ids if finding_id not in rows_by_id]
    if missing_ids:
        raise HTTPException(
            status_code=404,
            detail="Uno o más hallazgos seleccionados no existen o no pertenecen al proyecto",
        )

    targets: list[str] = []
    plugin_ids: list[str] = []
    asset_ids: list[int] = []
    for finding_id in finding_ids:
        finding, asset = rows_by_id[finding_id]
        target, plugin_id = _resolve_tenable_remediation_finding(finding, asset)
        if target not in targets:
            targets.append(target)
        if plugin_id not in plugin_ids:
            plugin_ids.append(plugin_id)
        if asset.id not in asset_ids:
            asset_ids.append(asset.id)

    launched_at = datetime.utcnow()
    project_name = re.sub(r"\s+", " ", str(project.name or "")).strip() or f"Proyecto {project.id}"
    scan_name = _clip_text(
        f"CYWEX Remediation - {project_name} - {launched_at.strftime('%Y%m%dT%H%M%SZ')}",
        128,
    )
    try:
        remote_scan = tenable.create_and_launch_remediation_scan(
            base_url=project.tenable_vm_base_url or tenable.DEFAULT_TENABLE_BASE_URL,
            access_key=access_key,
            secret_key=secret_key,
            scan_name=scan_name,
            targets=targets,
            plugin_ids=plugin_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=_tenable_remediation_error_detail(exc)) from exc

    result = schemas.TenableVmRemediationScanOut(
        status="launched",
        remote_scan_id=remote_scan["scan_id"],
        remote_schedule_uuid=remote_scan["schedule_uuid"],
        remote_launch_uuid=remote_scan["launch_uuid"],
        remote_scan_name=remote_scan["scan_name"],
        template_uuid=remote_scan["template_uuid"],
        scanner_id=remote_scan["scanner_id"],
        scanner_uuid=remote_scan["scanner_uuid"],
        scanner_name=remote_scan["scanner_name"],
        finding_ids=finding_ids,
        asset_ids=asset_ids,
        targets=targets,
        plugin_ids=plugin_ids,
        launched_at=launched_at,
    )
    ip = request.client.host if request and request.client else "unknown"
    try:
        crud.create_user_activity(
            db,
            user_id=user.id,
            action="Ejecutó scan de remediación Tenable VM",
            ip=ip,
            details={
                "project_id": project.id,
                "remote_scan_id": result.remote_scan_id,
                "finding_ids": finding_ids,
                "asset_ids": asset_ids,
                "plugin_ids": plugin_ids,
            },
        )
    except SQLAlchemyError:
        db.rollback()
        logger.exception("No se pudo registrar la actividad del scan de remediación Tenable #%s", result.remote_scan_id)
    return result


@app.get("/projects/{project_id}/integrations/wazuh", response_model=schemas.WazuhIntegrationOut)
def get_wazuh_integration(
    project_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.WazuhIntegrationOut:
    _, project = _require_project_context(project_id, principal, db)
    return _build_wazuh_response(project)


@app.put("/projects/{project_id}/integrations/wazuh", response_model=schemas.WazuhIntegrationOut)
def update_wazuh_integration(
    project_id: int,
    payload: schemas.WazuhIntegrationUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.WazuhIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    changed = False

    mode = payload.mode if payload.mode is not None else _wazuh_mode(project)
    if project.wazuh_mode != mode:
        project.wazuh_mode = mode
        changed = True

    try:
        normalized_api_base_url = wazuh.normalize_api_base_url(
            payload.api_base_url if payload.api_base_url is not None else project.wazuh_api_base_url
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if project.wazuh_api_base_url != normalized_api_base_url:
        project.wazuh_api_base_url = normalized_api_base_url
        changed = True

    if payload.api_username is not None:
        username = payload.api_username.strip()
        if project.wazuh_api_username != username:
            project.wazuh_api_username = username
            changed = True

    if payload.api_password is not None and payload.api_password.strip():
        project.wazuh_api_password_encrypted = wazuh.encrypt_value(payload.api_password)
        changed = True

    if payload.api_verify_tls is not None and project.wazuh_api_verify_tls != payload.api_verify_tls:
        project.wazuh_api_verify_tls = payload.api_verify_tls
        changed = True

    if payload.agent_manager_address is not None:
        manager_address = payload.agent_manager_address.strip()
        if project.wazuh_agent_manager_address != manager_address:
            project.wazuh_agent_manager_address = manager_address
            changed = True

    if payload.agent_name is not None:
        agent_name = payload.agent_name.strip()
        if project.wazuh_agent_name != agent_name:
            project.wazuh_agent_name = agent_name
            changed = True

    if payload.agent_group is not None:
        agent_group = payload.agent_group.strip()
        if project.wazuh_agent_group != agent_group:
            project.wazuh_agent_group = agent_group
            changed = True

    if payload.agent_id is not None:
        agent_id = payload.agent_id.strip()
        if project.wazuh_agent_id != agent_id:
            project.wazuh_agent_id = agent_id
            changed = True

    if payload.agent_registration_password is not None and payload.agent_registration_password.strip():
        project.wazuh_agent_registration_password_encrypted = wazuh.encrypt_value(
            payload.agent_registration_password
        )
        changed = True

    if payload.enabled is not None and project.wazuh_enabled != payload.enabled:
        project.wazuh_enabled = payload.enabled
        changed = True

    if project.wazuh_enabled:
        if mode == "api" and not _wazuh_api_configured(project):
            raise HTTPException(
                status_code=400,
                detail="Debes guardar URL base, usuario y password antes de habilitar Wazuh por API",
            )
        if mode == "agent" and not _wazuh_agent_configured(project):
            raise HTTPException(
                status_code=400,
                detail="Debes guardar manager address y agent name o agent id antes de habilitar Wazuh por agente",
            )

    if changed:
        project.wazuh_last_test_status = None
        project.wazuh_last_test_message = None
        project.wazuh_last_tested_at = None
        project.wazuh_updated_at = datetime.utcnow()
        _save_project(db, project)
        ip = request.client.host if request and request.client else "unknown"
        crud.create_user_activity(db, user_id=user.id, action="Actualizó integración Wazuh", ip=ip)

    return _build_wazuh_response(project)


@app.post("/projects/{project_id}/integrations/wazuh/test", response_model=schemas.WazuhConnectionTestOut)
def test_wazuh_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.WazuhConnectionTestOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    tested_at = datetime.utcnow()
    mode = _wazuh_mode(project)

    if mode == "api":
        try:
            api_password = wazuh.decrypt_value(project.wazuh_api_password_encrypted)
        except ValueError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        if not project.wazuh_api_username or not api_password:
            raise HTTPException(status_code=400, detail="No hay credenciales configuradas para Wazuh API")

        try:
            message = wazuh.test_api_connection(
                base_url=project.wazuh_api_base_url or wazuh.DEFAULT_WAZUH_API_BASE_URL,
                username=project.wazuh_api_username,
                password=api_password,
                verify_tls=bool(project.wazuh_api_verify_tls),
            )
        except ValueError as exc:
            project.wazuh_last_test_status = "failed"
            project.wazuh_last_test_message = str(exc)
            project.wazuh_last_tested_at = tested_at
            _save_project(db, project)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        if not _wazuh_agent_configured(project):
            raise HTTPException(
                status_code=400,
                detail="Configura manager address y agent name o agent id antes de validar el modo agente",
            )
        agent_label = project.wazuh_agent_id or project.wazuh_agent_name
        message = (
            f"Configuración de agente Wazuh válida para {agent_label}. "
            "Recuerda desplegar o apuntar el agente al manager indicado."
        )

    project.wazuh_last_test_status = "success"
    project.wazuh_last_test_message = message
    project.wazuh_last_tested_at = tested_at
    if not project.wazuh_updated_at:
        project.wazuh_updated_at = tested_at
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Probó integración Wazuh", ip=ip)
    return schemas.WazuhConnectionTestOut(
        message=message,
        integration=_build_wazuh_response(project),
    )


@app.delete("/projects/{project_id}/integrations/wazuh", response_model=schemas.WazuhIntegrationOut)
def delete_wazuh_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.WazuhIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    project.wazuh_enabled = False
    project.wazuh_mode = "api"
    project.wazuh_api_base_url = wazuh.DEFAULT_WAZUH_API_BASE_URL
    project.wazuh_api_username = ""
    project.wazuh_api_password_encrypted = None
    project.wazuh_api_verify_tls = True
    project.wazuh_agent_manager_address = ""
    project.wazuh_agent_name = ""
    project.wazuh_agent_group = ""
    project.wazuh_agent_id = ""
    project.wazuh_agent_registration_password_encrypted = None
    project.wazuh_last_test_status = None
    project.wazuh_last_test_message = None
    project.wazuh_last_tested_at = None
    project.wazuh_updated_at = datetime.utcnow()
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Eliminó integración Wazuh", ip=ip)
    return _build_wazuh_response(project)


@app.get("/projects/{project_id}/integrations/ai-remediation", response_model=schemas.AIRemediationIntegrationOut)
def get_ai_remediation_integration(
    project_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationIntegrationOut:
    _, project = _require_project_context(project_id, principal, db)
    return _build_ai_remediation_response(project)


@app.put("/projects/{project_id}/integrations/ai-remediation", response_model=schemas.AIRemediationIntegrationOut)
def update_ai_remediation_integration(
    project_id: int,
    payload: schemas.AIRemediationIntegrationUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    changed = False
    connection_changed = False

    if payload.provider is not None and project.ai_remediation_provider != payload.provider:
        project.ai_remediation_provider = payload.provider
        changed = True
        connection_changed = True

    if payload.model is not None:
        model = payload.model.strip()
        if project.ai_remediation_model != model:
            project.ai_remediation_model = model
            changed = True

    if payload.api_key is not None and payload.api_key.strip():
        project.ai_remediation_api_key_encrypted = tenable.encrypt_value(payload.api_key)
        changed = True
        connection_changed = True

    if payload.enabled is not None and project.ai_remediation_enabled != payload.enabled:
        project.ai_remediation_enabled = payload.enabled
        changed = True

    provider = _ai_provider_normalized(project)
    if project.ai_remediation_enabled and provider in {"openai", "gemini", "anthropic"} and not project.ai_remediation_api_key_encrypted:
        raise HTTPException(
            status_code=400,
            detail="Debes guardar API key antes de habilitar IA con proveedor administrado",
        )

    if changed:
        if connection_changed:
            project.ai_remediation_last_test_status = None
            project.ai_remediation_last_test_message = None
            project.ai_remediation_last_tested_at = None
        project.ai_remediation_updated_at = datetime.utcnow()
        _save_project(db, project)
        ip = request.client.host if request and request.client else "unknown"
        crud.create_user_activity(db, user_id=user.id, action="Actualizó integración IA", ip=ip)

    return _build_ai_remediation_response(project)


@app.post(
    "/projects/{project_id}/integrations/ai-remediation/test",
    response_model=schemas.AIRemediationConnectionTestOut,
)
def test_ai_remediation_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationConnectionTestOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    tested_at = datetime.utcnow()
    provider = _ai_provider_normalized(project)
    model = project.ai_remediation_model or None

    try:
        api_key = tenable.decrypt_value(project.ai_remediation_api_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    try:
        if provider in {"openai", "gemini", "anthropic"}:
            if not api_key:
                raise ValueError("No hay API key configurada para el proveedor seleccionado")
            selected_model, message = ai_remediation.test_provider_connection(
                provider=provider,
                model=model,
                api_key=api_key,
            )
            if not project.ai_remediation_model:
                project.ai_remediation_model = selected_model
        elif provider == "auto":
            message = "Modo auto habilitado: se intentará OpenAI/Anthropic y fallback heurístico."
        else:
            message = "Modo heurístico validado: no requiere proveedor externo."
    except ValueError as exc:
        project.ai_remediation_last_test_status = "failed"
        project.ai_remediation_last_test_message = str(exc)
        project.ai_remediation_last_tested_at = tested_at
        _save_project(db, project)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    project.ai_remediation_last_test_status = "success"
    project.ai_remediation_last_test_message = message
    project.ai_remediation_last_tested_at = tested_at
    if not project.ai_remediation_updated_at:
        project.ai_remediation_updated_at = tested_at
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Probó integración IA", ip=ip)
    return schemas.AIRemediationConnectionTestOut(
        message=message,
        integration=_build_ai_remediation_response(project),
    )


@app.delete("/projects/{project_id}/integrations/ai-remediation", response_model=schemas.AIRemediationIntegrationOut)
def delete_ai_remediation_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    project.ai_remediation_enabled = False
    project.ai_remediation_provider = "auto"
    project.ai_remediation_model = ""
    project.ai_remediation_api_key_encrypted = None
    project.ai_remediation_last_test_status = None
    project.ai_remediation_last_test_message = None
    project.ai_remediation_last_tested_at = None
    project.ai_remediation_updated_at = datetime.utcnow()
    _save_project(db, project)

    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Eliminó integración IA", ip=ip)
    return _build_ai_remediation_response(project)


def _normalize_report_variant(value: str) -> str:
    variant = (value or "executive").strip().lower()
    if variant not in {"executive", "technical"}:
        raise HTTPException(status_code=400, detail="variant debe ser executive o technical")
    return variant


def _report_branding_payload(org: models.Organization) -> dict:
    return {
        "brand_name": org.brand_name or org.name,
        "accent_color": org.brand_accent_color,
        "logo_data_url": org.brand_logo_data_url,
    }


def _report_template_payload(org: models.Organization) -> dict:
    return {
        "title": org.report_title,
        "subtitle": org.report_subtitle,
        "prepared_by": org.report_prepared_by,
        "confidentiality_notice": org.report_confidentiality_notice,
        "executive_summary": org.report_executive_summary,
        "scope": org.report_scope,
        "methodology": org.report_methodology,
        "business_impact": org.report_business_impact,
        "strategic_recommendations": org.report_strategic_recommendations,
        "footer_note": org.report_footer_note,
        "cover_background_data_url": org.report_cover_background_data_url,
        "header_logo_data_url": org.report_header_logo_data_url,
        "header_process_name": org.report_header_process_name,
        "header_report_name": org.report_header_report_name,
        "header_code": org.report_header_code,
        "header_version": org.report_header_version,
        "header_date": org.report_header_date,
        "footer_contact": org.report_footer_contact,
        "footer_website": org.report_footer_website,
        "footer_logo_data_url": org.report_footer_logo_data_url,
    }


@app.get("/projects/{project_id}/reports/summary", response_model=schemas.ProjectReportSummaryOut)
def get_project_report_summary(
    project_id: int,
    variant: str = Query(default="executive"),
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    date_from: date_type | None = Query(default=None),
    date_to: date_type | None = Query(default=None),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ProjectReportSummaryOut:
    _, project = _require_project_context(project_id, principal, db)
    variant = _normalize_report_variant(variant)
    _validate_report_dates(date_from, date_to)
    severity_filter = _parse_multi_filter(severity)
    status_filter = _parse_multi_filter(status)
    rows = _report_rows_for_project(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=date_from,
        date_to=date_to,
    )
    metrics = _build_report_metrics(rows)
    coverage = _project_asset_coverage(db, project_id)
    scan_metadata = _report_scan_metadata(db, [finding for finding, _ in rows])
    priority_matrix = _report_priority_matrix(rows)
    trend = _report_trend(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=date_from,
        date_to=date_to,
        current_metrics=metrics,
    )
    return schemas.ProjectReportSummaryOut(
        project_id=project.id,
        project_name=project.name,
        variant=variant,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=date_from.isoformat() if date_from else None,
        date_to=date_to.isoformat() if date_to else None,
        assets_total=metrics["assets_total"],
        scans_total=metrics["scans_total"],
        findings_total=metrics["findings_total"],
        open_total=metrics["open_total"],
        high_risk_total=metrics["high_risk_total"],
        severity_counts=metrics["severity_counts"],
        status_counts=metrics["status_counts"],
        top_assets=metrics["top_assets"],
        assets_registered=coverage["assets_registered"],
        coverage_pct=coverage["coverage_pct"],
        scan_tools=scan_metadata["tools"],
        scan_date_from=scan_metadata["date_from"],
        scan_date_to=scan_metadata["date_to"],
        priority_matrix=priority_matrix,
        trend=trend,
    )


@app.get("/projects/{project_id}/remediation/control", response_model=schemas.RemediationControlOut)
def get_project_remediation_control(
    project_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.RemediationControlOut:
    _require_project_context(project_id, principal, db)
    rows = db.execute(
        select(models.Finding, models.Asset, models.User)
        .join(models.Asset, models.Asset.id == models.Finding.asset_id)
        .outerjoin(models.User, models.User.id == models.Finding.assignee_user_id)
        .where(models.Asset.project_id == project_id)
        .order_by(models.Finding.created_at.desc(), models.Finding.id.desc())
    ).all()
    return _build_remediation_control(project_id, rows)


@app.get("/projects/{project_id}/reports/pdf")
def download_project_report_pdf(
    project_id: int,
    variant: str = Query(default="executive"),
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    date_from: date_type | None = Query(default=None),
    date_to: date_type | None = Query(default=None),
    language: str = Query(default="es"),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> Response:
    _, project = _require_project_context(project_id, principal, db)
    org = db.get(models.Organization, project.organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Cliente no encontrado")

    variant = _normalize_report_variant(variant)
    _validate_report_dates(date_from, date_to)
    severity_filter = _parse_multi_filter(severity)
    status_filter = _parse_multi_filter(status)
    rows = _report_rows_for_project(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=date_from,
        date_to=date_to,
    )
    translations_map = _translate_findings_for_report(db, project, rows, language) if variant == "technical" else {}
    serialized_findings = _serialize_report_findings(rows, translations_map)
    metrics = _build_report_metrics(rows)
    coverage = _project_asset_coverage(db, project_id)
    scan_metadata = _report_scan_metadata(db, [finding for finding, _ in rows])
    metrics["coverage"] = coverage
    metrics["scan_metadata"] = scan_metadata
    metrics["priority_matrix"] = _report_priority_matrix(rows)
    metrics["trend"] = _report_trend(
        db,
        project_id=project_id,
        severity_filter=severity_filter,
        status_filter=status_filter,
        date_from=date_from,
        date_to=date_to,
        current_metrics=metrics,
    )
    if variant == "executive":
        metrics["monthly_trend"] = _report_monthly_trend(
            db,
            project_id=project_id,
            severity_filter=severity_filter,
        )
        metrics["known_exploited"] = _report_known_exploited(rows)
    pdf_bytes = reporting.build_report_pdf(
        project_name=project.name,
        organization_name=org.brand_name or org.name,
        branding=_report_branding_payload(org),
        template=_report_template_payload(org),
        metrics=metrics,
        findings=serialized_findings,
        variant=variant,
        filters={
            "severity_filter": severity_filter,
            "status_filter": status_filter,
            "date_from": date_from.isoformat() if date_from else None,
            "date_to": date_to.isoformat() if date_to else None,
        },
        language=language,
    )
    variant_label = "ejecutivo" if variant == "executive" else "tecnico"
    generated_at = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"reporte_{variant_label}_{project.name.replace(' ', '_').lower()}_{generated_at}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "X-Report-Variant": variant,
        },
    )


@app.get("/projects/{project_id}/reports/executive-pdf")
def download_executive_report_pdf(
    project_id: int,
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    date_from: date_type | None = Query(default=None),
    date_to: date_type | None = Query(default=None),
    language: str = Query(default="es"),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> Response:
    return download_project_report_pdf(
        project_id=project_id,
        variant="executive",
        severity=severity,
        status=status,
        date_from=date_from,
        date_to=date_to,
        language=language,
        principal=principal,
        db=db,
    )


@app.post("/reports/ingest", response_model=list[schemas.FindingOut])
def ingest_report(
    payload: schemas.IngestRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.FindingOut]:
    report = crud.create_raw_report(db, payload.tool, payload.report)
    del report

    if not payload.findings:
        return []

    first_asset = payload.findings[0].asset or {}
    raw_asset_uri = first_asset.get("uri") or first_asset.get("name") or "unknown"
    asset_uri = _normalize_asset_uri(raw_asset_uri)
    asset_name = first_asset.get("name") or asset_uri or raw_asset_uri
    asset_type = first_asset.get("type") or "api"
    project_id = first_asset.get("project_id")
    if not project_id:
        raise HTTPException(status_code=400, detail="project_id es obligatorio en el asset")
    project_id = int(project_id)
    ensure_project_access(principal, project_id)
    asset = crud.get_or_create_asset(db, asset_uri, asset_name, asset_type, project_id)

    current_keys: set[tuple[str, str]] = set()
    for item in payload.findings:
        source = item.source or {}
        rule_id = source.get("rule_id", "")
        title = (item.finding or {}).get("title", "")
        current_keys.add((rule_id or "", title or ""))
    crud.close_missing_findings(db, asset_id=asset.id, tool=payload.tool, current_keys=current_keys)

    created = crud.create_findings(db, asset, [f.model_dump() for f in payload.findings])
    return [schemas.FindingOut.model_validate(item) for item in created]


@app.get("/findings/export")
def export_findings(
    project_id: Optional[int] = Query(default=None),
    format: str = Query(default="csv"),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
):
    project_id = _require_project_id(project_id)
    ensure_project_access(principal, project_id)
    stmt = (
        select(models.Finding, models.Asset)
        .join(models.Asset)
        .where(models.Asset.project_id == project_id)
    )
    if format == "json":
        rows = db.execute(stmt).all()
        data = []
        for finding, asset in rows:
            data.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity,
                    "status": finding.status,
                    "cwe": finding.cwe,
                    "owasp": finding.owasp,
                    "cvss_score": finding.cvss_score,
                    "cvss_vector": finding.cvss_vector,
                    "asset_name": asset.name,
                    "asset_uri": asset.uri,
                }
            )
        return JSONResponse(content=data)

    def generate_csv():
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "id",
                "title",
                "severity",
                "status",
                "cwe",
                "owasp",
                "cvss_score",
                "cvss_vector",
                "asset_name",
                "asset_uri",
            ]
        )
        yield output.getvalue()
        output.seek(0)
        output.truncate(0)

        batch_size = 500
        offset = 0
        while True:
            rows = db.execute(stmt.offset(offset).limit(batch_size)).all()
            if not rows:
                break
            for finding, asset in rows:
                writer.writerow(
                    [
                        finding.id,
                        finding.title,
                        finding.severity,
                        finding.status,
                        finding.cwe,
                        finding.owasp,
                        finding.cvss_score,
                        finding.cvss_vector,
                        asset.name,
                        asset.uri,
                    ]
                )
                yield output.getvalue()
                output.seek(0)
                output.truncate(0)
            offset += batch_size

    return StreamingResponse(
        generate_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=findings.csv"},
    )


@app.get("/findings", response_model=schemas.PaginatedResponse)
def list_findings(
    severity: Optional[str] = Query(default=None),
    owasp: Optional[str] = Query(default=None),
    cwe: Optional[str] = Query(default=None),
    asset_id: Optional[int] = Query(default=None),
    project_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    project_id = _require_project_id(project_id)
    stmt = select(models.Finding, models.Asset)
    if severity:
        stmt = stmt.where(models.Finding.severity == severity)
    if owasp:
        stmt = stmt.where(models.Finding.owasp == owasp)
    if cwe:
        stmt = stmt.where(models.Finding.cwe == cwe)
    if asset_id:
        stmt = stmt.where(models.Finding.asset_id == asset_id)
    ensure_project_access(principal, project_id)
    stmt = stmt.join(models.Asset).where(models.Asset.project_id == project_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.offset(offset).limit(limit)).all()
    dirty = False
    items: list[schemas.FindingOut] = []
    for finding, asset in rows:
        if _ensure_finding_attack_enrichment(finding, asset_criticality=asset.criticality):
            db.add(finding)
            dirty = True
        items.append(schemas.FindingOut.model_validate(finding))

    if dirty:
        db.commit()

    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.post("/findings/manual", response_model=schemas.FindingOut)
def create_manual_finding(
    payload: schemas.ManualFindingCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.FindingOut:
    require_user(principal, db)
    asset = db.get(models.Asset, payload.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    assignee_id = payload.assignee_user_id
    if assignee_id is not None:
        assignee = db.get(models.User, assignee_id)
        if not assignee:
            raise HTTPException(status_code=404, detail="Usuario asignado no encontrado")
        project = db.get(models.Project, asset.project_id)
        if not project:
            raise HTTPException(status_code=404, detail="Proyecto no encontrado")
        if not crud.user_in_org(assignee, project.organization_id):
            raise HTTPException(status_code=400, detail="El usuario no pertenece a la organización")

    raw_payload = {
        "source": {"tool": "manual", "rule_id": payload.rule_id or "manual"},
        "finding": {
            "title": payload.title,
            "severity": payload.severity,
            "status": payload.status,
            "cwe": payload.cwe or "",
            "owasp": payload.owasp or "",
            "description": payload.description or "",
            "recommendation": payload.recommendation or "",
            "references": payload.references or "",
        },
    }
    enriched_raw = attack.enrich_finding_raw(
        raw=raw_payload,
        title=payload.title,
        severity=payload.severity,
        cvss_score=None,
        cwe=payload.cwe or "",
        description=payload.description or "",
        references=payload.references or "",
        asset_criticality=asset.criticality,
        source_tool="manual",
    )

    finding = models.Finding(
        rule_id=payload.rule_id or "manual",
        title=payload.title,
        severity=payload.severity,
        status=payload.status,
        cwe=payload.cwe or "",
        owasp=payload.owasp or "",
        cvss_score=None,
        cvss_vector="",
        description=payload.description or "",
        recommendation=payload.recommendation or None,
        references=payload.references or None,
        raw=enriched_raw,
        asset_id=asset.id,
        scan_id=None,
        assignee_user_id=assignee_id,
    )
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return schemas.FindingOut.model_validate(finding)


@app.post("/import/bulk", response_model=schemas.BulkImportResult)
def import_bulk(
    payload: schemas.BulkImportRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.BulkImportResult:
    require_user(principal, db)
    project = db.get(models.Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")
    ensure_project_access(principal, payload.project_id)

    errors: list[str] = []
    assets_created = 0
    assets_reused = 0
    findings_created = 0
    asset_id_by_name: dict[str, int] = {}

    try:
        for asset in payload.assets:
            name = asset.name.strip()
            uri = (asset.uri or asset.name).strip()
            if not name:
                errors.append("Activo sin nombre")
                continue
            if name in asset_id_by_name:
                errors.append(f"Activo duplicado: {name}")
                continue
            existing = (
                db.query(models.Asset)
                .filter(
                    models.Asset.project_id == payload.project_id,
                    models.Asset.name == name,
                    models.Asset.uri == uri,
                )
                .first()
            )
            if existing:
                asset_id_by_name[name] = existing.id
                assets_reused += 1
                continue
            record = models.Asset(
                name=name,
                uri=uri,
                type=asset.type or "web_app",
                owner_email=asset.owner_email or None,
                environment=asset.environment or None,
                criticality=asset.criticality or None,
                tags=[],
                project_id=payload.project_id,
            )
            db.add(record)
            db.flush()
            asset_id_by_name[name] = record.id
            assets_created += 1

        for finding in payload.findings:
            asset_name = finding.asset_ref.strip()
            if not asset_name:
                errors.append("Hallazgo sin asset_ref")
                continue
            asset_id = asset_id_by_name.get(asset_name)
            if not asset_id:
                matches = (
                    db.query(models.Asset)
                    .filter(
                        models.Asset.project_id == payload.project_id,
                        models.Asset.name == asset_name,
                    )
                    .all()
                )
                if len(matches) == 1:
                    asset_id = matches[0].id
                    asset_id_by_name[asset_name] = asset_id
                    assets_reused += 1
                elif not matches:
                    errors.append(f"asset '{asset_name}' no encontrado")
                    continue
                else:
                    errors.append(f"asset '{asset_name}' es ambiguo")
                    continue

            raw_payload = {
                "source": {"tool": "import", "rule_id": "import"},
                "finding": {
                    "title": finding.title,
                    "severity": finding.severity,
                    "status": finding.status,
                    "cwe": finding.cwe or "",
                    "owasp": finding.owasp or "",
                    "description": finding.description or "",
                    "tags": finding.tags or [],
                    "occurrences": finding.occurrences,
                    "pentester_email": finding.pentester_email or "",
                },
            }
            enriched_raw = attack.enrich_finding_raw(
                raw=raw_payload,
                title=finding.title,
                severity=finding.severity,
                cvss_score=finding.cvss_score,
                cwe=finding.cwe or "",
                description=finding.description or "",
                references="",
                asset_criticality=(
                    db.get(models.Asset, asset_id).criticality if asset_id else None
                ),
                source_tool="import",
            )

            record = models.Finding(
                rule_id="import",
                title=finding.title,
                severity=finding.severity,
                status=finding.status,
                cwe=finding.cwe or "",
                owasp=finding.owasp or "",
                cvss_score=finding.cvss_score,
                cvss_vector="",
                description=finding.description or "",
                raw=enriched_raw,
                asset_id=asset_id,
                scan_id=None,
                assignee_user_id=None,
            )
            db.add(record)
            findings_created += 1

        if errors:
            db.rollback()
            return schemas.BulkImportResult(
                assets_created=0,
                assets_reused=0,
                findings_created=0,
                errors=errors,
            )
        db.commit()
        return schemas.BulkImportResult(
            assets_created=assets_created,
            assets_reused=assets_reused,
            findings_created=findings_created,
            errors=[],
        )
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Error importando: {exc}") from exc


def _score_to_severity(score: Optional[float]) -> str:
    if not score or score == 0:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _extract_text(value: object) -> str:
    if isinstance(value, dict):
        return value.get("default") or value.get("en") or next(iter(value.values()), "") or ""
    if isinstance(value, list):
        return ", ".join([str(item) for item in value])
    return str(value) if value is not None else ""


def _extract_urls(text: str) -> str:
    if not text:
        return ""
    urls = re.findall(r"https?://\\S+", text)
    return "\\n".join(urls)


def _parse_iso_date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _find_vulndb_context_for_finding(db: Session, finding: models.Finding) -> models.VulnCatalog | None:
    cve_candidates = ai_remediation.extract_cve_candidates(finding)
    if not cve_candidates:
        return None
    normalized = [item.lower() for item in cve_candidates]
    return (
        db.query(models.VulnCatalog)
        .filter(models.VulnCatalog.cve_id.is_not(None))
        .filter(func.lower(models.VulnCatalog.cve_id).in_(normalized))
        .order_by(desc(models.VulnCatalog.base_score).nullslast())
        .first()
    )


def _latest_ai_recommendation_for_finding(
    db: Session, finding_id: int
) -> models.AIRemediationRecommendation | None:
    return (
        db.query(models.AIRemediationRecommendation)
        .filter(models.AIRemediationRecommendation.finding_id == finding_id)
        .order_by(desc(models.AIRemediationRecommendation.version_number), desc(models.AIRemediationRecommendation.id))
        .first()
    )


def _ensure_finding_attack_enrichment(
    finding: models.Finding,
    *,
    asset_criticality: Optional[str],
) -> bool:
    raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
    attack_payload = raw_payload.get("attack") if isinstance(raw_payload.get("attack"), dict) else {}
    primary_payload = (
        attack_payload.get("primary_technique") if isinstance(attack_payload.get("primary_technique"), dict) else {}
    )
    has_primary = bool(str(primary_payload.get("id") or "").strip())
    risk_payload = attack_payload.get("risk") if isinstance(attack_payload.get("risk"), dict) else {}
    has_risk = bool(risk_payload)
    version = str(risk_payload.get("version") or "")
    is_current_version = version == attack.ATTACK_SCHEMA_VERSION
    if has_primary and has_risk and is_current_version:
        return False

    source_payload = raw_payload.get("source") if isinstance(raw_payload.get("source"), dict) else {}
    source_tool = str(source_payload.get("tool") or "manual")
    finding.raw = attack.enrich_finding_raw(
        raw=raw_payload,
        title=finding.title,
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cwe=finding.cwe,
        description=finding.description,
        references=finding.references or "",
        asset_criticality=asset_criticality,
        source_tool=source_tool,
    )
    return True


@app.get("/vulndb/search", response_model=schemas.PaginatedResponse)
def search_vulndb(
    q: str = Query(default=""),
    severity: Optional[str] = Query(default=None),
    exploit_only: bool = Query(default=False),
    limit: int = Query(default=15, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    require_user(principal, db)
    query = q.strip()
    stmt = select(models.VulnCatalog)
    if query:
        pattern = f"%{query}%"
        stmt = stmt.where(
            or_(
                models.VulnCatalog.cve_id.ilike(pattern),
                models.VulnCatalog.name.ilike(pattern),
                models.VulnCatalog.cwe_name.ilike(pattern),
                models.VulnCatalog.description.ilike(pattern),
            )
        )
        exact_match = case(
            (func.lower(models.VulnCatalog.cve_id) == query.lower(), 1),
            else_=0,
        )
        stmt = stmt.order_by(desc(exact_match), desc(models.VulnCatalog.base_score).nullslast())
    else:
        stmt = stmt.order_by(desc(models.VulnCatalog.base_score).nullslast())
    if severity:
        stmt = stmt.where(models.VulnCatalog.severity == severity)
    if exploit_only:
        stmt = stmt.where(models.VulnCatalog.exploit_available.is_(True))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    results = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    output = []
    for item in results:
        description = item.description or ""
        if len(description) > 200:
            description = description[:200] + "..."
        output.append(
            schemas.VulnCatalogSearchOut(
                id=item.id,
                cve_id=item.cve_id,
                name=item.name,
                description=description,
                severity=item.severity,
                base_score=item.base_score,
                cwe_name=item.cwe_name,
                exploit_available=item.exploit_available,
            )
        )
    return schemas.PaginatedResponse(
        items=output,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.post("/vulndb", response_model=schemas.VulnCatalogOut)
def create_vulndb_entry(
    payload: schemas.VulnCatalogCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.VulnCatalogOut:
    require_user(principal, db)
    record = models.VulnCatalog(
        cve_id=payload.cve_id,
        name=payload.name,
        description=payload.description,
        severity=payload.severity,
        base_score=payload.base_score,
        cvss_vector=payload.cvss_vector,
        cwe_id=payload.cwe_id,
        cwe_name=payload.cwe_name,
        cpe=payload.cpe,
        references=payload.references,
        recommendation=payload.recommendation,
        exploit_available=payload.exploit_available,
        published_date=payload.published_date,
        modified_date=payload.modified_date,
        source="manual",
        is_template=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return schemas.VulnCatalogOut.model_validate(record)


@app.get("/vulndb/stats", response_model=schemas.VulnCatalogStats)
def vulndb_stats(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.VulnCatalogStats:
    require_user(principal, db)
    total = db.query(models.VulnCatalog).count()
    exploit = db.query(models.VulnCatalog).filter(models.VulnCatalog.exploit_available.is_(True)).count()
    manual_templates = db.query(models.VulnCatalog).filter(models.VulnCatalog.is_template.is_(True)).count()
    rows = (
        db.query(models.VulnCatalog.severity, func.count(models.VulnCatalog.id))
        .group_by(models.VulnCatalog.severity)
        .all()
    )
    by_severity = {severity or "info": count for severity, count in rows}
    return schemas.VulnCatalogStats(
        total=total,
        exploit=exploit,
        manual_templates=manual_templates,
        by_severity=by_severity,
    )


@app.post("/vulndb/import", response_model=schemas.VulnCatalogImportResult)
def import_vulndb(
    file: UploadFile = File(...),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.VulnCatalogImportResult:
    require_user(principal, db)
    imported = 0
    updated = 0
    skipped = 0
    errors: list[str] = []
    batch_size = 500
    pending = 0
    while True:
        line = file.file.readline()
        if not line:
            break
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            skipped += 1
            errors.append(f"JSON invalido: {exc}")
            continue
        if payload.get("hidden") is True:
            skipped += 1
            continue

        cve_id = payload.get("short_id") or payload.get("name")
        if not cve_id:
            skipped += 1
            errors.append("Entrada sin CVE")
            continue

        name = payload.get("name") or cve_id
        base_score = payload.get("base_score")
        severity = _score_to_severity(base_score)
        description = _extract_text(payload.get("details"))
        recommendation = _extract_text(payload.get("recommendations"))
        references_text = _extract_text(payload.get("ext_references"))
        references = _extract_urls(references_text)
        cpe_value = payload.get("cpe")
        if isinstance(cpe_value, (list, dict)):
            cpe = json.dumps(cpe_value, ensure_ascii=False)
        else:
            cpe = cpe_value or ""

        record = (
            db.query(models.VulnCatalog)
            .filter(models.VulnCatalog.cve_id == cve_id)
            .first()
        )
        if record:
            record.name = name
            record.description = description
            record.severity = severity
            record.base_score = base_score
            record.cvss_vector = payload.get("cvssv3")
            record.cwe_id = payload.get("cwe_id")
            record.cwe_name = payload.get("cwe_name")
            record.cpe = cpe
            record.references = references
            record.recommendation = recommendation
            record.exploit_available = bool(payload.get("exploit"))
            record.published_date = _parse_iso_date(payload.get("published_date"))
            record.modified_date = _parse_iso_date(payload.get("last_modified_date"))
            record.source = "jsonl_import"
            record.is_template = False
            updated += 1
        else:
            record = models.VulnCatalog(
                cve_id=cve_id,
                name=name,
                description=description,
                severity=severity,
                base_score=base_score,
                cvss_vector=payload.get("cvssv3"),
                cwe_id=payload.get("cwe_id"),
                cwe_name=payload.get("cwe_name"),
                cpe=cpe,
                references=references,
                recommendation=recommendation,
                exploit_available=bool(payload.get("exploit")),
                published_date=_parse_iso_date(payload.get("published_date")),
                modified_date=_parse_iso_date(payload.get("last_modified_date")),
                source="jsonl_import",
                is_template=False,
            )
            db.add(record)
            imported += 1

        pending += 1
        if pending >= batch_size:
            try:
                db.commit()
            except Exception as exc:
                db.rollback()
                errors.append(f"Error en batch: {exc}")
            pending = 0

    if pending:
        try:
            db.commit()
        except Exception as exc:
            db.rollback()
            errors.append(f"Error en batch final: {exc}")

    return schemas.VulnCatalogImportResult(
        imported=imported,
        updated=updated,
        skipped=skipped,
        errors=errors,
    )


@app.get("/vulndb/{entry_id}", response_model=schemas.VulnCatalogOut)
def get_vulndb_entry(
    entry_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.VulnCatalogOut:
    require_user(principal, db)
    entry = db.get(models.VulnCatalog, entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Entrada no encontrada")
    return schemas.VulnCatalogOut.model_validate(entry)

@app.get("/templates", response_model=list[schemas.FindingTemplateOut])
def list_finding_templates(
    org_id: Optional[int] = Query(default=None),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.FindingTemplateOut]:
    user = require_user(principal, db)
    if org_id is None:
        raise HTTPException(status_code=400, detail="org_id es obligatorio")
    if not crud.user_in_org(user, org_id):
        raise HTTPException(status_code=403, detail="Acceso denegado")
    templates = crud.list_finding_templates(db, org_id)
    return [schemas.FindingTemplateOut.model_validate(item) for item in templates]


@app.post("/templates", response_model=schemas.FindingTemplateOut)
def create_finding_template(
    payload: schemas.FindingTemplateCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.FindingTemplateOut:
    user = require_user(principal, db)
    role = crud.get_membership_role(db, user.id, payload.org_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    template = crud.create_finding_template(
        db,
        organization_id=payload.org_id,
        created_by_user_id=user.id,
        title=payload.title,
        severity=payload.severity,
        cwe=payload.cwe or "",
        owasp=payload.owasp or "",
        description=payload.description or "",
    )
    return schemas.FindingTemplateOut.model_validate(template)


@app.patch("/findings/{finding_id}", response_model=schemas.FindingOut)
def update_finding(
    finding_id: int,
    payload: schemas.FindingUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.FindingOut:
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    if payload.status is not None:
        finding.status = payload.status
    if payload.severity is not None:
        finding.severity = payload.severity
    if payload.assignee_user_id is not None:
        assignee = db.get(models.User, payload.assignee_user_id)
        if not assignee:
            raise HTTPException(status_code=404, detail="Usuario asignado no encontrado")
        project = db.get(models.Project, asset.project_id)
        if not project:
            raise HTTPException(status_code=404, detail="Proyecto no encontrado")
        if not crud.user_in_org(assignee, project.organization_id):
            raise HTTPException(status_code=400, detail="El usuario no pertenece a la organización")
        finding.assignee_user_id = payload.assignee_user_id

    raw_payload = finding.raw if isinstance(finding.raw, dict) else {}
    source_payload = raw_payload.get("source") if isinstance(raw_payload.get("source"), dict) else {}
    source_tool = str(source_payload.get("tool") or "manual")
    finding.raw = attack.enrich_finding_raw(
        raw=raw_payload,
        title=finding.title,
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cwe=finding.cwe,
        description=finding.description,
        references=finding.references or "",
        asset_criticality=asset.criticality,
        source_tool=source_tool,
    )

    finding.updated_at = datetime.utcnow()
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return schemas.FindingOut.model_validate(finding)


@app.delete("/findings/{finding_id}", response_model=schemas.FindingOut)
def delete_finding(
    finding_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.FindingOut:
    user = require_user(principal, db)
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    project = db.get(models.Project, asset.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")
    role = crud.get_membership_role(db, user.id, project.organization_id)
    if role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")
    deleted = crud.delete_finding(db, finding)
    return schemas.FindingOut.model_validate(deleted)


@app.post("/findings/bulk-delete", response_model=schemas.BulkDeleteResult)
def bulk_delete_findings(
    payload: schemas.BulkDeleteRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.BulkDeleteResult:
    user, project = _require_project_context(payload.project_id, principal, db)
    role = crud.get_membership_role(db, user.id, project.organization_id)
    if "superadmin" not in principal.roles and role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")

    requested_ids = list(dict.fromkeys(payload.ids))
    if not requested_ids:
        return schemas.BulkDeleteResult(deleted_ids=[], failed=[])

    rows = db.execute(
        select(models.Finding.id)
        .join(models.Asset, models.Asset.id == models.Finding.asset_id)
        .where(models.Finding.id.in_(requested_ids))
        .where(models.Asset.project_id == project.id)
    ).all()
    valid_ids = {row[0] for row in rows}
    failed = [
        schemas.BulkDeleteFailure(id=finding_id, detail="No encontrado en este proyecto")
        for finding_id in requested_ids
        if finding_id not in valid_ids
    ]

    if valid_ids:
        db.query(models.Finding).filter(models.Finding.id.in_(valid_ids)).delete(synchronize_session=False)
        db.commit()

    return schemas.BulkDeleteResult(deleted_ids=sorted(valid_ids), failed=failed)


@app.get("/findings/{finding_id}/comments", response_model=list[schemas.FindingCommentOut])
def list_finding_comments(
    finding_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.FindingCommentOut]:
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    comments = crud.list_finding_comments(db, finding_id)
    return [schemas.FindingCommentOut.model_validate(item) for item in comments]


@app.post("/findings/{finding_id}/comments", response_model=schemas.FindingCommentOut)
def create_finding_comment(
    finding_id: int,
    payload: schemas.FindingCommentCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.FindingCommentOut:
    user = require_user(principal, db)
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    if not payload.message.strip():
        raise HTTPException(status_code=400, detail="El comentario no puede estar vacío")
    comment = crud.create_finding_comment(
        db,
        finding_id=finding_id,
        user_id=user.id,
        message=payload.message.strip(),
    )
    return schemas.FindingCommentOut.model_validate(comment)


@app.get("/findings/{finding_id}/ai-remediations", response_model=list[schemas.AIRemediationOut])
def list_ai_remediations_for_finding(
    finding_id: int,
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.AIRemediationOut]:
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    stmt = (
        select(models.AIRemediationRecommendation)
        .where(models.AIRemediationRecommendation.finding_id == finding_id)
        .order_by(models.AIRemediationRecommendation.id.desc())
    )
    rows = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    return [schemas.AIRemediationOut.model_validate(item) for item in rows]


@app.post("/findings/{finding_id}/ai-remediations/generate", response_model=schemas.AIRemediationOut)
def generate_ai_remediation_for_finding(
    finding_id: int,
    payload: schemas.AIRemediationGenerateRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationOut:
    user = require_user(principal, db)
    finding = db.get(models.Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    project = db.get(models.Project, asset.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")

    provider_override = payload.provider if payload.provider is not None else _ai_provider_normalized(project)
    model_override = payload.model if payload.model is not None else (project.ai_remediation_model or None)
    try:
        api_key_override = tenable.decrypt_value(project.ai_remediation_api_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    vuln_entry = _find_vulndb_context_for_finding(db, finding)
    recommendation_payload = ai_remediation.build_recommendation_payload(
        finding=finding,
        asset=asset,
        vuln_entry=vuln_entry,
        operator_notes=payload.notes,
        provider_override=provider_override,
        model_override=model_override,
        api_key_override=api_key_override,
    )

    latest_recommendation = _latest_ai_recommendation_for_finding(db, finding.id)
    version_number = (latest_recommendation.version_number + 1) if latest_recommendation else 1

    recommendation = models.AIRemediationRecommendation(
        finding_id=finding.id,
        parent_recommendation_id=latest_recommendation.id if latest_recommendation else None,
        version_number=version_number,
        created_by_user_id=user.id,
        status="proposed",
        summary=recommendation_payload["summary"],
        immediate_actions=recommendation_payload["immediate_actions"],
        patch_actions=recommendation_payload["patch_actions"],
        temporary_mitigations=recommendation_payload["temporary_mitigations"],
        validation_steps=recommendation_payload["validation_steps"],
        confidence=recommendation_payload["confidence"],
        evidence_sources=recommendation_payload["evidence_sources"],
        generation_method=recommendation_payload["generation_method"],
        llm_model=recommendation_payload["llm_model"],
        prompt_version=recommendation_payload["prompt_version"],
    )
    db.add(recommendation)
    db.commit()
    db.refresh(recommendation)
    return schemas.AIRemediationOut.model_validate(recommendation)


@app.post("/ai-remediations/{recommendation_id}/regenerate", response_model=schemas.AIRemediationOut)
def regenerate_ai_remediation(
    recommendation_id: int,
    payload: schemas.AIRemediationGenerateRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationOut:
    user = require_user(principal, db)
    base_recommendation = db.get(models.AIRemediationRecommendation, recommendation_id)
    if not base_recommendation:
        raise HTTPException(status_code=404, detail="Recomendacion no encontrada")

    finding = db.get(models.Finding, base_recommendation.finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    project = db.get(models.Project, asset.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")

    latest_recommendation = _latest_ai_recommendation_for_finding(db, finding.id)
    next_version = (latest_recommendation.version_number + 1) if latest_recommendation else 1
    vuln_entry = _find_vulndb_context_for_finding(db, finding)
    provider_override = payload.provider if payload.provider is not None else _ai_provider_normalized(project)
    model_override = payload.model if payload.model is not None else (project.ai_remediation_model or None)
    try:
        api_key_override = tenable.decrypt_value(project.ai_remediation_api_key_encrypted)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    recommendation_payload = ai_remediation.build_recommendation_payload(
        finding=finding,
        asset=asset,
        vuln_entry=vuln_entry,
        operator_notes=payload.notes,
        provider_override=provider_override,
        model_override=model_override,
        api_key_override=api_key_override,
    )

    regenerated = models.AIRemediationRecommendation(
        finding_id=finding.id,
        parent_recommendation_id=base_recommendation.id,
        version_number=next_version,
        created_by_user_id=user.id,
        status="proposed",
        summary=recommendation_payload["summary"],
        immediate_actions=recommendation_payload["immediate_actions"],
        patch_actions=recommendation_payload["patch_actions"],
        temporary_mitigations=recommendation_payload["temporary_mitigations"],
        validation_steps=recommendation_payload["validation_steps"],
        confidence=recommendation_payload["confidence"],
        evidence_sources=recommendation_payload["evidence_sources"],
        generation_method=recommendation_payload["generation_method"],
        llm_model=recommendation_payload["llm_model"],
        prompt_version=recommendation_payload["prompt_version"],
    )
    db.add(regenerated)
    db.commit()
    db.refresh(regenerated)
    return schemas.AIRemediationOut.model_validate(regenerated)


@app.patch("/ai-remediations/{recommendation_id}/review", response_model=schemas.AIRemediationOut)
def review_ai_remediation(
    recommendation_id: int,
    payload: schemas.AIRemediationReviewRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AIRemediationOut:
    user = require_user(principal, db)
    recommendation = db.get(models.AIRemediationRecommendation, recommendation_id)
    if not recommendation:
        raise HTTPException(status_code=404, detail="Recomendacion no encontrada")

    finding = db.get(models.Finding, recommendation.finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    asset = db.get(models.Asset, finding.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)

    project = db.get(models.Project, asset.project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Proyecto no encontrado")
    role = crud.get_membership_role(db, user.id, project.organization_id)
    if "superadmin" not in principal.roles and role not in {"admin", "owner"}:
        raise HTTPException(status_code=403, detail="Se requiere rol de administrador")

    recommendation.status = payload.status
    recommendation.review_note = payload.review_note.strip() if payload.review_note else None
    recommendation.reviewed_by_user_id = user.id
    recommendation.reviewed_at = datetime.utcnow()
    recommendation.updated_at = datetime.utcnow()
    db.add(recommendation)
    db.commit()
    db.refresh(recommendation)
    return schemas.AIRemediationOut.model_validate(recommendation)


@app.get("/assets", response_model=schemas.PaginatedResponse)
def list_assets(
    project_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    project_id = _require_project_id(project_id)
    stmt = select(models.Asset)
    ensure_project_access(principal, project_id)
    stmt = stmt.where(models.Asset.project_id == project_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    results = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    items = [schemas.AssetOut.model_validate(item) for item in results]
    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/software", response_model=schemas.PaginatedResponse)
def list_software(
    project_id: Optional[int] = Query(default=None),
    vendor: Optional[str] = Query(default=None),
    product_type: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    project_id = _require_project_id(project_id)
    ensure_project_access(principal, project_id)
    stmt = select(models.AssetSoftware, models.Asset).join(
        models.Asset, models.Asset.id == models.AssetSoftware.asset_id
    ).where(models.Asset.project_id == project_id)
    if vendor:
        stmt = stmt.where(models.AssetSoftware.vendor == vendor)
    if product_type:
        stmt = stmt.where(models.AssetSoftware.product_type == product_type)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(models.AssetSoftware.product.asc()).offset(offset).limit(limit)).all()
    items = []
    for software, asset in rows:
        item = schemas.AssetSoftwareOut.model_validate(software)
        item.asset_name = asset.name or ""
        item.asset_uri = asset.uri or ""
        items.append(item)
    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/agents", response_model=schemas.PaginatedResponse)
def list_tenable_agents(
    project_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    project_id = _require_project_id(project_id)
    ensure_project_access(principal, project_id)
    stmt = select(models.TenableAgent).where(models.TenableAgent.project_id == project_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(models.TenableAgent.name.asc()).offset(offset).limit(limit)).scalars().all()
    asset_ids = [agent.asset_id for agent in rows if agent.asset_id]
    assets_by_id = {}
    if asset_ids:
        assets_by_id = {
            asset.id: asset
            for asset in db.execute(select(models.Asset).where(models.Asset.id.in_(asset_ids))).scalars().all()
        }
    items = []
    for agent in rows:
        item = schemas.TenableAgentOut.model_validate(agent)
        linked_asset = assets_by_id.get(agent.asset_id) if agent.asset_id else None
        if linked_asset:
            item.asset_name = linked_asset.name or ""
            item.asset_uri = linked_asset.uri or ""
        items.append(item)
    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.post("/assets", response_model=schemas.AssetOut)
def create_asset(
    payload: schemas.AssetCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AssetOut:
    ensure_project_access(principal, payload.project_id)
    asset_uri = _normalize_asset_uri(payload.uri)
    asset = crud.create_asset(
        db,
        project_id=payload.project_id,
        name=payload.name,
        uri=asset_uri,
        asset_type=payload.type,
        owner_email=payload.owner_email,
        environment=payload.environment,
        criticality=payload.criticality,
        tags=payload.tags,
    )
    return schemas.AssetOut.model_validate(asset)


@app.patch("/assets/{asset_id}", response_model=schemas.AssetOut)
def update_asset(
    asset_id: int,
    payload: schemas.AssetUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AssetOut:
    asset = db.get(models.Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    asset_uri = _normalize_asset_uri(payload.uri) if payload.uri else None
    updated = crud.update_asset(
        db,
        asset,
        name=payload.name,
        uri=asset_uri,
        asset_type=payload.type,
        owner_email=payload.owner_email,
        environment=payload.environment,
        criticality=payload.criticality,
        tags=payload.tags,
    )
    return schemas.AssetOut.model_validate(updated)


@app.delete("/assets/{asset_id}", response_model=schemas.AssetOut)
def delete_asset(
    asset_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.AssetOut:
    asset = db.get(models.Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    ensure_project_access(principal, asset.project_id)
    has_findings = db.execute(
        select(models.Finding.id).where(models.Finding.asset_id == asset_id).limit(1)
    ).scalar_one_or_none()
    if has_findings:
        raise HTTPException(
            status_code=400,
            detail="No se puede eliminar un activo con hallazgos asociados",
        )
    deleted = crud.delete_asset(db, asset)
    return schemas.AssetOut.model_validate(deleted)


@app.post("/assets/bulk-delete", response_model=schemas.BulkDeleteResult)
def bulk_delete_assets(
    payload: schemas.BulkDeleteRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.BulkDeleteResult:
    _, project = _require_project_context(payload.project_id, principal, db)

    requested_ids = list(dict.fromkeys(payload.ids))
    if not requested_ids:
        return schemas.BulkDeleteResult(deleted_ids=[], failed=[])

    candidate_assets = db.execute(
        select(models.Asset.id)
        .where(models.Asset.id.in_(requested_ids))
        .where(models.Asset.project_id == project.id)
    ).all()
    candidate_ids = {row[0] for row in candidate_assets}
    failed = [
        schemas.BulkDeleteFailure(id=asset_id, detail="No encontrado en este proyecto")
        for asset_id in requested_ids
        if asset_id not in candidate_ids
    ]

    blocked_ids = set()
    if candidate_ids:
        blocked_rows = db.execute(
            select(models.Finding.asset_id.distinct()).where(models.Finding.asset_id.in_(candidate_ids))
        ).all()
        blocked_ids = {row[0] for row in blocked_rows}
        failed.extend(
            schemas.BulkDeleteFailure(id=asset_id, detail="Tiene hallazgos asociados")
            for asset_id in candidate_ids
            if asset_id in blocked_ids
        )

    deletable_ids = candidate_ids - blocked_ids
    if deletable_ids:
        db.query(models.Asset).filter(models.Asset.id.in_(deletable_ids)).delete(synchronize_session=False)
        db.commit()

    return schemas.BulkDeleteResult(deleted_ids=sorted(deletable_ids), failed=failed)


def _extract_ping_target(asset: models.Asset) -> str:
    uri = (asset.uri or "").strip()
    if not uri or UUID_LIKE_PATTERN.match(uri):
        raise HTTPException(
            status_code=400,
            detail="Este activo no tiene una IP/hostname real conocida, no se puede hacer ping",
        )
    if "://" in uri:
        hostname = urlsplit(uri).hostname
        if not hostname:
            raise HTTPException(status_code=400, detail="No se pudo extraer un host desde la URL del activo")
        return hostname
    return uri


@app.post("/projects/{project_id}/console/ping", response_model=schemas.ConsolePingJobOut)
def start_console_ping(
    project_id: int,
    payload: schemas.ConsolePingRequest,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ConsolePingJobOut:
    user, project = _require_project_context(project_id, principal, db)
    asset = db.get(models.Asset, payload.asset_id)
    if not asset or asset.project_id != project.id:
        raise HTTPException(status_code=404, detail="Activo no encontrado en este proyecto")
    target = _extract_ping_target(asset)

    job_id = secrets.token_urlsafe(16)
    redis_client.setex(f"ping_job:{job_id}", 300, json.dumps({"status": "queued"}))
    redis_client.rpush(
        "ping_queue",
        json.dumps({"job_id": job_id, "target": target, "asset_id": asset.id, "project_id": project.id}),
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Ping desde consola",
        ip=ip,
        details={"asset_id": asset.id, "target": target},
    )
    return schemas.ConsolePingJobOut(job_id=job_id, target=target, asset_id=asset.id, status="queued")


@app.get("/projects/{project_id}/console/ping/{job_id}", response_model=schemas.ConsolePingResultOut)
def get_console_ping_result(
    project_id: int,
    job_id: str,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ConsolePingResultOut:
    _require_project_context(project_id, principal, db)
    raw = redis_client.get(f"ping_job:{job_id}")
    if raw is None:
        raise HTTPException(status_code=404, detail="El resultado del ping ya no está disponible")
    data = json.loads(raw)
    return schemas.ConsolePingResultOut(
        status=data.get("status", "queued"),
        success=data.get("success"),
        packet_loss=data.get("packet_loss"),
        latency_ms=data.get("latency_ms"),
        output=data.get("output"),
    )


def _build_remote_access_response(project: models.Project) -> schemas.RemoteAccessIntegrationOut:
    ssh_username = ""
    try:
        ssh_username = tenable.decrypt_value(project.remote_ssh_username_encrypted)
    except ValueError:
        ssh_username = ""
    winrm_username = ""
    try:
        winrm_username = tenable.decrypt_value(project.remote_winrm_username_encrypted)
    except ValueError:
        winrm_username = ""
    return schemas.RemoteAccessIntegrationOut(
        project_id=project.id,
        enabled=project.remote_access_enabled,
        ssh_username=ssh_username,
        has_ssh_password=bool(project.remote_ssh_password_encrypted),
        has_ssh_private_key=bool(project.remote_ssh_private_key_encrypted),
        winrm_username=winrm_username,
        has_winrm_password=bool(project.remote_winrm_password_encrypted),
        has_agent_linking_key=bool(project.remote_agent_linking_key_encrypted),
        installer_url_linux=project.remote_agent_installer_url_linux or "",
        installer_url_windows=project.remote_agent_installer_url_windows or "",
        updated_at=project.remote_access_updated_at,
    )


@app.get("/projects/{project_id}/integrations/remote-access", response_model=schemas.RemoteAccessIntegrationOut)
def get_remote_access_integration(
    project_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.RemoteAccessIntegrationOut:
    _, project = _require_project_context(project_id, principal, db)
    return _build_remote_access_response(project)


@app.put("/projects/{project_id}/integrations/remote-access", response_model=schemas.RemoteAccessIntegrationOut)
def update_remote_access_integration(
    project_id: int,
    payload: schemas.RemoteAccessIntegrationUpdate,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.RemoteAccessIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)

    if payload.enabled is not None:
        project.remote_access_enabled = payload.enabled
    if payload.ssh_username is not None:
        project.remote_ssh_username_encrypted = tenable.encrypt_value(payload.ssh_username)
    if payload.ssh_password:
        project.remote_ssh_password_encrypted = tenable.encrypt_value(payload.ssh_password)
    if payload.ssh_private_key:
        project.remote_ssh_private_key_encrypted = tenable.encrypt_value(payload.ssh_private_key)
    if payload.winrm_username is not None:
        project.remote_winrm_username_encrypted = tenable.encrypt_value(payload.winrm_username)
    if payload.winrm_password:
        project.remote_winrm_password_encrypted = tenable.encrypt_value(payload.winrm_password)
    if payload.agent_linking_key:
        project.remote_agent_linking_key_encrypted = tenable.encrypt_value(payload.agent_linking_key)
    if payload.installer_url_linux is not None:
        project.remote_agent_installer_url_linux = payload.installer_url_linux.strip() or None
    if payload.installer_url_windows is not None:
        project.remote_agent_installer_url_windows = payload.installer_url_windows.strip() or None

    project.remote_access_updated_at = datetime.utcnow()
    db.add(project)
    db.commit()
    db.refresh(project)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Actualizó credenciales de acceso remoto", ip=ip)
    return _build_remote_access_response(project)


@app.delete("/projects/{project_id}/integrations/remote-access", response_model=schemas.RemoteAccessIntegrationOut)
def delete_remote_access_integration(
    project_id: int,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.RemoteAccessIntegrationOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    project.remote_access_enabled = False
    project.remote_ssh_username_encrypted = None
    project.remote_ssh_password_encrypted = None
    project.remote_ssh_private_key_encrypted = None
    project.remote_winrm_username_encrypted = None
    project.remote_winrm_password_encrypted = None
    project.remote_agent_linking_key_encrypted = None
    project.remote_agent_installer_url_linux = None
    project.remote_agent_installer_url_windows = None
    project.remote_access_updated_at = datetime.utcnow()
    db.add(project)
    db.commit()
    db.refresh(project)
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(db, user_id=user.id, action="Eliminó credenciales de acceso remoto", ip=ip)
    return _build_remote_access_response(project)


def _require_remote_credentials(project: models.Project, protocol: str) -> dict[str, Optional[str]]:
    if not project.remote_access_enabled:
        raise HTTPException(status_code=400, detail="El acceso remoto no está habilitado para este proyecto")
    if protocol == "ssh":
        username = tenable.decrypt_value(project.remote_ssh_username_encrypted)
        password = tenable.decrypt_value(project.remote_ssh_password_encrypted) if project.remote_ssh_password_encrypted else None
        private_key = tenable.decrypt_value(project.remote_ssh_private_key_encrypted) if project.remote_ssh_private_key_encrypted else None
        if not username or not (password or private_key):
            raise HTTPException(status_code=400, detail="Faltan credenciales SSH configuradas para este proyecto")
        return {"protocol": "ssh", "username": username, "password": password, "private_key": private_key}
    if protocol == "winrm":
        username = tenable.decrypt_value(project.remote_winrm_username_encrypted)
        password = tenable.decrypt_value(project.remote_winrm_password_encrypted) if project.remote_winrm_password_encrypted else None
        if not username or not password:
            raise HTTPException(status_code=400, detail="Faltan credenciales WinRM configuradas para este proyecto")
        return {"protocol": "winrm", "username": username, "password": password}
    raise HTTPException(status_code=400, detail="Protocolo no soportado, use 'ssh' o 'winrm'")


def _queue_console_job(queue_name: str, payload: dict) -> str:
    job_id = secrets.token_urlsafe(16)
    redis_client.setex(f"console_job:{job_id}", 300, json.dumps({"status": "queued"}))
    redis_client.rpush(queue_name, json.dumps({**payload, "job_id": job_id}))
    return job_id


@app.post("/projects/{project_id}/console/agent-status", response_model=schemas.ConsoleJobOut)
def start_agent_status_check(
    project_id: int,
    payload: schemas.RemoteExecRequest,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ConsoleJobOut:
    user, project = _require_project_context(project_id, principal, db)
    asset = db.get(models.Asset, payload.asset_id)
    if not asset or asset.project_id != project.id:
        raise HTTPException(status_code=404, detail="Activo no encontrado en este proyecto")
    target = _extract_ping_target(asset)
    credentials = _require_remote_credentials(project, payload.protocol)

    job_id = _queue_console_job(
        "agent_status_queue",
        {"target": target, "asset_id": asset.id, "project_id": project.id, **credentials},
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Consultó estado del agente vía consola",
        ip=ip,
        details={"asset_id": asset.id, "target": target, "protocol": payload.protocol},
    )
    return schemas.ConsoleJobOut(job_id=job_id, target=target, asset_id=asset.id, status="queued")


@app.post("/projects/{project_id}/console/agent-install", response_model=schemas.ConsoleJobOut)
def start_agent_install(
    project_id: int,
    payload: schemas.RemoteExecRequest,
    request: Request,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ConsoleJobOut:
    user, project = _require_project_context(project_id, principal, db, require_admin=True)
    asset = db.get(models.Asset, payload.asset_id)
    if not asset or asset.project_id != project.id:
        raise HTTPException(status_code=404, detail="Activo no encontrado en este proyecto")
    target = _extract_ping_target(asset)
    credentials = _require_remote_credentials(project, payload.protocol)

    linking_key = tenable.decrypt_value(project.remote_agent_linking_key_encrypted) if project.remote_agent_linking_key_encrypted else None
    if not linking_key:
        raise HTTPException(status_code=400, detail="No hay linking key de Tenable configurada para este proyecto")
    installer_url = (
        project.remote_agent_installer_url_windows if payload.protocol == "winrm" else project.remote_agent_installer_url_linux
    )
    if not installer_url:
        raise HTTPException(
            status_code=400,
            detail=f"No hay URL de instalador configurada para {'Windows' if payload.protocol == 'winrm' else 'Linux'}",
        )

    job_id = _queue_console_job(
        "agent_install_queue",
        {
            "target": target,
            "asset_id": asset.id,
            "project_id": project.id,
            "installer_url": installer_url,
            "linking_key": linking_key,
            **credentials,
        },
    )
    ip = request.client.host if request and request.client else "unknown"
    crud.create_user_activity(
        db,
        user_id=user.id,
        action="Inició instalación remota del agente vía consola",
        ip=ip,
        details={"asset_id": asset.id, "target": target, "protocol": payload.protocol},
    )
    return schemas.ConsoleJobOut(job_id=job_id, target=target, asset_id=asset.id, status="queued")


@app.get("/projects/{project_id}/console/job/{job_id}", response_model=schemas.ConsoleJobResultOut)
def get_console_job_result(
    project_id: int,
    job_id: str,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ConsoleJobResultOut:
    _require_project_context(project_id, principal, db)
    raw = redis_client.get(f"console_job:{job_id}")
    if raw is None:
        raise HTTPException(status_code=404, detail="El resultado ya no está disponible")
    data = json.loads(raw)
    return schemas.ConsoleJobResultOut(
        status=data.get("status", "queued"),
        success=data.get("success"),
        output=data.get("output"),
    )


@app.post("/scans/run", response_model=schemas.ScanOut)
def run_scan(
    payload: schemas.ScanRequest,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ScanOut:
    project_id = payload.args.get("project_id")
    if not project_id:
        raise HTTPException(status_code=400, detail="project_id es obligatorio en args")
    project_id = int(project_id)
    ensure_project_access(principal, project_id)
    _validate_scan_args(payload.args)
    payload.args["project_id"] = project_id
    scan = crud.create_scan(db, payload.tool, payload.args)
    redis_client.rpush("scan_queue", scan.id)
    return schemas.ScanOut.model_validate(scan)


@app.get("/scans/next", response_model=Optional[schemas.ScanOut])
def get_next_scan(
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> Optional[schemas.ScanOut]:
    if not principal.project_ids:
        raise HTTPException(status_code=403, detail="API key sin proyectos asignados")
    scan = (
        db.query(models.Scan)
        .filter(
            models.Scan.status == "queued",
            models.Scan.project_id.in_(list(principal.project_ids)),
        )
        .order_by(models.Scan.id.asc())
        .first()
    )
    if not scan:
        return None
    return schemas.ScanOut.model_validate(scan)


@app.patch("/scans/{scan_id}", response_model=schemas.ScanOut)
def update_scan(
    scan_id: int,
    payload: schemas.ScanUpdate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ScanOut:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    finished_at = payload.finished_at or (datetime.utcnow() if payload.status == "finished" else None)
    updated = crud.update_scan(
        db,
        scan,
        status=payload.status,
        metadata=payload.metadata,
        finished_at=finished_at,
    )
    return schemas.ScanOut.model_validate(updated)


@app.post("/scans/{scan_id}/cancel", response_model=schemas.ScanOut)
def cancel_scan(
    scan_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ScanOut:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    if scan.status not in {"queued", "running"}:
        raise HTTPException(status_code=400, detail="Solo se puede cancelar un escaneo en cola o en ejecución")
    if scan.status == "queued":
        try:
            redis_client.lrem("scan_queue", 0, scan.id)
        except redis.RedisError:
            pass
    metadata = dict(scan.scan_metadata or {})
    metadata["canceled"] = True
    updated = crud.update_scan(
        db,
        scan,
        status="failed",
        metadata=metadata,
        finished_at=datetime.utcnow(),
    )
    crud.create_scan_log(db, scan.id, "Escaneo cancelado por el usuario.")
    return schemas.ScanOut.model_validate(updated)


@app.post("/scans/{scan_id}/logs", response_model=schemas.ScanLogOut)
def add_scan_log(
    scan_id: int,
    payload: schemas.ScanLogCreate,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ScanLogOut:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    log = crud.create_scan_log(db, scan_id, payload.message)
    return schemas.ScanLogOut.model_validate(log)


@app.get("/scans/{scan_id}/logs", response_model=list[schemas.ScanLogOut])
def list_scan_logs(
    scan_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> list[schemas.ScanLogOut]:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    logs = crud.list_scan_logs(db, scan_id)
    return [schemas.ScanLogOut.model_validate(log) for log in logs]


@app.get("/scans", response_model=schemas.PaginatedResponse)
def list_scans(
    project_id: Optional[int] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.PaginatedResponse:
    project_id = _require_project_id(project_id)
    stmt = select(models.Scan)
    ensure_project_access(principal, project_id)
    stmt = stmt.where(models.Scan.project_id == project_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    results = db.execute(stmt.offset(offset).limit(limit)).scalars().all()
    items = [schemas.ScanOut.model_validate(item) for item in results]
    return schemas.PaginatedResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + limit) < total,
    )


@app.get("/scans/{scan_id}", response_model=schemas.ScanOut)
def get_scan(
    scan_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> schemas.ScanOut:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    return schemas.ScanOut.model_validate(scan)


@app.delete("/scans/{scan_id}")
def delete_scan(
    scan_id: int,
    principal: Principal = Depends(resolve_principal),
    db: Session = Depends(get_db),
) -> dict:
    scan = db.get(models.Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    ensure_project_access(principal, scan.project_id)
    crud.delete_scan(db, scan)
    return {"status": "ok"}
