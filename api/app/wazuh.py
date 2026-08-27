import base64
import hashlib
import json
import os
import ssl
from urllib import error, parse, request

from cryptography.fernet import Fernet, InvalidToken


DEFAULT_WAZUH_API_BASE_URL = "https://localhost:55000"


def normalize_api_base_url(value: str | None) -> str:
    candidate = (value or DEFAULT_WAZUH_API_BASE_URL).strip()
    if not candidate:
        candidate = DEFAULT_WAZUH_API_BASE_URL
    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parts = parse.urlsplit(candidate)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("La URL base de Wazuh debe usar http o https")
    if not parts.hostname:
        raise ValueError("La URL base de Wazuh es inválida")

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
        raise ValueError("No se pudo descifrar la credencial almacenada de Wazuh") from exc


def mask_value(value: str | None) -> str | None:
    if not value:
        return None
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * max(4, len(value) - 8)}{value[-4:]}"


def test_api_connection(
    *,
    base_url: str,
    username: str,
    password: str,
    verify_tls: bool = True,
    timeout: int = 15,
) -> str:
    normalized_base_url = normalize_api_base_url(base_url)
    token = _authenticate(
        base_url=normalized_base_url,
        username=username,
        password=password,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    manager_name = _load_manager_name(
        base_url=normalized_base_url,
        token=token,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    if manager_name:
        return f"Conexión exitosa con Wazuh API. Manager detectado: {manager_name}."
    return "Conexión exitosa con Wazuh API."


def _authenticate(*, base_url: str, username: str, password: str, verify_tls: bool, timeout: int) -> str:
    basic_auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
    req = request.Request(
        f"{base_url}/security/user/authenticate?raw=true",
        headers={
            "Accept": "application/json",
            "Authorization": f"Basic {basic_auth}",
            "User-Agent": "CYWEX-Wazuh/1.0",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout, context=_ssl_context(verify_tls)) as response:
            raw_body = response.read().decode("utf-8", errors="ignore").strip()
    except error.HTTPError as exc:
        detail = _extract_http_error_detail(exc)
        raise ValueError(f"Wazuh respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Wazuh: {exc.reason}") from exc

    token = _extract_token(raw_body)
    if not token:
        raise ValueError("Wazuh no devolvió un token válido")
    return token


def _load_manager_name(*, base_url: str, token: str, verify_tls: bool, timeout: int) -> str:
    req = request.Request(
        f"{base_url}/manager/info",
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "CYWEX-Wazuh/1.0",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout, context=_ssl_context(verify_tls)) as response:
            payload = _read_json_payload(response.read())
    except error.HTTPError as exc:
        detail = _extract_http_error_detail(exc)
        raise ValueError(f"Wazuh respondió {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise ValueError(f"No se pudo conectar con Wazuh: {exc.reason}") from exc

    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict):
        affected_items = data.get("affected_items")
        if isinstance(affected_items, list) and affected_items:
            first_item = affected_items[0]
            if isinstance(first_item, dict):
                name = first_item.get("name") or first_item.get("hostname") or first_item.get("manager")
                if isinstance(name, str):
                    return name.strip()
        for key in ("name", "hostname", "manager"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _extract_token(raw_body: str) -> str:
    body = raw_body.strip()
    if not body:
        return ""
    if body.startswith("{"):
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return ""
        if isinstance(payload, dict):
            token = payload.get("token")
            if isinstance(token, str) and token.strip():
                return token.strip()
            data = payload.get("data")
            if isinstance(data, dict):
                nested = data.get("token")
                if isinstance(nested, str) and nested.strip():
                    return nested.strip()
                affected_items = data.get("affected_items")
                if isinstance(affected_items, list) and affected_items:
                    first_item = affected_items[0]
                    if isinstance(first_item, str) and first_item.strip():
                        return first_item.strip()
        return ""
    return body.strip('"')


def _extract_http_error_detail(exc: error.HTTPError) -> str:
    raw_body = exc.read().decode("utf-8", errors="ignore").strip()
    if raw_body:
        if raw_body.startswith("{"):
            try:
                payload = json.loads(raw_body)
            except json.JSONDecodeError:
                return raw_body[:300]
            if isinstance(payload, dict):
                for key in ("error", "message", "detail", "title"):
                    value = payload.get(key)
                    if isinstance(value, str) and value.strip():
                        return value.strip()
                data = payload.get("data")
                if isinstance(data, dict):
                    message = data.get("message")
                    if isinstance(message, str) and message.strip():
                        return message.strip()
        return raw_body[:300]
    return str(exc.reason or "Error desconocido")


def _read_json_payload(raw_body: bytes) -> dict:
    if not raw_body:
        return {}
    text = raw_body.decode("utf-8", errors="ignore").strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("La respuesta de Wazuh no es JSON válido") from exc
    if not isinstance(payload, dict):
        raise ValueError("La respuesta de Wazuh no tiene el formato esperado")
    return payload


def _ssl_context(verify_tls: bool):
    if verify_tls:
        return ssl.create_default_context()
    return ssl._create_unverified_context()


def _get_fernet() -> Fernet:
    jwt_secret = os.environ.get("JWT_SECRET", "").strip()
    if not jwt_secret:
        raise RuntimeError("JWT_SECRET es obligatorio para proteger credenciales de Wazuh")
    key = base64.urlsafe_b64encode(hashlib.sha256(jwt_secret.encode("utf-8")).digest())
    return Fernet(key)
