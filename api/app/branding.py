import base64
import binascii
import re
from urllib.parse import urlsplit, urlunsplit


DEFAULT_DESCRIPTION = "CYWEX Gestion de Vulnerabilidades"
DEFAULT_ACCENT_COLOR = "#06b6d4"

IMAGE_DATA_URL_RE = re.compile(r"^data:(?P<mime>[\w.+/-]+);base64,(?P<data>[A-Za-z0-9+/=\s]+)$")
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

LOGO_MIME_TYPES = {
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/svg+xml",
}

FAVICON_MIME_TYPES = {
    "image/png",
    "image/jpeg",
    "image/svg+xml",
    "image/x-icon",
    "image/vnd.microsoft.icon",
}


def normalize_text(value: str | None, *, max_length: int, field_name: str) -> str:
    normalized = (value or "").strip()
    if len(normalized) > max_length:
        raise ValueError(f"{field_name} excede el máximo permitido de {max_length} caracteres")
    return normalized


def normalize_color(value: str | None) -> str:
    normalized = (value or "").strip()
    if not normalized:
        return ""
    if not HEX_COLOR_RE.fullmatch(normalized):
        raise ValueError("El color de acento debe estar en formato hexadecimal #RRGGBB")
    return normalized.lower()


def normalize_email(value: str | None) -> str:
    normalized = (value or "").strip()
    if not normalized:
        return ""
    if not EMAIL_RE.fullmatch(normalized):
        raise ValueError("El correo de soporte no es válido")
    return normalized.lower()


def normalize_website_url(value: str | None) -> str:
    normalized = (value or "").strip()
    if not normalized:
        return ""
    if "://" not in normalized:
        normalized = f"https://{normalized}"
    parts = urlsplit(normalized)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("La URL del sitio web debe usar http o https")
    if not parts.hostname:
        raise ValueError("La URL del sitio web es inválida")
    netloc = parts.hostname
    if parts.port:
        netloc = f"{parts.hostname}:{parts.port}"
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme.lower(), netloc, path, "", ""))


def normalize_image_data_url(
    value: str | None,
    *,
    allowed_mime_types: set[str],
    max_bytes: int,
    field_name: str,
) -> str | None:
    normalized = (value or "").strip()
    if not normalized:
        return None

    match = IMAGE_DATA_URL_RE.fullmatch(normalized)
    if not match:
        raise ValueError(f"{field_name} debe estar en formato data URL base64")

    mime_type = match.group("mime").lower()
    if mime_type not in allowed_mime_types:
        raise ValueError(f"{field_name} tiene un formato no permitido: {mime_type}")

    raw_base64 = "".join(match.group("data").split())
    try:
        decoded = base64.b64decode(raw_base64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"{field_name} contiene base64 inválido") from exc

    if len(decoded) > max_bytes:
        raise ValueError(f"{field_name} excede el tamaño máximo permitido de {max_bytes // 1024} KB")
    return f"data:{mime_type};base64,{raw_base64}"
