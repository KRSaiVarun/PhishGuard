import json
from pathlib import Path
from datetime import datetime, timezone
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_KEYS = ("auth", "code", "email", "key", "password", "reset", "secret", "session", "token")
EMAIL_PATTERN = re.compile(r"(?<![\w.+-])([\w.+-])[\w.+-]*@([\w.-]+\.[A-Za-z]{2,})")
SECRET_PATTERN = re.compile(
    r"\b((?:auth|code|email|key|password|reset|secret|session|token)\b\s*[:=]\s*)([^&\s,;]+)",
    re.IGNORECASE,
)


def _redact_url(value):
    try:
        parts = urlsplit(value)
        if not parts.scheme or not parts.netloc:
            return value
        query = []
        for key, item in parse_qsl(parts.query, keep_blank_values=True):
            sensitive = any(term in key.lower().replace("-", "_") for term in SENSITIVE_KEYS)
            query.append((key, "[REDACTED]" if sensitive else item))
        userinfo, separator, host = parts.netloc.rpartition("@")
        if separator:
            netloc = f"[REDACTED]@{host}"
        else:
            netloc = parts.netloc
        return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), parts.fragment))
    except ValueError:
        return value


def _sanitize(value, key=""):
    if isinstance(value, dict):
        return {name: _sanitize(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [_sanitize(item, key) for item in value]
    if isinstance(value, str):
        if key in {"url", "value"} and value.lower().startswith(("http://", "https://")):
            return _redact_url(value)
        if key in {"from", "reply_to", "return_path", "value"} and "@" in value:
            local, _, domain = value.rpartition("@")
            return f"{local[:1]}***@{domain}"
        value = EMAIL_PATTERN.sub(r"\1***@\2", value)
        return SECRET_PATTERN.sub(r"\1[REDACTED]", value)
    return value


def save_report(data,prefix="scan"):
    Path("reports").mkdir(exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    p=Path("reports")/f"{prefix}_{timestamp}.json"
    p.write_text(json.dumps(_sanitize(data),indent=2,ensure_ascii=False),encoding="utf-8")
    return str(p)
