from datetime import datetime, timezone
from email.utils import parseaddr
from ipaddress import ip_address
from urllib.parse import urlsplit

from .features import normalize_url


def identify_indicator(value):
    value = value.strip()
    if not value:
        raise ValueError("Indicator is empty")

    try:
        ip_address(value.strip("[]"))
        return "ip"
    except ValueError:
        pass

    if "@" in value:
        address = parseaddr(value)[1]
        if address and "@" in address:
            return "email"

    if "://" in value:
        return "url"

    if "/" in value or "?" in value or "#" in value:
        return "url"

    return "domain"


def normalize_indicator(value, indicator_type=None):
    kind = indicator_type or identify_indicator(value)
    if kind == "url":
        return normalize_url(value)
    if kind == "email":
        return parseaddr(value)[1].strip().lower()
    if kind == "ip":
        return str(ip_address(value.strip("[]")))

    host = value.strip().rstrip(".").lower()
    if not host or any(char.isspace() for char in host):
        raise ValueError("Domain must be a non-empty hostname")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Domain contains invalid internationalized characters") from exc


def build_ioc(value, source, status="observed", confidence="low", severity="informational"):
    indicator_type = identify_indicator(value)
    normalized = normalize_indicator(value, indicator_type)
    return {
        "type": indicator_type,
        "value": normalized,
        "source": source,
        "first_seen": None,
        "last_seen": None,
        "threat_intelligence_source": None,
        "status": status,
        "confidence": confidence,
        "severity": severity,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def hostname_from_url(value):
    return urlsplit(normalize_url(value)).hostname
