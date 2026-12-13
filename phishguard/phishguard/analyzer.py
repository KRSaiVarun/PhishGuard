import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from .features import extract_features, normalize_url
from .ioc import build_ioc
from . import __version__

URLHAUS = "https://urlhaus-api.abuse.ch/v1/url/"
SENSITIVE_QUERY_KEYS = {"auth", "code", "key", "password", "reset", "secret", "session", "token"}


def _public_addresses(host, timeout):
    records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise OSError("Hostname did not resolve to an address")
    parsed = [ipaddress.ip_address(address.split("%", 1)[0]) for address in addresses]
    if any(not address.is_global for address in parsed):
        raise PermissionError("DNS returned a private, reserved, or non-public address; active TLS inspection skipped")
    return addresses


def domain_ssl(url, timeout=4, enabled=True):
    parsed = urlparse(normalize_url(url))
    host = parsed.hostname
    result = {"host": host, "dns": [], "ssl": None, "notes": []}
    if not enabled:
        result["skipped"] = True
        result["notes"].append("Network checks were disabled.")
        return result

    try:
        addresses = _public_addresses(host, timeout)
        result["dns"] = addresses
    except (OSError, PermissionError, ValueError) as exc:
        result["notes"].append(f"DNS check unavailable: {exc}")
        return result

    if parsed.scheme != "https":
        result["notes"].append("URL does not use HTTPS.")
        return result

    port = parsed.port or 443
    try:
        with socket.create_connection((addresses[0], port), timeout=timeout) as connection:
            context = ssl.create_default_context()
            with context.wrap_socket(connection, server_hostname=host) as tls:
                certificate = tls.getpeercert()
                result["ssl"] = {
                    "verified": True,
                    "tls_version": tls.version(),
                    "expires": certificate.get("notAfter"),
                }
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["ssl"] = {"verified": False, "error": str(exc)}
    return result


def _has_sensitive_query(url):
    parsed = urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        return True
    query = parsed.query.lower()
    keys = {item.split("=", 1)[0].replace("-", "_") for item in query.split("&") if item}
    return any(key in SENSITIVE_QUERY_KEYS or any(term in key for term in SENSITIVE_QUERY_KEYS) for key in keys)


def urlhaus(url, timeout=8):
    if _has_sensitive_query(url):
        return {"available": False, "skipped": True, "reason": "Sensitive query parameters are present."}
    try:
        response = requests.post(
            URLHAUS,
            data={"url": normalize_url(url)},
            headers={"User-Agent": "PhishGuard-MCA-Project/1.0"},
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError) as exc:
        return {"available": False, "error": str(exc)}

    if not isinstance(data, dict) or not isinstance(data.get("query_status"), str):
        return {"available": False, "error": "Threat intelligence provider returned an invalid response."}

    confirmed_match = data.get("query_status") == "ok" and bool(data.get("url_status"))
    return {
        "available": True,
        "queried_at": datetime.now(timezone.utc).isoformat(),
        "source": "URLhaus",
        "query_status": data["query_status"],
        "url_status": data.get("url_status"),
        "threat": data.get("threat"),
        "tags": data.get("tags") or [],
        "confirmed_match": confirmed_match,
    }


def scan_url(url, model=None, do_intel=False, do_network=True):
    normalized = normalize_url(url)
    features = extract_features(normalized)
    model_result = None
    if model is not None:
        prediction = int(model.predict([features])[0])
        probabilities = model.predict_proba([features])[0]
        classes = list(model.classes_)
        probability = float(probabilities[classes.index(1)]) if 1 in classes else None
        model_result = {
            "prediction": "PHISHING" if prediction == 1 else "LEGITIMATE",
            "phishing_probability": round(probability, 4) if probability is not None else None,
        }

    network = domain_ssl(normalized, enabled=do_network)
    intelligence = urlhaus(normalized) if do_intel else {"available": False, "skipped": True}
    findings = []
    signals = set()
    score = 0

    if model_result and model_result["prediction"] == "PHISHING":
        probability = model_result["phishing_probability"] or 0
        score += min(35, round(probability * 35))
        signals.add("machine_learning")
        findings.append({
            "category": "machine_learning",
            "evidence": "The local classifier predicted phishing.",
            "source": "local Random Forest model",
            "confidence": probability,
            "risk_points": min(35, round(probability * 35)),
            "recommendation": "Review the model prediction alongside independent evidence.",
        })

    structural_points = 0
    structural_reasons = []
    if features["ip_host"]:
        structural_points += 12
        structural_reasons.append("The URL uses an IP address instead of a domain name.")
    if features["at_count"]:
        structural_points += 10
        structural_reasons.append("The URL contains an @ character that can obscure the hostname.")
    if features["suspicious_word_count"] >= 2:
        structural_points += 8
        structural_reasons.append("Multiple credential-related terms appear in the URL.")
    if not features["https"]:
        structural_points += 3
        structural_reasons.append("The URL does not use HTTPS.")
    if structural_points:
        signals.add("url_structure")
        score += min(structural_points, 30)
        findings.append({
            "category": "url_structure",
            "evidence": structural_reasons,
            "source": "local URL feature analysis",
            "confidence": "heuristic",
            "risk_points": min(structural_points, 30),
            "recommendation": "Validate the hostname and business context before interacting with the URL.",
        })

    if intelligence.get("confirmed_match"):
        signals.add("threat_intelligence")
        score += 100
        findings.append({
            "category": "confirmed_threat_intelligence_match",
            "evidence": "URLhaus returned a matching URL record.",
            "source": intelligence["source"],
            "confidence": "high",
            "risk_points": 100,
            "recommendation": "Treat the indicator as high priority and follow your incident-response process.",
        })

    score = min(score, 100)
    severity = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 40 else "LOW" if score >= 20 else "INFORMATIONAL"
    ioc = build_ioc(normalized, "user-submitted URL", severity=severity)
    ioc["status"] = "confirmed_malicious" if intelligence.get("confirmed_match") else "observed"
    if intelligence.get("confirmed_match"):
        ioc["threat_intelligence_source"] = intelligence["source"]
        ioc["confidence"] = "high"
    unavailable = []
    if not do_network:
        unavailable.append("DNS and TLS checks were explicitly disabled.")
    elif not network["dns"]:
        unavailable.append("DNS intelligence was unavailable or blocked by the non-public address safety check.")
    if not do_intel:
        unavailable.append("External threat intelligence was not queried.")
    elif not intelligence.get("available") and not intelligence.get("confirmed_match"):
        unavailable.append(intelligence.get("reason") or intelligence.get("error") or "Threat intelligence was unavailable.")

    return {
        "investigation_id": f"PG-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}",
        "scanner_version": __version__,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "indicator": ioc,
        "url": normalized,
        "verdict": severity,
        "severity": severity,
        "risk_score": score,
        "risk_score_note": "Heuristic risk score; it is not a calibrated probability.",
        "findings": findings,
        "reasons": [finding["evidence"] for finding in findings],
        "features": features,
        "machine_learning": model_result,
        "domain_ssl": network,
        "threat_intelligence": intelligence,
        "unavailable_checks": unavailable,
        "disclaimer": "INFORMATIONAL or LOW does not mean the URL is safe.",
    }
