from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from datetime import datetime, timezone
import re

from .analyzer import scan_url
from .ioc import build_ioc
from . import __version__

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
URGENT = (
    "urgent", "immediately", "verify your account", "password expires",
    "payment failed", "suspended", "click here", "limited time",
    "wire transfer", "gift card", "credential",
)


class _HTMLSignals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = 0
        self.remote_images = 0
        self.hidden_elements = 0

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag.lower() == "form":
            self.forms += 1
        if tag.lower() == "img" and (attributes.get("src") or "").lower().startswith(("http://", "https://")):
            self.remote_images += 1
        if attributes.get("style") and "display:none" in attributes["style"].replace(" ", "").lower():
            self.hidden_elements += 1


def _domain(address):
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def scan_email(path, model=None, do_intel=False, do_network=True):
    message_path = Path(path)
    message = BytesParser(policy=policy.default).parsebytes(message_path.read_bytes())
    sender_display, sender = parseaddr(message.get("From", ""))
    reply_to = parseaddr(message.get("Reply-To", ""))[1]
    return_path = parseaddr(message.get("Return-Path", ""))[1]
    subject = str(message.get("Subject", ""))
    plain_parts = []
    html_parts = []
    attachments = []

    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment":
            attachments.append({
                "filename": part.get_filename(),
                "content_type": part.get_content_type(),
                "executed": False,
            })
            continue
        if part.get_content_type() == "text/plain":
            try:
                plain_parts.append(part.get_content())
            except (LookupError, UnicodeError):
                plain_parts.append("")
        elif part.get_content_type() == "text/html":
            try:
                html_parts.append(part.get_content())
            except (LookupError, UnicodeError):
                html_parts.append("")

    body = "\n".join(plain_parts)
    html_text = "\n".join(html_parts)
    content = body + "\n" + html_text
    text = (subject + "\n" + content).lower()
    urls = list(dict.fromkeys(URL_RE.findall(content)))
    flags = []
    flag_categories = {}

    def add_flag(message, category=None):
        flags.append(message)
        if category:
            flag_categories[message] = category

    if reply_to and sender and _domain(reply_to) != _domain(sender):
        add_flag("Reply-To domain differs from From domain.", "sender_identity")
    if return_path and sender and _domain(return_path) != _domain(sender):
        add_flag("Return-Path domain differs from From domain.", "sender_identity")
    if sender_display and sender and sender_display.lower() in _domain(sender):
        add_flag("Display name contains the sender domain; review for impersonation.", "sender_identity")
    if any(term in text for term in URGENT):
        add_flag("Urgency, financial-pressure, or credential-request language detected.", "social_engineering")
    if not sender:
        add_flag("Sender address missing or unparseable.", "sender_identity")
    if len(urls) > 20:
        add_flag(f"Only the first 20 of {len(urls)} unique embedded URLs were analyzed.", "processing_limit")

    authentication_results = str(message.get("Authentication-Results", "")).lower()
    auth_status = {}
    for mechanism in ("spf", "dkim", "dmarc"):
        matches = re.findall(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", authentication_results)
        auth_status[mechanism] = matches or ["not_reported"]
        if any(result in {"fail", "softfail", "permerror"} for result in matches):
            add_flag(
                f"{mechanism.upper()} failure reported in the supplied Authentication-Results header.",
                "email_authentication",
            )

    html_signals = _HTMLSignals()
    if html_parts:
        for html in html_parts:
            html_signals.feed(html)
        if html_signals.forms:
            add_flag("HTML form element present; inspect the message source without rendering active content.", "html_structure")
        if html_signals.remote_images:
            add_flag("Remote images are referenced; loading them may disclose recipient metadata.", "html_structure")
        if html_signals.hidden_elements:
            add_flag("Hidden HTML content detected.", "html_structure")

    results = []
    for url in urls[:20]:
        try:
            results.append(scan_url(url, model, do_intel, do_network))
        except ValueError:
            add_flag("An extracted URL could not be parsed.", "embedded_ioc")

    category_weights = {
        "sender_identity": 15,
        "social_engineering": 15,
        "email_authentication": 15,
        "html_structure": 10,
        "embedded_ioc": 5,
        "processing_limit": 0,
    }
    score = min(
        100,
        sum(category_weights[category] for category in set(flag_categories.values()))
        + sum(item["risk_score"] for item in results) // max(1, len(results)),
    )
    severity = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 40 else "LOW" if score >= 20 else "INFORMATIONAL"
    findings = []
    for category in dict.fromkeys(flag_categories.values()):
        evidence = [flag for flag in dict.fromkeys(flags) if flag_categories.get(flag) == category]
        findings.append({
            "category": category,
            "evidence": evidence,
            "source": "message headers or content",
            "confidence": "heuristic",
            "risk_points": category_weights[category],
            "recommendation": "Review the original message headers and context.",
        })
    iocs = []
    if sender:
        iocs.append(build_ioc(sender, "email From header"))
    if reply_to:
        iocs.append(build_ioc(reply_to, "email Reply-To header"))
    for url in urls[:20]:
        try:
            iocs.append(build_ioc(url, "embedded email URL"))
        except ValueError:
            continue

    return {
        "investigation_id": f"PG-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}",
        "scanner_version": __version__,
        "indicator": {
            "type": "email",
            "value": message_path.name,
            "source": "user-submitted .eml",
            "first_seen": None,
            "last_seen": None,
            "threat_intelligence_source": None,
            "status": "observed",
            "confidence": "low",
            "severity": severity.lower(),
            "observed_at": datetime.now(timezone.utc).isoformat(),
        },
        "from": sender,
        "from_display_name": sender_display,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "verdict": severity,
        "severity": severity,
        "risk_score": score,
        "risk_score_note": "Heuristic risk score; it is not a calibrated probability.",
        "findings": findings,
        "flags": flags,
        "authentication_results": auth_status,
        "html_indicators": {
            "forms": html_signals.forms,
            "remote_images": html_signals.remote_images,
            "hidden_elements": html_signals.hidden_elements,
            "active_content_executed": False,
        },
        "attachments": attachments,
        "iocs": iocs,
        "urls_found": results,
        "unavailable_checks": [
            "Email authentication headers are supplied message data and were not cryptographically verified.",
            "Attachments were not executed or opened.",
        ],
        "note": "A low-risk result is not proof of legitimacy. Email content and headers may be forged.",
    }
