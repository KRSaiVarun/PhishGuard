import argparse
import csv
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.panel import Panel

from . import __version__
from .analyzer import scan_url
from .email_scan import scan_email
from .ioc import build_ioc, identify_indicator, normalize_indicator
from .report import save_report

PROJECT_ROOT = Path(__file__).resolve().parent.parent
console = Console()


def show(result):
    console.print(Panel.fit(
        f"[bold]Severity:[/bold] {result['verdict']}\n"
        f"[bold]Heuristic risk score:[/bold] {result['risk_score']}/100\n"
        f"[bold]Investigation:[/bold] {result.get('investigation_id') or 'email analysis'}",
        title="PhishGuard | IOC Investigation",
    ))
    for finding in result.get("findings", []):
        console.print(f"[bold]{finding['category']}[/bold]: {finding['evidence']}")
    if result.get("threat_intelligence"):
        console.print("[bold]Threat intelligence[/bold]: " + json.dumps(result["threat_intelligence"], indent=2))
    for unavailable in result.get("unavailable_checks", []):
        console.print(f"[grey]Not evaluated / unavailable: {unavailable}[/grey]")
    if result.get("urls_found"):
        console.print(f"Embedded URL investigations: {len(result['urls_found'])}")


def _network_options(command):
    command.add_argument("--offline", action="store_true", help="Skip DNS and TLS network checks")
    intel = command.add_mutually_exclusive_group()
    intel.add_argument("--intel", action="store_true", help="Explicitly submit eligible indicators to URLhaus")
    intel.add_argument("--no-intel", action="store_true", help="Do not query external threat intelligence (default)")


def _email_indicator_assessment(value):
    return {
        "investigation_id": f"PG-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}",
        "scanner_version": __version__,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "indicator": build_ioc(value, "user-submitted indicator"),
        "verdict": "INFORMATIONAL",
        "severity": "INFORMATIONAL",
        "risk_score": 0,
        "risk_score_note": "No email reputation provider is configured; no reputation conclusion is made.",
        "findings": [],
        "unavailable_checks": ["No email reputation provider is configured."],
    }


def main():
    os.chdir(PROJECT_ROOT)
    parser = argparse.ArgumentParser(prog="phishguard", description="Defensive phishing and IOC investigation CLI")
    parser.add_argument("--version", action="version", version=f"PhishGuard {__version__}")
    subparsers = parser.add_subparsers(dest="cmd", required=True)

    train = subparsers.add_parser("train", help="Train the local phishing classification model")
    train.add_argument("--dataset", default="data/demo_urls.csv")

    url = subparsers.add_parser("scan-url", help="Investigate a URL")
    url.add_argument("url")
    _network_options(url)

    indicator = subparsers.add_parser("scan-ioc", help="Classify and investigate a URL, domain, IP, or email indicator")
    indicator.add_argument("value")
    _network_options(indicator)

    email = subparsers.add_parser("scan-email", help="Investigate an authorized .eml message")
    email.add_argument("file")
    _network_options(email)

    batch = subparsers.add_parser("scan-batch", help="Investigate newline-delimited indicators or a CSV file")
    batch.add_argument("file")
    _network_options(batch)

    args = parser.parse_args()
    if args.cmd == "train":
        from .model import train_model

        train_model(args.dataset)
        return

    from .model import load_model

    model = load_model()
    if model is None and args.cmd != "scan-ioc":
        console.print("[yellow]No local model found. Run: python -m phishguard.cli train[/yellow]")

    use_intel = bool(getattr(args, "intel", False))
    use_network = not bool(getattr(args, "offline", False))
    if args.cmd == "scan-url":
        result = scan_url(args.url, model, use_intel, use_network)
        show(result)
        console.print("Report:", save_report(result, "url"))
        return

    if args.cmd == "scan-ioc":
        kind = identify_indicator(args.value)
        if kind == "email":
            result = _email_indicator_assessment(args.value)
        elif kind in {"url", "domain", "ip"}:
            normalized = normalize_indicator(args.value, kind)
            if kind == "url":
                url_value = normalized
            elif kind == "ip" and ":" in normalized:
                url_value = f"http://[{normalized}]"
            else:
                url_value = f"http://{normalized}"
            result = scan_url(url_value, model, use_intel, use_network)
            result["indicator"] = build_ioc(normalized, "user-submitted indicator")
            result["indicator"]["type"] = kind
        else:
            raise SystemExit(f"Unsupported indicator type: {kind}")
        show(result)
        console.print("Report:", save_report(result, "ioc"))
        return

    if args.cmd == "scan-batch":
        source = Path(args.file)
        if not source.is_file():
            raise SystemExit(f"Indicator list file not found: {source}")
        if source.suffix.lower() == ".csv":
            with source.open(newline="", encoding="utf-8-sig") as file:
                reader = csv.DictReader(file)
                if not reader.fieldnames:
                    raise SystemExit("CSV file must include a header named ioc, url, domain, ip, or email.")
                column = next((name for name in reader.fieldnames if name.lower() in {"ioc", "url", "domain", "ip", "email"}), None)
                if column is None:
                    raise SystemExit("CSV file must include a header named ioc, url, domain, ip, or email.")
                values = [row.get(column, "") for row in reader]
        else:
            values = [line.strip() for line in source.read_text(encoding="utf-8-sig").splitlines()]
        total = succeeded = failed = 0
        for value in values:
            if not value or value.lstrip().startswith("#"):
                continue
            total += 1
            try:
                kind = identify_indicator(value)
                if kind in {"url", "domain", "ip"}:
                    normalized = normalize_indicator(value, kind)
                    if kind == "url":
                        url_value = normalized
                    elif kind == "ip" and ":" in normalized:
                        url_value = f"http://[{normalized}]"
                    else:
                        url_value = f"http://{normalized}"
                    result = scan_url(url_value, model, use_intel, use_network)
                    result["indicator"] = build_ioc(normalized, "batch IOC input")
                    result["indicator"]["type"] = kind
                elif kind == "email":
                    result = _email_indicator_assessment(value)
                else:
                    raise ValueError(f"Unsupported indicator type: {kind}")
                show(result)
                console.print("Report:", save_report(result, "ioc"))
                succeeded += 1
            except (ValueError, OSError) as exc:
                console.print(f"[red][ERROR] Indicator could not be analyzed: {exc}[/red]")
                failed += 1
        console.print(f"Batch complete: {succeeded}/{total} investigated; {failed} failed.")
        if failed:
            raise SystemExit(1)
        return

    email_path = Path(args.file)
    if not email_path.is_file():
        raise SystemExit(f"Email file not found: {email_path}")
    result = scan_email(email_path, model, use_intel, use_network)
    show(result)
    console.print("Report:", save_report(result, "email"))


if __name__ == "__main__":
    main()
