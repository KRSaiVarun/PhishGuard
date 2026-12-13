#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

while true; do
    clear

    echo "================================================"
    echo "              PHISHGUARD"
    echo "     IOC & PHISHING INVESTIGATION CONSOLE"
    echo "================================================"
    echo
    echo " [1] Security workstation health"
    echo " [2] Network intelligence diagnostics"
    echo " [3] Investigate URL / domain / IP"
    echo " [4] Investigate email (.eml)"
    echo " [5] Batch IOC investigation"
    echo " [6] Train local ML model"
    echo " [7] Run automated tests"
    echo " [8] Security incident reports"
    echo " [9] Threat intelligence lookup (explicit URLhaus consent)"
    echo "[10] Workspace maintenance"
    echo "[11] Project information"
    echo " [0] Exit"
    echo
    read -r -p "Select an option: " CHOICE

    case "$CHOICE" in
        1)
            bash scripts/system_check.sh
            ;;
        2)
            read -r -p "Enter domain [example.com]: " DOMAIN
            DOMAIN="${DOMAIN:-example.com}"
            bash scripts/network_check.sh "$DOMAIN"
            ;;
        3)
            read -r -p "Enter URL: " URL
            if [[ -n "$URL" ]]; then
                bash scripts/scan.sh "$URL"
            fi
            ;;
        4)
            read -r -p "Enter authorized .eml file path: " FILE
            if [[ -n "$FILE" ]]; then
                .venv/bin/python -m phishguard.cli scan-email "$FILE" --no-intel
            fi
            ;;
        5)
            read -r -p "Enter indicator list file: " FILE
            if [[ -n "$FILE" ]]; then
                bash scripts/batch_scan.sh "$FILE"
            fi
            ;;
        6)
            .venv/bin/python -m phishguard.cli train
            ;;
        7)
            .venv/bin/python -m unittest discover -s tests -v
            ;;
        8)
            bash scripts/report_manager.sh list
            echo
            read -r -p "Show latest report? [y/N]: " ANSWER
            if [[ "$ANSWER" =~ ^[Yy]$ ]]; then
                bash scripts/report_manager.sh latest
            fi
            ;;
        9)
            read -r -p "Enter URL (will be submitted to URLhaus): " URL
            if [[ -n "$URL" ]]; then
                .venv/bin/python -m phishguard.cli scan-url "$URL" --intel
            fi
            ;;
        10)
            bash scripts/cleanup.sh
            ;;
        11)
            echo "PhishGuard | Defensive IOC and phishing investigation CLI"
            echo "Local ML model, passive DNS/TLS checks, optional URLhaus lookup."
            echo "No web pages are loaded and attachments are not executed."
            ;;
        0)
            echo "Exiting PhishGuard."
            exit 0
            ;;
        *)
            echo "Invalid option."
            ;;
    esac

    echo
    read -r -p "Press Enter to return to the menu..."
done
