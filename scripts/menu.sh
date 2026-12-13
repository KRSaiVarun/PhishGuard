#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

while true; do
    clear

    echo "================================================"
    echo "              PHISHGUARD"
    echo "       INTELLIGENT PHISHING DETECTOR"
    echo "================================================"
    echo
    echo " [1] System security audit"
    echo " [2] Network diagnostics"
    echo " [3] Scan a URL"
    echo " [4] Batch URL scanning"
    echo " [5] View scan reports"
    echo " [6] Run ML training"
    echo " [7] Run automated tests"
    echo " [8] Cleanup Python cache"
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
            read -r -p "Enter URL list file: " FILE
            if [[ -n "$FILE" ]]; then
                bash scripts/batch_scan.sh "$FILE"
            fi
            ;;
        5)
            bash scripts/report_manager.sh list
            echo
            read -r -p "Show latest report? [y/N]: " ANSWER
            if [[ "$ANSWER" =~ ^[Yy]$ ]]; then
                bash scripts/report_manager.sh latest
            fi
            ;;
        6)
            .venv/bin/python -m phishguard.cli train
            ;;
        7)
            .venv/bin/python -m unittest discover -s tests -v
            ;;
        8)
            bash scripts/cleanup.sh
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
