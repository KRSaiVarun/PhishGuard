#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="$ROOT_DIR/reports"

mkdir -p "$REPORT_DIR"

case "${1:-list}" in
    list)
        echo "========== PHISHGUARD REPORTS =========="
        find "$REPORT_DIR" -maxdepth 1 -type f \
            \( -name '*.json' -o -name '*.txt' \) \
            -printf '%TY-%Tm-%Td %TH:%TM  %f\n' | sort -r
        ;;

    latest)
        LATEST="$(find "$REPORT_DIR" -maxdepth 1 -type f \
            -name '*.json' -printf '%T@ %p\n' |
            sort -nr | head -n 1 | cut -d' ' -f2-)"

        if [[ -z "$LATEST" ]]; then
            echo "[INFO] No JSON reports found."
            exit 0
        fi

        echo "Latest report: $LATEST"

        if command -v jq >/dev/null 2>&1; then
            jq . "$LATEST"
        else
            cat "$LATEST"
        fi
        ;;

    count)
        COUNT="$(find "$REPORT_DIR" -maxdepth 1 -type f \
            -name '*.json' | wc -l)"
        echo "JSON reports: $COUNT"
        ;;

    *)
        echo "Usage: $0 {list|latest|count}"
        exit 1
        ;;
esac
