#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON="$ROOT_DIR/.venv/bin/python"

if [[ ! -x "$PYTHON" ]]; then
    echo "[ERROR] Virtual environment not found."
    echo "Run: ./scripts/setup.sh"
    exit 1
fi

if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [URL-or-domain]"
    exit 1
fi

URL="${1:-}"
if [[ -z "$URL" ]]; then
    if [[ ! -t 0 ]]; then
        echo "Usage: $0 <URL-or-domain>"
        exit 1
    fi
    read -r -p "Enter URL or domain to investigate: " URL
fi

if [[ -z "$URL" ]]; then
    echo "[ERROR] An indicator is required."
    exit 1
fi

mkdir -p logs reports

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="$ROOT_DIR/logs/scan_$TIMESTAMP.log"

echo "======================================"
echo "       PHISHGUARD URL SCANNER"
echo "======================================"
echo "Started : $(date)"
echo "Indicator accepted; sensitive values are not echoed to the scan log."
echo "External intelligence is disabled unless explicitly enabled."
echo

set +e
if [[ "${PHISHGUARD_INTEL:-0}" == "1" ]]; then
    "$PYTHON" -m phishguard.cli scan-ioc "$URL" --intel 2>&1 | tee "$LOG_FILE"
else
    "$PYTHON" -m phishguard.cli scan-ioc "$URL" --no-intel 2>&1 | tee "$LOG_FILE"
fi
STATUS=${PIPESTATUS[0]}
set -e

echo
echo "Log saved: $LOG_FILE"

exit "$STATUS"
