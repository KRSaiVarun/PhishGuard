#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <URL>"
    echo "Example: $0 https://example.com"
    exit 1
fi

URL="$1"
PYTHON="$ROOT_DIR/.venv/bin/python"

if [[ ! -x "$PYTHON" ]]; then
    echo "[ERROR] Virtual environment not found."
    echo "Run: ./scripts/setup.sh"
    exit 1
fi

mkdir -p logs reports

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="$ROOT_DIR/logs/scan_$TIMESTAMP.log"

echo "======================================"
echo "       PHISHGUARD URL SCANNER"
echo "======================================"
echo "Started : $(date)"
echo "Target  : $URL"
echo

set +e
"$PYTHON" -m phishguard.cli scan-url "$URL" --no-intel 2>&1 | tee "$LOG_FILE"
STATUS=${PIPESTATUS[0]}
set -e

echo
echo "Log saved: $LOG_FILE"

exit "$STATUS"
