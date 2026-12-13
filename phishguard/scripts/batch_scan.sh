#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$ROOT_DIR/.venv/bin/python"

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <url-list.txt>"
    exit 1
fi

INPUT="$1"

if [[ ! -f "$INPUT" ]]; then
    echo "[ERROR] Input file not found: $INPUT"
    exit 1
fi

if [[ ! -x "$PYTHON" ]]; then
    echo "[ERROR] Virtual environment missing. Run scripts/setup.sh."
    exit 1
fi

mkdir -p "$ROOT_DIR/logs"

echo "======================================"
echo "      PHISHGUARD BATCH IOC INVESTIGATION"
echo "======================================"
echo "External threat intelligence is disabled by default."

mkdir -p "$ROOT_DIR/logs"
LOG_FILE="$ROOT_DIR/logs/batch_$(date +%Y%m%d_%H%M%S).log"
set +e
"$PYTHON" -m phishguard.cli scan-batch "$INPUT" --no-intel 2>&1 | tee "$LOG_FILE"
STATUS=${PIPESTATUS[0]}
set -e
echo "Log saved: $LOG_FILE"
exit "$STATUS"
