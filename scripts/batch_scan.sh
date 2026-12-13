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
    echo "[ERROR] Virtual environment missing. Run setup.sh."
    exit 1
fi

mkdir -p "$ROOT_DIR/logs"

TOTAL=0
SUCCESS=0
FAILED=0

echo "======================================"
echo "      PHISHGUARD BATCH SCANNER"
echo "======================================"

while IFS= read -r URL || [[ -n "$URL" ]]; do
    URL="${URL%$'\r'}"

    [[ -z "$URL" ]] && continue
    [[ "$URL" =~ ^[[:space:]]*# ]] && continue

    ((TOTAL+=1))

    echo
    echo "[$TOTAL] Scanning: $URL"

    if "$PYTHON" -m phishguard.cli scan-url "$URL" --no-intel; then
        ((SUCCESS+=1))
    else
        ((FAILED+=1))
        echo "[WARN] Scan failed for this entry."
    fi
done < "$INPUT"

echo
echo "======================================"
echo "BATCH SCAN SUMMARY"
echo "======================================"
echo "Total   : $TOTAL"
echo "Success : $SUCCESS"
echo "Failed  : $FAILED"
