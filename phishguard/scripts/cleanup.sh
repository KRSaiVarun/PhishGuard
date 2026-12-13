#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "======================================"
echo "      PHISHGUARD CACHE CLEANUP"
echo "======================================"

if [[ ! -t 0 ]]; then
    echo "[ERROR] Cleanup requires an interactive terminal."
    exit 1
fi

read -r -p "Remove Python cache files only? [y/N]: " ANSWER

if [[ ! "$ANSWER" =~ ^[Yy]$ ]]; then
    echo "Cleanup cancelled."
    exit 0
fi

find "$ROOT_DIR/phishguard" "$ROOT_DIR/tests" \
    -type d -name '__pycache__' -prune -exec rm -rf {} +

find "$ROOT_DIR/phishguard" "$ROOT_DIR/tests" \
    -type f -name '*.py[co]' -delete

echo "[SUCCESS] Python cache files removed."
echo "[INFO] Models, datasets, logs and reports were preserved."
