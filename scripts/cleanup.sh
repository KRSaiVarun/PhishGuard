cat > scripts/cleanup.sh <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "======================================"
echo "      PHISHGUARD CACHE CLEANUP"
echo "======================================"

read -r -p "Remove Python cache files? [y/N]: " ANSWER

if [[ ! "$ANSWER" =~ ^[Yy]$ ]]; then
    echo "Cleanup cancelled."
    exit 0
fi

find "$ROOT_DIR/phishguard" "$ROOT_DIR/tests" \
    -type d -name '__pycache__' -prune -exec rm -rf {} +

find "$ROOT_DIR/phishguard" "$ROOT_DIR/tests" \
    -type f -name '*.pyc' -delete

echo "[SUCCESS] Python cache files removed."
echo "[INFO] Models, datasets, logs and reports were preserved."
EOF
