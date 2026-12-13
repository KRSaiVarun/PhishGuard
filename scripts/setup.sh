cat > scripts/setup.sh <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "======================================"
echo "       PHISHGUARD SETUP"
echo "======================================"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Python 3 is not installed."
    exit 1
fi

if ! command -v pip3 >/dev/null 2>&1; then
    echo "[ERROR] pip3 is not installed."
    exit 1
fi

if [[ ! -d .venv ]]; then
    echo "[INFO] Creating Python virtual environment..."
    python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "[INFO] Installing project dependencies..."
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

mkdir -p logs reports models data

echo
echo "[SUCCESS] PhishGuard environment is ready."
echo "Activate it with: source .venv/bin/activate"
EOF
