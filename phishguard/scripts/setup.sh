#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "======================================"
echo "       PHISHGUARD SETUP"
echo "======================================"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Python 3 is not installed."
    echo "Install python3, python3-venv and python3-pip using your OS package manager."
    exit 1
fi

if [[ ! -d .venv ]]; then
    echo "[INFO] Creating Python virtual environment..."
    if ! python3 -m venv .venv; then
        rm -rf .venv
        echo "[ERROR] Virtual environment creation failed."
        echo "On Ubuntu/Kali, install the matching python3-venv package, then rerun setup."
        exit 1
    fi
fi

if [[ ! -x .venv/bin/python ]]; then
    echo "[ERROR] .venv exists but does not contain an executable Python interpreter."
    echo "Remove or repair .venv manually, then rerun this script."
    exit 1
fi

if ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
    echo "[ERROR] pip is not available in .venv."
    echo "Install the matching python3-venv and python3-pip OS packages, recreate .venv, then rerun setup."
    exit 1
fi

echo "[INFO] Installing project dependencies in .venv..."
.venv/bin/python -m pip install -r requirements.txt

mkdir -p logs reports models data

echo
echo "[SUCCESS] PhishGuard environment is ready."
echo "Run commands with: .venv/bin/python -m phishguard.cli --help"
echo "Activate it with: source .venv/bin/activate"
