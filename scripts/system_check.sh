#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    ((PASS+=1))
}

fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    ((FAIL+=1))
}

warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
    ((WARN+=1))
}

echo -e "${BLUE}"
echo "======================================"
echo "       PHISHGUARD SYSTEM AUDIT"
echo "======================================"
echo -e "${NC}"

if [[ -f /etc/os-release ]]; then
    source /etc/os-release
    echo "Operating System : ${PRETTY_NAME:-Unknown}"
else
    warn "Could not identify operating system."
fi

echo "Kernel           : $(uname -r)"
echo "Architecture     : $(uname -m)"
echo "Current User     : $(id -un)"
echo "Project          : $ROOT_DIR"
echo

for cmd in python3 bash curl dig openssl whois ip ss; do
    if command -v "$cmd" >/dev/null 2>&1; then
        pass "$cmd is installed"
    else
        warn "$cmd is not installed"
    fi
done

if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    pass "Project virtual environment exists"
    "$ROOT_DIR/.venv/bin/python" --version
else
    fail "Project virtual environment is missing"
fi

for file in \
    "$ROOT_DIR/phishguard/cli.py" \
    "$ROOT_DIR/requirements.txt" \
    "$ROOT_DIR/models/phishing_model.joblib"; do

    if [[ -f "$file" ]]; then
        pass "Found $(basename "$file")"
    else
        warn "Missing $(basename "$file")"
    fi
done

echo
echo "======================================"
echo "SYSTEM AUDIT SUMMARY"
echo "======================================"
echo -e "${GREEN}Passed: $PASS${NC}"
echo -e "${RED}Failed: $FAIL${NC}"
echo -e "${YELLOW}Warnings: $WARN${NC}"
