#!/usr/bin/env bash
set -Eeuo pipefail

TARGET="${1:-example.com}"

echo "======================================"
echo "      PHISHGUARD NETWORK CHECK"
echo "======================================"
echo "Target: $TARGET"
echo

if ! command -v dig >/dev/null 2>&1; then
    echo "[ERROR] dig is missing. Install dnsutils."
    exit 1
fi

echo "[1] DNS A records"
dig +time=3 +tries=1 +short A "$TARGET" || true

echo
echo "[2] DNS AAAA records"
dig +time=3 +tries=1 +short AAAA "$TARGET" || true

echo
echo "[3] DNS MX records"
dig +time=3 +tries=1 +short MX "$TARGET" || true

echo
echo "[4] DNS TXT records"
dig +time=3 +tries=1 +short TXT "$TARGET" || true

echo
echo "[5] Local network interfaces"
if command -v ip >/dev/null 2>&1; then
    ip -brief address
else
    echo "[WARN] ip command not found."
fi

echo
echo "[6] Listening sockets (local system)"
if command -v ss >/dev/null 2>&1; then
    ss -tuln
else
    echo "[WARN] ss command not found."
fi

echo
echo "[COMPLETE] Network diagnostics finished."
