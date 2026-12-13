#!/usr/bin/env bash
set -Eeuo pipefail

TARGET="${1:-example.com}"

echo "======================================"
echo "      PHISHGUARD NETWORK CHECK"
echo "======================================"
echo "Target: $TARGET"
echo

if command -v dig >/dev/null 2>&1; then
    for TYPE in A AAAA MX NS TXT; do
        echo "[DNS] $TYPE records"
        dig +time=3 +tries=1 +short "$TYPE" "$TARGET" || true
        echo
    done
else
    echo "[WARN] dig is unavailable. Install dnsutils for detailed DNS record queries."
    echo "[INFO] The application DNS resolver may still be used during an individual investigation."
fi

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
echo "[COMPLETE] Passive network diagnostics finished; no port scanning was performed."
