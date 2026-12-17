#!/usr/bin/env bash
# start-tls-server.sh - CryptoBOM-Guard Local TLS Test Server (Port 4433)
#
# Starts an OpenSSL s_server on port 4433 with a local self-signed certificate
# supporting both TLS 1.2 and TLS 1.3 so Member 3's Go TLS Sniffer can capture
# ClientHello and ServerHello traffic on the loopback interface (lo).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-4433}"
CERT_FILE="${CERT_FILE:-$SCRIPT_DIR/cert.pem}"
KEY_FILE="${KEY_FILE:-$SCRIPT_DIR/key.pem}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "[ERROR] openssl is not installed or not in PATH."
    echo "Install it on Ubuntu/WSL2 with: sudo apt update && sudo apt install -y openssl"
    exit 1
fi

echo "============================================================"
echo " CryptoBOM-Guard :: Local TLS Test Server (Member 4)"
echo "============================================================"

if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
    echo "[1/2] Generating self-signed RSA-2048 certificate..."
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -days 30 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
    echo "      Created: $CERT_FILE"
    echo "      Created: $KEY_FILE"
else
    echo "[1/2] Using existing certificate & key:"
    echo "      Cert: $CERT_FILE"
    echo "      Key : $KEY_FILE"
fi

echo ""
echo "[2/2] Starting OpenSSL s_server on port $PORT (TLS 1.2 & TLS 1.3 enabled)..."
echo "      PID : $$ (exec openssl s_server)"
echo ""
echo "Member 3 Go TLS Sniffer (run in another terminal):"
echo "  sudo ./tls-sniffer -i lo -port $PORT -o tls_findings.json"
echo ""
echo "Test TLS 1.2 handshake (run in another terminal):"
echo "  echo | openssl s_client -connect localhost:$PORT -tls1_2"
echo ""
echo "Test TLS 1.3 handshake (run in another terminal):"
echo "  echo | openssl s_client -connect localhost:$PORT -tls1_3"
echo ""
echo "Stop server: Press Ctrl+C in this terminal (or kill the s_server process)."
echo "============================================================"
echo ""

exec openssl s_server \
    -accept "$PORT" \
    -cert "$CERT_FILE" \
    -key "$KEY_FILE" \
    -www
