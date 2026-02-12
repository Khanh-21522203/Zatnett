#!/usr/bin/env bash
# Zatnett — Development Certificate Generation Script
# Per docker.md §3.3
#
# Generates development-only certificates for local testing.
# DO NOT use these certificates in production.
#
# Output:
#   docker/certs/ca.crt          - Root CA certificate
#   docker/certs/ca.key          - Root CA private key (encrypted)
#   docker/certs/gateway.crt     - Gateway certificate
#   docker/certs/gateway.key     - Gateway private key (encrypted)
#   docker/certs/admin.crt       - Admin client certificate
#   docker/certs/admin.key       - Admin client private key

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
CERT_DIR="${PROJECT_ROOT}/docker/certs"

PASSPHRASE="dev-only-passphrase-do-not-use-in-production"
CA_VALIDITY=365
GATEWAY_VALIDITY=30
ADMIN_VALIDITY=30

echo "=== Zatnett Development Certificate Generator ==="
echo "Output directory: ${CERT_DIR}"
echo ""

mkdir -p "${CERT_DIR}"

# --- Root CA ---
echo "[1/3] Generating Root CA..."
openssl ecparam -genkey -name prime256v1 -out "${CERT_DIR}/ca.key.tmp" 2>/dev/null
openssl pkcs8 -topk8 -in "${CERT_DIR}/ca.key.tmp" -out "${CERT_DIR}/ca.key" \
    -v2 aes-256-cbc -passout "pass:${PASSPHRASE}" 2>/dev/null
rm -f "${CERT_DIR}/ca.key.tmp"

openssl req -new -x509 -key "${CERT_DIR}/ca.key" -passin "pass:${PASSPHRASE}" \
    -out "${CERT_DIR}/ca.crt" -days "${CA_VALIDITY}" \
    -subj "/C=US/O=Zatnett Dev/CN=Zatnett Dev Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
echo "  CA certificate: ${CERT_DIR}/ca.crt (valid ${CA_VALIDITY} days)"

# --- Gateway Certificate ---
echo "[2/3] Generating Gateway certificate..."
openssl ecparam -genkey -name prime256v1 -out "${CERT_DIR}/gateway.key.tmp" 2>/dev/null
openssl pkcs8 -topk8 -in "${CERT_DIR}/gateway.key.tmp" -out "${CERT_DIR}/gateway.key" \
    -v2 aes-256-cbc -passout "pass:${PASSPHRASE}" 2>/dev/null
rm -f "${CERT_DIR}/gateway.key.tmp"

openssl req -new -key "${CERT_DIR}/gateway.key" -passin "pass:${PASSPHRASE}" \
    -out "${CERT_DIR}/gateway.csr" \
    -subj "/C=US/O=Zatnett Dev/CN=zatnett-gateway" \
    -addext "subjectAltName=DNS:localhost,DNS:gateway,DNS:zatnett-gateway,IP:127.0.0.1" 2>/dev/null

openssl x509 -req -in "${CERT_DIR}/gateway.csr" \
    -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -passin "pass:${PASSPHRASE}" \
    -CAcreateserial -out "${CERT_DIR}/gateway.crt" -days "${GATEWAY_VALIDITY}" \
    -extfile <(printf "subjectAltName=DNS:localhost,DNS:gateway,DNS:zatnett-gateway,IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth") 2>/dev/null
rm -f "${CERT_DIR}/gateway.csr"
echo "  Gateway certificate: ${CERT_DIR}/gateway.crt (valid ${GATEWAY_VALIDITY} days)"

# --- Admin Client Certificate ---
echo "[3/3] Generating Admin client certificate..."
openssl ecparam -genkey -name prime256v1 -out "${CERT_DIR}/admin.key" 2>/dev/null

openssl req -new -key "${CERT_DIR}/admin.key" \
    -out "${CERT_DIR}/admin.csr" \
    -subj "/C=US/O=Zatnett Dev/CN=zatnett-admin" \
    -addext "subjectAltName=URI:zatnett://admin/dev-admin" 2>/dev/null

openssl x509 -req -in "${CERT_DIR}/admin.csr" \
    -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -passin "pass:${PASSPHRASE}" \
    -CAcreateserial -out "${CERT_DIR}/admin.crt" -days "${ADMIN_VALIDITY}" \
    -extfile <(printf "subjectAltName=URI:zatnett://admin/dev-admin\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth") 2>/dev/null
rm -f "${CERT_DIR}/admin.csr" "${CERT_DIR}/ca.srl"
echo "  Admin certificate: ${CERT_DIR}/admin.crt (valid ${ADMIN_VALIDITY} days)"

echo ""
echo "=== Done ==="
echo "CA passphrase: ${PASSPHRASE}"
echo "Gateway key passphrase: ${PASSPHRASE}"
echo "Admin key: unencrypted (dev only)"
