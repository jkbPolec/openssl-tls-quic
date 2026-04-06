#!/usr/bin/env bash
# create_certs.sh — generates CA, server cert, and client cert for PUS Projekt 2
# Run from the projekt2/certs/ directory: cd certs && bash create_certs.sh

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "==> Cleaning up old cert files..."
rm -f ca.key ca.crt server.key server.csr server.crt client.key client.csr client.crt
rm -f index.txt index.txt.attr serial

echo "==> Initialising CA database..."
touch index.txt
echo 1000 > serial

echo "==> [1/6] Generating CA private key..."
openssl genrsa -out ca.key 4096

echo "==> [2/6] Generating self-signed CA certificate (10 years)..."
openssl req -new -x509 -days 3650 \
    -key ca.key \
    -out ca.crt \
    -config openssl.cnf \
    -extensions v3_ca

echo "==> [3/6] Generating server private key..."
openssl genrsa -out server.key 2048

echo "==> [4/6] Generating server CSR..."
openssl req -new \
    -key server.key \
    -out server.csr \
    -subj "/C=PL/ST=Malopolska/L=Krakow/O=PUS Lab/CN=localhost"

echo "==> [5/6] Signing server certificate with CA..."
openssl ca -batch \
    -config openssl.cnf \
    -extensions server_cert \
    -days 825 \
    -in server.csr \
    -out server.crt \
    -cert ca.crt \
    -keyfile ca.key

echo "==> [6/6] Generating client key + CSR + signing with CA..."
openssl genrsa -out client.key 2048
openssl req -new \
    -key client.key \
    -out client.csr \
    -subj "/C=PL/ST=Malopolska/L=Krakow/O=PUS Lab/CN=client"
openssl ca -batch \
    -config openssl.cnf \
    -extensions client_cert \
    -days 825 \
    -in client.csr \
    -out client.crt \
    -cert ca.crt \
    -keyfile ca.key

echo ""
echo "==> Done! Generated files:"
ls -lh ca.crt server.crt server.key client.crt client.key
echo ""
echo "Verify server cert:"
echo "  openssl verify -CAfile ca.crt server.crt"
echo "Verify client cert:"
echo "  openssl verify -CAfile ca.crt client.crt"
