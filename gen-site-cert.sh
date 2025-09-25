#!/usr/bin/env bash
#~/.local/share/mitm/gen-site-cert.sh

set -euo pipefail
HOST="${1:?uso: gen-site-cert.sh <host>}"

BASE_DIR="$HOME/.local/share/mitm/leafs"
CA_DIR="$HOME/.local/share/mitm/root"
KEY="$BASE_DIR/$HOST.key"
CSR="$BASE_DIR/$HOST.csr"
CRT="$BASE_DIR/$HOST.crt"

mkdir -p "$BASE_DIR"

# 1) clave del sitio (si no existe)
if [[ ! -s "$KEY" ]]; then
  openssl genrsa -out "$KEY" 2048
  chmod 600 "$KEY"
fi

# 2) CSR con SAN
SAN="DNS:$HOST"
openssl req -new -key "$KEY" -out "$CSR" -subj "/CN=$HOST" \
  -config <(cat /etc/ssl/openssl.cnf; printf "\n[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=%s\n" "$SAN") \
  -reqexts ext

# 3) Firmar con la CA
openssl x509 -req -in "$CSR" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
  -out "$CRT" -days 825 -sha256 \
  -extfile <(printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" "$SAN")

rm -f "$CSR"
echo "emitido: $CRT"
