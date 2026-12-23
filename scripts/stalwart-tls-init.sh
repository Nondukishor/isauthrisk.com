#!/usr/bin/env bash
set -euo pipefail

TLS_DIR="${TLS_DIR:-/tls}"
CA_CRT="${TLS_DIR}/stalwart-local-ca.crt"
SRV_CRT="${TLS_DIR}/stalwart.crt"
SRV_KEY="${TLS_DIR}/stalwart.key"
MIN_VALID_SECONDS=604800

mkdir -p "$TLS_DIR"

if [ -s "$CA_CRT" ] && [ -s "$SRV_CRT" ] && [ -s "$SRV_KEY" ]; then
    if openssl verify -CAfile "$CA_CRT" "$SRV_CRT" >/dev/null 2>&1 \
        && openssl x509 -in "$SRV_CRT" -noout -checkend "$MIN_VALID_SECONDS" >/dev/null 2>&1 \
        && openssl x509 -in "$SRV_CRT" -noout -text | grep -q "DNS:stalwart"; then
        chmod 644 "$CA_CRT" "$SRV_CRT" "$SRV_KEY"
        echo "stalwart-tls-init: existing TLS certificates are valid"
        exit 0
    fi
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

cat >"${tmp_dir}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Identity Local Dev CA

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat >"${tmp_dir}/server.cnf" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:stalwart,DNS:localhost,IP:127.0.0.1
EOF

openssl genrsa -out "${tmp_dir}/ca.key" 2048 >/dev/null 2>&1
openssl req -x509 -new -nodes \
    -key "${tmp_dir}/ca.key" \
    -sha256 -days 3650 \
    -config "${tmp_dir}/ca.cnf" \
    -out "${tmp_dir}/stalwart-local-ca.crt" >/dev/null 2>&1

openssl genrsa -out "${tmp_dir}/stalwart.key" 2048 >/dev/null 2>&1
openssl req -new \
    -key "${tmp_dir}/stalwart.key" \
    -subj "/CN=stalwart" \
    -out "${tmp_dir}/stalwart.csr" >/dev/null 2>&1
openssl x509 -req \
    -in "${tmp_dir}/stalwart.csr" \
    -CA "${tmp_dir}/stalwart-local-ca.crt" \
    -CAkey "${tmp_dir}/ca.key" \
    -CAcreateserial \
    -out "${tmp_dir}/stalwart.crt" \
    -days 825 -sha256 \
    -extfile "${tmp_dir}/server.cnf" >/dev/null 2>&1

openssl verify -CAfile "${tmp_dir}/stalwart-local-ca.crt" "${tmp_dir}/stalwart.crt" >/dev/null

chmod 644 "${tmp_dir}/stalwart-local-ca.crt" "${tmp_dir}/stalwart.crt" "${tmp_dir}/stalwart.key"
cp "${tmp_dir}/stalwart-local-ca.crt" "$CA_CRT"
cp "${tmp_dir}/stalwart.crt" "$SRV_CRT"
cp "${tmp_dir}/stalwart.key" "$SRV_KEY"
chmod 644 "$CA_CRT" "$SRV_CRT" "$SRV_KEY"

echo "stalwart-tls-init: generated local CA and TLS certificate for stalwart"
