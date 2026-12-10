#!/bin/sh
# Generates the TLS files for a self-signed setup in cert_dir:
#
#   tls.crt, tls.key  server certificate (CA:FALSE), used by Doppler's TLS listener
#   ca.crt            the CA that signed tls.crt; replicas set sync.ca_file to it
#
# The server certificate is not a CA, so clients that trust it directly keep
# working. The CA is only a trust anchor: its key is deleted after signing, so
# nothing on the machine can issue further certificates.
#
# Usage: sh scripts/gen-certs.sh [cert_dir]
set -e

cert_dir="${1:-certs}"
mkdir -p "$cert_dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. A throwaway CA that signs the server certificate.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/ca.key" \
  -out "$cert_dir/ca.crt" \
  -days 365 \
  -subj "/O=Doppler/CN=Doppler local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# 2. The server certificate, with the extensions clients check.
cat > "$tmp/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "$cert_dir/tls.key" \
  -out "$tmp/server.csr" \
  -subj "/O=Doppler/CN=localhost" 2>/dev/null

openssl x509 -req \
  -in "$tmp/server.csr" \
  -CA "$cert_dir/ca.crt" \
  -CAkey "$tmp/ca.key" \
  -CAcreateserial \
  -out "$cert_dir/tls.crt" \
  -days 365 \
  -extfile "$tmp/server.ext" 2>/dev/null

rm -f "$cert_dir/ca.srl"
chmod 600 "$cert_dir/tls.key"
echo "Generated $cert_dir/tls.crt and $cert_dir/tls.key (valid 365 days)"
echo "CA certificate for replicas (sync.ca_file): $cert_dir/ca.crt"
