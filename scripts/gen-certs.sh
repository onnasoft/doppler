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
# DOPPLER_TLS_NAMES adds names to the certificate, comma or space separated:
# host names (DNS), IPv4 addresses and IPv6 addresses (without brackets). Replicas reach their source by the name
# in its URL, so the source's certificate must include that name. localhost and
# 127.0.0.1 are always included.
#
# Usage: sh scripts/gen-certs.sh [cert_dir]
set -e

cert_dir="${1:-certs}"
mkdir -p "$cert_dir"

# Build the subjectAltName list: localhost, 127.0.0.1, then DOPPLER_TLS_NAMES.
san="DNS:localhost,IP:127.0.0.1"
for name in $(printf '%s' "${DOPPLER_TLS_NAMES:-}" | tr ',' ' '); do
  case "$name" in
    *:*)
      # IPv6 address, written without brackets.
      printf '%s' "$name" | grep -Eq '^[0-9A-Fa-f:]+$' ||
        { echo "error: DOPPLER_TLS_NAMES has an invalid IPv6 address: $name" >&2; exit 1; }
      san="$san,IP:$name" ;;
    *)
      if printf '%s' "$name" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
        san="$san,IP:$name"
      elif printf '%s' "$name" | grep -Eq '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$'; then
        san="$san,DNS:$name"
      else
        echo "error: DOPPLER_TLS_NAMES has an invalid name: $name" >&2
        exit 1
      fi ;;
  esac
done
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
subjectAltName=$san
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
