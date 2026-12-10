#!/bin/sh
# Runs Doppler on a server with the current build, using a given configuration.
#
#   server/run.sh [path/to/config.yml]
#
# - Builds dist/doppler from this repository.
# - Uses the given config (default: config.yml in the repository root).
# - If TLS is configured and its certificate files are missing, generates them
#   in the same directory with scripts/gen-certs.sh (file names tls.crt/tls.key).
# - Copies proxy.pac next to the config, so /proxy.pac is served.
# - Runs in the foreground. Stop with Ctrl+C or SIGTERM; open tunnels are closed first.
set -e

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

conf="${1:-$root/config.yml}"
if [ ! -f "$conf" ]; then
  echo "Configuration not found: $conf" >&2
  echo "Copy config.yml.example to config.yml, edit it, and run again." >&2
  exit 1
fi
conf="$(cd "$(dirname "$conf")" && pwd)/$(basename "$conf")"
conf_dir="$(dirname "$conf")"

# Read a top-level string value from the config (handles optional quotes).
read_value() {
  sed -n "s/^$1:[[:space:]]*\"\{0,1\}\([^\"#]*\)\"\{0,1\}.*/\1/p" "$conf" | sed 's/[[:space:]]*$//' | head -n 1
}

tls_addr="$(read_value tls_addr)"
tls_cert="$(read_value tls_cert)"
tls_key="$(read_value tls_key)"
if [ -n "$tls_addr" ] && { [ ! -f "$tls_cert" ] || [ ! -f "$tls_key" ]; }; then
  if [ "$(basename "$tls_cert")" = "tls.crt" ] && [ "$(basename "$tls_key")" = "tls.key" ] \
     && [ "$(dirname "$tls_cert")" = "$(dirname "$tls_key")" ]; then
    echo "Generating TLS certificate in $(dirname "$tls_cert")..."
    mkdir -p "$(dirname "$tls_cert")"
    sh scripts/gen-certs.sh "$(dirname "$tls_cert")"
  else
    echo "TLS certificate missing: $tls_cert / $tls_key" >&2
    echo "Create them (or point tls_cert and tls_key to existing files) and run again." >&2
    exit 1
  fi
fi

# proxy.pac is served by Doppler from the config directory.
cp proxy.pac "$conf_dir/proxy.pac"

echo "Building doppler..."
mkdir -p dist
go build -o dist/doppler .

echo "Starting doppler with $conf"
exec ./dist/doppler -c "$conf"
