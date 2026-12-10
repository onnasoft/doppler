#!/bin/sh
# Installs Doppler as a systemd service.
#
# Install the latest release:
#   curl -fsSL https://github.com/juliotorresmoreno/doppler/releases/latest/download/install.sh | sudo sh
#
# Install a specific release:
#   curl -fsSL https://github.com/juliotorresmoreno/doppler/releases/download/v1.0.0/install.sh | sudo DOPPLER_VERSION=v1.0.0 sh
#
# Run from a checkout of the repository, it builds the binary from the source
# instead (set DOPPLER_VERSION to install a release even from a checkout):
#   sudo ./install.sh
#
# Environment:
#   DOPPLER_VERSION  release tag to install (default: latest)
#   DOPPLER_REPO     GitHub repository to download releases from
#                    (default: juliotorresmoreno/doppler)
#
# /etc/doppler (config, certificates, proxy.pac) is kept on reinstall.
set -eu

app=doppler
repo="${DOPPLER_REPO:-juliotorresmoreno/doppler}"
version="${DOPPLER_VERSION:-latest}"
conf_dir=/etc/$app
cert_dir=$conf_dir/certs

fail() {
  echo "error: $*" >&2
  exit 1
}

if [ "$(id -u)" -ne 0 ]; then
  fail "this installer must be run as root (use sudo)"
fi
command -v systemctl >/dev/null 2>&1 || fail "systemd is required"

echo "Starting $app installer..."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
stage=$tmp/stage
mkdir -p "$stage/scripts"

# script_dir is the checkout when the script is run from one. When it is piped
# to sh, $0 is not a file in the repository and this check fails.
script_dir=$(cd "$(dirname "$0")" && pwd)

if [ -z "${DOPPLER_VERSION:-}" ] && [ -f "$script_dir/go.mod" ] &&
   [ -f "$script_dir/$app.service" ] && [ -f "$script_dir/scripts/gen-certs.sh" ]; then
  echo "Building $app from the source in $script_dir..."
  command -v go >/dev/null 2>&1 || fail "go is required to build from source"
  (cd "$script_dir" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$stage/$app" .)
  cp "$script_dir/$app.service" "$script_dir/proxy.pac" "$stage/"
  cp "$script_dir/scripts/gen-certs.sh" "$stage/scripts/"
  if [ -f "$script_dir/config.yml" ]; then
    cp "$script_dir/config.yml" "$stage/config.yml"
  else
    cp "$script_dir/config.yml.example" "$stage/config.yml.example"
  fi
else
  echo "Downloading $app release: $version..."
  command -v curl >/dev/null 2>&1 || fail "curl is required"
  [ "$(uname -s)" = Linux ] || fail "only Linux is supported"
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "unsupported architecture: $(uname -m)" ;;
  esac

  if [ "$version" = latest ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    base="https://github.com/$repo/releases/download/$version"
  fi
  asset="$app-linux-$arch.tar.gz"

  curl -fsSL -o "$tmp/$asset" "$base/$asset"
  curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"

  line=$(grep "  $asset\$" "$tmp/SHA256SUMS") || fail "no checksum published for $asset"
  (cd "$tmp" && printf '%s\n' "$line" | sha256sum -c -) >/dev/null || fail "checksum mismatch for $asset"

  tar -xzf "$tmp/$asset" -C "$stage"
  [ -f "$stage/$app" ] || fail "the release archive does not contain $app"
fi

echo "Stopping $app if it is running..."
systemctl stop "$app" 2>/dev/null || true

echo "Installing binary..."
install -m 0755 "$stage/$app" "/usr/bin/$app"

echo "Installing configuration..."
mkdir -p "$conf_dir"
if [ ! -f "$conf_dir/config.yml" ]; then
  if [ -f "$stage/config.yml" ]; then
    install -m 0640 "$stage/config.yml" "$conf_dir/config.yml"
  else
    install -m 0640 "$stage/config.yml.example" "$conf_dir/config.yml"
  fi
fi
install -m 0644 "$stage/proxy.pac" "$conf_dir/proxy.pac"
install -m 0644 "$stage/$app.service" /etc/systemd/system/$app.service

# TLS certificate: generated once, kept on reinstall.
if [ ! -f "$cert_dir/tls.crt" ] || [ ! -f "$cert_dir/tls.key" ]; then
  echo "Generating TLS certificate..."
  sh "$stage/scripts/gen-certs.sh" "$cert_dir"
fi

# Set a top-level key in the config file, replacing it if it exists.
set_key() {
  if grep -q "^$1:" "$2"; then
    sed -i "s|^$1:.*|$1: \"$3\"|" "$2"
  else
    echo "$1: \"$3\"" >> "$2"
  fi
}

# Enable the TLS listener unless tls_addr already has a value. The example
# config ships with tls_addr empty, so this must check the value, not the key.
config="$conf_dir/config.yml"
if ! grep -Eq '^tls_addr: *"?[^" #]' "$config"; then
  set_key tls_addr "$config" ":5443"
  set_key tls_cert "$config" "$cert_dir/tls.crt"
  set_key tls_key "$config" "$cert_dir/tls.key"
fi

echo "Creating system user..."
if ! id -u "$app" >/dev/null 2>&1; then
  adduser "$app" \
    --gecos "" \
    --system \
    --no-create-home \
    --disabled-password \
    --disabled-login >/dev/null
fi
chown -R "$app": "$conf_dir"

echo "Starting $app service..."
systemctl daemon-reload
systemctl enable "$app" >/dev/null
systemctl start "$app"
systemctl --no-pager status "$app" || true

echo
echo "$app is installed. Proxy PAC: https://<host>:5443/proxy.pac"
