#!/bin/sh
# Installs Doppler as a systemd service.
#
# Install the latest release:
#   curl -fsSL https://github.com/onnasoft/doppler/releases/latest/download/install.sh | sudo sh
#
# Install a specific release:
#   curl -fsSL https://github.com/onnasoft/doppler/releases/download/v1.0.0/install.sh | sudo DOPPLER_VERSION=v1.0.0 sh
#
# Run from a checkout of the repository, it builds the binary from the source
# instead (set DOPPLER_VERSION to install a release even from a checkout):
#   sudo ./install.sh
#
# Install as a replica of a master (it fetches the signed configuration from
# the master and keeps serving if the master is down). Get the token from the
# master with: snapshot token -name NAME, and the public key from master.pub:
#   curl -fsSL https://github.com/onnasoft/doppler/releases/latest/download/install.sh | \
#     sudo DOPPLER_MASTER_URL=https://master.example.com:5444/config \
#          DOPPLER_MASTER_PUBLIC_KEY=... DOPPLER_SYNC_TOKEN_FILE=/path/to/token \
#          [DOPPLER_MASTER_CA=/path/to/master-ca.crt] sh
#
# Keep the token out of the command line: put it in a file that holds only the
# token, and pass its path as DOPPLER_SYNC_TOKEN_FILE.
#
# Environment:
#   DOPPLER_VERSION            release tag to install (default: latest)
#   DOPPLER_REPO               GitHub repository to download releases from
#                              (default: onnasoft/doppler)
#   DOPPLER_MASTER_URL         makes this instance a replica of the master at
#                              this snapshot URL (https://host:port/config)
#   DOPPLER_MASTER_PUBLIC_KEY  the master's public key (required with the URL)
#   DOPPLER_SYNC_TOKEN         this replica's token (required with the URL)
#   DOPPLER_SYNC_TOKEN_FILE    a file with the token instead of DOPPLER_SYNC_TOKEN
#   DOPPLER_TLS_NAMES          names for this instance's certificate, comma
#                              separated (host names, IPv4 or IPv6 addresses). Other
#                              replicas use these names to reach it. A certificate
#                              that does not cover them is generated again.
#   DOPPLER_MASTER_CA          the master's CA certificate, copied to
#                              /etc/doppler/master-ca.crt when the master uses a
#                              private CA (optional)
#   DOPPLER_SERVE_NAME         a replica this instance serves copies to; adds it
#   DOPPLER_SERVE_TOKEN_SHA256 to sync.replicas (SHA-256 of that replica's token,
#                              64 hex characters). Needs an existing replica
#                              configuration, or DOPPLER_MASTER_URL in the same run
#
# /etc/doppler (config, certificates, proxy.pac) is kept on reinstall. Run the
# installer again without the DOPPLER_MASTER_* variables to keep the replica
# settings already in the config.
set -eu

app=doppler
repo="${DOPPLER_REPO:-onnasoft/doppler}"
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
  cp "$script_dir/scripts/gen-certs.sh" "$script_dir/scripts/set-replica.sh" "$stage/scripts/"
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

# TLS certificate: generated once and kept on reinstall. It is generated again
# when:
#   - the files are missing;
#   - DOPPLER_TLS_NAMES lists names the certificate does not cover;
#   - there is no ca.crt, which means it was made before ca.crt existed, and the
#     certificate was made by gen-certs.sh (its issuer is the Doppler local CA).
# Generating again also replaces the CA, so replicas that trust the old ca.crt
# must be given the new one. A certificate that gen-certs.sh did not make is
# never replaced.
# Whether tls.crt covers a name. OpenSSL compares the names itself, so an IPv6
# address matches in any notation (it prints them expanded).
cert_covers() {
  case "$1" in
    *:*|[0-9]*.[0-9]*.[0-9]*.[0-9]*)
      openssl x509 -in "$cert_dir/tls.crt" -noout -checkip "$1" 2>/dev/null |
        grep -q "does match" ;;
    *)
      openssl x509 -in "$cert_dir/tls.crt" -noout -checkhost "$1" 2>/dev/null |
        grep -q "does match" ;;
  esac
}
made_by_gen_certs() {
  openssl x509 -in "$cert_dir/tls.crt" -noout -issuer 2>/dev/null |
    grep -q "Doppler local CA"
}
regenerate=0
if [ ! -f "$cert_dir/tls.crt" ] || [ ! -f "$cert_dir/tls.key" ]; then
  regenerate=1
elif [ ! -f "$cert_dir/ca.crt" ]; then
  if made_by_gen_certs; then
    echo "The certificate was made before ca.crt existed; generating a new certificate and CA."
    echo "Clients and replicas that trusted the old certificate must be given the new one."
    regenerate=1
  else
    echo "warning: $cert_dir/ca.crt is missing and tls.crt was not made by gen-certs.sh; leaving it as it is."
    echo "Replicas that copy from this instance need its CA as sync.ca_file."
  fi
fi
if [ "$regenerate" -eq 0 ] && [ -n "${DOPPLER_TLS_NAMES:-}" ] && [ -f "$cert_dir/tls.crt" ]; then
  for name in $(printf '%s' "$DOPPLER_TLS_NAMES" | tr ',' ' '); do
    if ! cert_covers "$name"; then
      echo "The certificate does not cover $name; generating a new one..."
      regenerate=1
      break
    fi
  done
fi
if [ "$regenerate" -eq 1 ]; then
  echo "Generating TLS certificate..."
  DOPPLER_TLS_NAMES=${DOPPLER_TLS_NAMES:-} sh "$stage/scripts/gen-certs.sh" "$cert_dir"
fi

# Replica mode: the sync block of the config points at the master. Settings are
# checked by set-replica.sh before anything in the config changes.
# A token in a file keeps it out of the command line and the shell history.
if [ -n "${DOPPLER_SYNC_TOKEN_FILE:-}" ]; then
  [ -f "$DOPPLER_SYNC_TOKEN_FILE" ] || fail "DOPPLER_SYNC_TOKEN_FILE: no such file: $DOPPLER_SYNC_TOKEN_FILE"
  DOPPLER_SYNC_TOKEN=$(tr -d '\r\n' < "$DOPPLER_SYNC_TOKEN_FILE")
  export DOPPLER_SYNC_TOKEN
fi

replica=0
if [ -n "${DOPPLER_MASTER_URL:-}" ] || [ -n "${DOPPLER_SERVE_NAME:-}" ]; then
  replica=1
  [ -f "$stage/scripts/set-replica.sh" ] ||
    fail "this release does not include scripts/set-replica.sh; use a newer release for replicas"
  if [ -n "${DOPPLER_MASTER_URL:-}" ]; then
    [ -n "${DOPPLER_MASTER_PUBLIC_KEY:-}" ] || fail "DOPPLER_MASTER_PUBLIC_KEY is required with DOPPLER_MASTER_URL"
    [ -n "${DOPPLER_SYNC_TOKEN:-}" ] || fail "DOPPLER_SYNC_TOKEN is required with DOPPLER_MASTER_URL"
    if [ -n "${DOPPLER_MASTER_CA:-}" ]; then
      [ -f "$DOPPLER_MASTER_CA" ] || fail "DOPPLER_MASTER_CA: no such file: $DOPPLER_MASTER_CA"
      install -m 0644 "$DOPPLER_MASTER_CA" "$conf_dir/master-ca.crt"
      DOPPLER_MASTER_CA=$conf_dir/master-ca.crt
      export DOPPLER_MASTER_CA
    fi
    echo "Configuring replica of $DOPPLER_MASTER_URL..."
  else
    echo "Adding served replica $DOPPLER_SERVE_NAME..."
  fi
  DOPPLER_MASTER_URL=${DOPPLER_MASTER_URL:-} \
    DOPPLER_MASTER_PUBLIC_KEY=${DOPPLER_MASTER_PUBLIC_KEY:-} \
    DOPPLER_SYNC_TOKEN=${DOPPLER_SYNC_TOKEN:-} \
    DOPPLER_SERVE_NAME=${DOPPLER_SERVE_NAME:-} \
    DOPPLER_SERVE_TOKEN_SHA256=${DOPPLER_SERVE_TOKEN_SHA256:-} \
    sh "$stage/scripts/set-replica.sh" "$conf_dir/config.yml"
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

# Metrics on loopback unless metrics_addr already has a value. Local tools can
# scrape them; to scrape from another machine, set metrics_addr to 0.0.0.0:9100
# and restrict it with a firewall or metrics_allow.
if ! grep -Eq '^metrics_addr: *"?[^" #]' "$config"; then
  set_key metrics_addr "$config" "127.0.0.1:9100"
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
if [ "$replica" -eq 1 ]; then
  # Where the replica keeps the last snapshot it accepted, so it can restart
  # without the master.
  mkdir -p /var/lib/$app
  chown "$app": /var/lib/$app
  chmod 0750 /var/lib/$app
fi

echo "Starting $app service..."
systemctl daemon-reload
systemctl enable "$app" >/dev/null
systemctl start "$app"
systemctl --no-pager status "$app" || true

echo
echo "$app is installed. Proxy PAC: https://<host>:5443/proxy.pac"
if [ "$replica" -eq 1 ]; then
  echo "Replica settings are in $conf_dir/config.yml. Check it with: journalctl -u $app -n 20"
fi
