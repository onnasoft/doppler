#!/bin/sh
# Makes a Doppler configuration file a replica: it writes the top-level sync
# block that tells the instance where to fetch the signed configuration from.
#
# Usage:
#   set-replica.sh CONFIG_FILE
#
# Environment (all required unless marked optional):
#   DOPPLER_MASTER_URL         snapshot URL of a source, e.g.
#                              https://master.example.com:5443/config
#   DOPPLER_MASTER_PUBLIC_KEY  the master's public key (base64, from master.pub)
#   DOPPLER_SYNC_TOKEN         this replica's token (from: snapshot token -name NAME)
#   DOPPLER_MASTER_CA          optional: path of the master's CA certificate on
#                              this machine, when the master uses a private CA
#   DOPPLER_STATE_FILE         optional: default /var/lib/doppler/snapshot.json
#
# The sync block is replaced if it already exists. A block that also lists
# sync.replicas belongs to a master, so it is not touched: edit it by hand.
set -eu

fail() {
  echo "error: $*" >&2
  exit 1
}

[ $# -eq 1 ] || fail "usage: set-replica.sh CONFIG_FILE"
config=$1
[ -f "$config" ] || fail "no such file: $config"

url=${DOPPLER_MASTER_URL:-}
key=${DOPPLER_MASTER_PUBLIC_KEY:-}
token=${DOPPLER_SYNC_TOKEN:-}
ca=${DOPPLER_MASTER_CA:-}
state=${DOPPLER_STATE_FILE:-/var/lib/doppler/snapshot.json}

# Every value is written inside double quotes, so each one is checked against a
# strict pattern first. Nothing that could end the quote or add a key gets in.
printf '%s' "$url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?/config$' ||
  fail "DOPPLER_MASTER_URL must look like https://host:port/config"
printf '%s' "$key" | grep -Eq '^[A-Za-z0-9+/]{43}=$' ||
  fail "DOPPLER_MASTER_PUBLIC_KEY must be the 44-character base64 key from master.pub"
printf '%s' "$token" | grep -Eq '^[A-Za-z0-9_-]{32,}$' ||
  fail "DOPPLER_SYNC_TOKEN is missing or malformed"
if [ -n "$ca" ]; then
  printf '%s' "$ca" | grep -Eq '^/[A-Za-z0-9._/-]+$' ||
    fail "DOPPLER_MASTER_CA must be an absolute path without spaces or quotes"
fi
printf '%s' "$state" | grep -Eq '^/[A-Za-z0-9._/-]+$' ||
  fail "DOPPLER_STATE_FILE must be an absolute path without spaces or quotes"

# Refuse to edit a master's configuration: its sync block has a replicas list.
if awk '/^sync:/{in_sync=1; next} /^[^ #\t]/{in_sync=0} in_sync && /^  replicas:/{found=1} END{exit !found}' "$config"; then
  fail "$config has sync.replicas (a master). Edit its sync block by hand."
fi

tmp=$(mktemp "$config.XXXXXX")
trap 'rm -f "$tmp"' EXIT INT TERM

# Copy the file without its top-level sync block. The block ends at the next
# line that starts a top-level key; comment lines inside it are dropped too.
awk '
  /^sync:/ { skip = 1; next }
  skip && /^[^ #\t]/ { skip = 0 }
  !skip { print }
' "$config" > "$tmp"

{
  # Separate the block from what is above it, once.
  if [ -s "$tmp" ] && [ -n "$(tail -n 1 "$tmp")" ]; then
    echo ""
  fi
  echo "sync:"
  echo "  sources:"
  echo "    - \"$url\""
  echo "  public_key: \"$key\""
  echo "  token: \"$token\""
  echo "  poll_seconds: 60"
  echo "  state_file: \"$state\""
  if [ -n "$ca" ]; then
    echo "  ca_file: \"$ca\""
  fi
} >> "$tmp"

chmod --reference="$config" "$tmp" 2>/dev/null || chmod 0640 "$tmp"
mv "$tmp" "$config"
trap - EXIT INT TERM
echo "replica: sync block written to $config"
