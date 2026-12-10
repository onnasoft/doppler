#!/bin/sh
# Makes a Doppler configuration file a replica and, optionally, lets it serve
# copies to other replicas. It writes the top-level sync block.
#
# Usage:
#   set-replica.sh CONFIG_FILE
#
# Environment:
#   DOPPLER_MASTER_URL         snapshot URL of a source, e.g.
#                              https://master.example.com:5443/config.
#                              Makes this instance a replica. Required unless
#                              DOPPLER_SERVE_NAME is set.
#   DOPPLER_MASTER_PUBLIC_KEY  the master's public key (base64, from master.pub).
#                              Required with DOPPLER_MASTER_URL.
#   DOPPLER_SYNC_TOKEN         this replica's token (from: snapshot token -name NAME).
#                              Required with DOPPLER_MASTER_URL.
#   DOPPLER_MASTER_CA          optional: path of the master's CA certificate on
#                              this machine, when the master uses a private CA
#   DOPPLER_STATE_FILE         optional: default /var/lib/doppler/snapshot.json
#   DOPPLER_SERVE_NAME         optional: name of a replica this instance serves
#   DOPPLER_SERVE_TOKEN_SHA256 optional: SHA-256 of that replica's token, in hex
#                              (64 characters). Use it with DOPPLER_SERVE_NAME.
#
# Adding a served replica needs no master settings: run the script with only
# DOPPLER_SERVE_NAME and DOPPLER_SERVE_TOKEN_SHA256 on a config that is already
# a replica. The sync block is rewritten with its other settings unchanged.
#
# A block with sources is a replica, and its sync.replicas list is kept. A block
# with sync.replicas and no sources belongs to a master, so it is not touched:
# edit it by hand.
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
serve_name=${DOPPLER_SERVE_NAME:-}
serve_hash=${DOPPLER_SERVE_TOKEN_SHA256:-}

if [ -n "$serve_name$serve_hash" ]; then
  printf '%s' "$serve_name" | grep -Eq '^[A-Za-z0-9_.-]{1,64}$' ||
    fail "DOPPLER_SERVE_NAME must be 1 to 64 letters, digits, '.', '_' or '-'"
  printf '%s' "$serve_hash" | grep -Eq '^[0-9a-f]{64}$' ||
    fail "DOPPLER_SERVE_TOKEN_SHA256 must be the 64-character hex SHA-256 of the replica's token"
fi
if [ -z "$url" ] && [ -z "$serve_name" ]; then
  fail "set DOPPLER_MASTER_URL to configure a replica, or DOPPLER_SERVE_NAME and DOPPLER_SERVE_TOKEN_SHA256 to add a served replica"
fi

# Every value is written inside double quotes, so each one is checked against a
# strict pattern first. Nothing that could end the quote or add a key gets in.
if [ -n "$url" ]; then
  # A host name, an IPv4 address, or an IPv6 address in brackets, then an
  # optional port and the /config path.
  printf '%s' "$url" | grep -Eq '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?/config$' ||
    fail "DOPPLER_MASTER_URL must look like https://host:port/config, or https://[ipv6]:port/config"
  printf '%s' "$key" | grep -Eq '^[A-Za-z0-9+/]{43}=$' ||
    fail "DOPPLER_MASTER_PUBLIC_KEY must be the 44-character base64 key from master.pub"
  printf '%s' "$token" | grep -Eq '^[A-Za-z0-9_-]{32,}$' ||
    fail "DOPPLER_SYNC_TOKEN is missing or malformed"
  if [ -n "$ca" ]; then
    printf '%s' "$ca" | grep -Eq '^/[A-Za-z0-9._/-]+$' ||
      fail "DOPPLER_MASTER_CA must be an absolute path without spaces or quotes"
  fi
fi
printf '%s' "$state" | grep -Eq '^/[A-Za-z0-9._/-]+$' ||
  fail "DOPPLER_STATE_FILE must be an absolute path without spaces or quotes"

# The current sync block, without the "sync:" line.
old=$(awk '/^sync:/{f=1; next} /^[^ #\t]/{f=0} f' "$config")
has_sources=0
has_replicas=0
printf '%s\n' "$old" | grep -q '^  sources:' && has_sources=1
printf '%s\n' "$old" | grep -q '^  replicas:' && has_replicas=1

# A block with a replicas list and no sources is a master's configuration.
if [ "$has_replicas" -eq 1 ] && [ "$has_sources" -eq 0 ]; then
  fail "$config has sync.replicas (a master). Edit its sync block by hand."
fi
if [ -z "$url" ] && [ "$has_sources" -eq 0 ]; then
  fail "$config is not a replica yet; set DOPPLER_MASTER_URL first"
fi

# The settings of an existing replica block, without its replicas list and
# comments. Used when only a served replica is added.
header=$(printf '%s\n' "$old" | awk '
  /^  replicas:/ { skip = 1; next }
  /^  [^ ]/ { skip = 0 }
  skip && /^    / { next }
  /^ *#/ { next }
  { print }
')

# The served replicas, one per line, with the entry for serve_name replaced.
tmp=$(mktemp "$config.XXXXXX")
entries=$(mktemp "$config.XXXXXX")
trap 'rm -f "$entries" "$tmp"' EXIT INT TERM
printf '%s\n' "$old" | awk '
  /^  replicas:/ { f = 1; next }
  /^  [^ ]/ { f = 0 }
  f && /^    [^ ]/ { print }
' | awk -v p="    $serve_name:" -v skipname="$serve_name" '
  skipname == "" || index($0, p) != 1 { print }
' > "$entries"
if [ -n "$serve_name" ]; then
  printf '    %s: "%s"\n' "$serve_name" "$serve_hash" >> "$entries"
fi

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
  if [ -n "$url" ]; then
    echo "  sources:"
    echo "    - \"$url\""
    echo "  public_key: \"$key\""
    echo "  token: \"$token\""
    echo "  poll_seconds: 60"
    echo "  state_file: \"$state\""
    if [ -n "$ca" ]; then
      echo "  ca_file: \"$ca\""
    fi
  else
    printf '%s\n' "$header"
  fi
  if [ -s "$entries" ]; then
    echo "  replicas:"
    cat "$entries"
  fi
} >> "$tmp"

chmod --reference="$config" "$tmp" 2>/dev/null || chmod 0640 "$tmp"
# Keep the owner of the file being replaced, so the service can still read it.
# This needs root; without it the owner stays as it was.
chown --reference="$config" "$tmp" 2>/dev/null || true
mv "$tmp" "$config"
rm -f "$entries"
trap - EXIT INT TERM
if [ -n "$url" ]; then
  echo "replica: sync block written to $config"
fi
if [ -n "$serve_name" ]; then
  echo "replica: serving copies to $serve_name in $config"
fi
