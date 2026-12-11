#!/bin/sh
# Deploys the Doppler server with CONNECT-IP to a production host.
#
#   HOST=ubuntu@vpn.example.com ./deploy/deploy.sh          # build, deploy, verify
#   HOST=ubuntu@vpn.example.com ./deploy/deploy.sh --dry-run # build and print the plan
#
# What it does on the host (every change is backed up first):
#   1. copies the current binary, config and drop-ins to ~/backup-connectip-<time>/
#   2. uploads the new binary next to the live one and checks its hash
#   3. writes the TUN unit (doppler-tun), the NAT rules and the forwarding sysctl
#   4. adds connect_ip_pool and tun_name to the config if they are missing
#   5. installs the binary, restarts doppler, and checks that it serves the PAC
#      file and that the TUN device is up
#   6. if any check fails after the restart, restores the old binary, config and
#      drop-in, and restarts doppler again
#
# Requirements: SSH key access to HOST with passwordless sudo, Go 1.26 locally,
# and the host's public interface name (IFACE, default ens5).
#
# Variables:
#   HOST       required, user@host
#   PUBLIC_HOST  name clients use, for the PAC check (default: the part after @)
#   POOL       client address pool (default 10.66.0.0/24)
#   TUN        TUN interface name (default doppler0)
#   IFACE      public interface for NAT (default ens5)
#
# The script does not change the other services on the host. nginx and the
# fallback on 127.0.0.1:8444 are left as they are.
set -eu

fail() {
  echo "error: $*" >&2
  exit 1
}

dry_run=no
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=yes ;;
    *) fail "unknown argument: $arg (usage: HOST=user@host $0 [--dry-run])" ;;
  esac
done

[ -n "${HOST:-}" ] || fail "set HOST, for example HOST=ubuntu@vpn.example.com"
PUBLIC_HOST=${PUBLIC_HOST:-${HOST#*@}}
POOL=${POOL:-10.66.0.0/24}
TUN=${TUN:-doppler0}
IFACE=${IFACE:-ens5}

# The pool's first address is the server's own address on TUN.
case "$POOL" in
  */*) ;;
  *) fail "POOL must be a prefix, for example 10.66.0.0/24" ;;
esac
SERVER_ADDR=$(echo "$POOL" | awk -F/ '{split($1,a,"."); printf "%s.%s.%s.1/%s", a[1], a[2], a[3], $2}')

cd "$(dirname "$0")/.."

stamp=$(date +%Y%m%d%H%M%S)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "== plan"
echo "host:        $HOST (public name $PUBLIC_HOST)"
echo "pool:        $POOL, server address $SERVER_ADDR on $TUN"
echo "NAT out:     $IFACE"
echo "backup:      ~/backup-connectip-$stamp on the host"

if [ "$dry_run" = yes ]; then
  echo "dry run: nothing changed"
  exit 0
fi

echo "== build"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$work/doppler" .
local_hash=$(sha256sum "$work/doppler" | cut -c1-16)
echo "built doppler $local_hash"

echo "== upload"
scp -q "$work/doppler" "$HOST:/home/ubuntu/doppler-connectip-$stamp"
remote_hash=$(ssh "$HOST" "sha256sum /home/ubuntu/doppler-connectip-$stamp" | cut -c1-16)
[ "$local_hash" = "$remote_hash" ] || fail "uploaded binary hash differs ($remote_hash)"

echo "== install on $HOST"
# The remote part runs with the values as arguments. Nothing secret is passed.
ssh "$HOST" "bash -s -- $stamp $POOL $SERVER_ADDR $TUN $IFACE $PUBLIC_HOST" <<'REMOTE'
set -eu
stamp=$1; pool=$2; server_addr=$3; tun=$4; iface=$5; public_host=$6
new=/home/ubuntu/doppler-connectip-$stamp
backup=/home/ubuntu/backup-connectip-$stamp

say() { echo "  $*"; }

rollback() {
  echo "!! rolling back to $backup"
  sudo install -m 0755 "$backup/doppler" /usr/bin/doppler
  sudo install -m 0644 "$backup/config.yml" /etc/doppler/config.yml
  sudo rm -f /etc/systemd/system/doppler.service.d/zz-connect-ip.conf
  sudo systemctl daemon-reload
  sudo systemctl restart doppler || true
  echo "!! rollback done; check: systemctl status doppler"
}

# 1. backup
mkdir -p "$backup"
sudo cp -a /usr/bin/doppler /etc/doppler/config.yml "$backup/"
sudo cp -a /etc/systemd/system/doppler.service.d "$backup/dropins"
sudo chown -R ubuntu "$backup"
say "backup in $backup"

# 2. the TUN unit, NAT rules and forwarding
sudo tee /etc/doppler/nat.nft >/dev/null <<NFT
table ip doppler_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $pool oifname "$iface" masquerade
  }
}
NFT
sudo tee /etc/sysctl.d/90-doppler-forward.conf >/dev/null <<SYS
net.ipv4.ip_forward = 1
SYS
sudo tee /etc/systemd/system/doppler-tun.service >/dev/null <<UNIT
[Unit]
Description=Doppler CONNECT-IP network setup (TUN $tun and NAT)
Before=doppler.service
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c "ip link show $tun >/dev/null 2>&1 || ip tuntap add dev $tun mode tun user doppler"
ExecStart=/usr/sbin/ip addr replace $server_addr dev $tun
ExecStart=/usr/sbin/ip link set $tun up
ExecStart=/usr/sbin/sysctl -w net.ipv4.ip_forward=1
ExecStartPre=-/usr/sbin/nft delete table ip doppler_nat
ExecStart=/usr/sbin/nft -f /etc/doppler/nat.nft
ExecStop=/usr/sbin/nft delete table ip doppler_nat

[Install]
WantedBy=multi-user.target
UNIT
sudo sysctl -q --system >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable doppler-tun >/dev/null 2>&1
sudo systemctl start doppler-tun
say "tun unit: $(systemctl is-active doppler-tun), $tun $(ip -br addr show $tun | awk '{print $3}')"

# 3. the service: capabilities for the TUN, and the CONNECT-IP config keys
sudo tee /etc/systemd/system/doppler.service.d/zz-connect-ip.conf >/dev/null <<CONF
[Unit]
Requires=doppler-tun.service
After=doppler-tun.service

[Service]
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_SETGID CAP_SETUID CAP_SYS_RESOURCE CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CONF
if ! sudo grep -q '^connect_ip_pool:' /etc/doppler/config.yml; then
  sudo sed -i "/^connect_udp_addr:/a connect_ip_pool: \"$pool\"\ntun_name: \"$tun\"" /etc/doppler/config.yml
  say "config: added connect_ip_pool and tun_name"
else
  say "config: connect_ip_pool already set, left as is"
fi

# 4. the binary and the restart, then the checks
sudo install -m 0755 "$new" /usr/bin/doppler
sudo systemctl daemon-reload
sudo systemctl restart doppler
sleep 4

fail=""
systemctl is-active --quiet doppler || fail="doppler is not active"
ip link show "$tun" 2>/dev/null | grep -q LOWER_UP || fail="$tun has no carrier: doppler did not attach to it"
code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$public_host:443:127.0.0.1" "https://$public_host/proxy.pac" || echo 000)
[ "$code" = 200 ] || fail="PAC check on $public_host returned $code"

if [ -n "$fail" ]; then
  echo "!! check failed: $fail"
  rollback
  exit 1
fi
say "doppler active, $tun attached, PAC 200"
REMOTE

echo "== verified"
echo "Next: connect from the client with URL https://$PUBLIC_HOST/.well-known/masque/ip/ and check the log on the host."
