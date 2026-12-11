#!/bin/sh
# End-to-end test in systemd containers. Needs docker and python3.
#
# Topology: master -> replica A -> replica B. Each instance is installed from
# this checkout with install.sh in source mode, so the code under test is the
# code in the working tree. A serves copies to B, and the tokens come from files.
#
# Checks:
#   1. version 1 reaches A, and B through A
#   2. B enforces the policy through its TLS listener, with a login
#   3. with the master and A stopped, B restarts and restores version 1 from disk
#   4. B, offline during a key rotation, follows it when it comes back
#   5. a version published after the rotation reaches A and B
#   6. with auth on, B blocks an IP after max_failures bad logins (also for the
#      correct password), and another IP is not blocked
#   7. load: 1000 requests through B, 20 in parallel, to a target on the master's
#      network; under 1 % errors and p95 under 500 ms
#   8. a real Chromium, trusting B's CA and using B as its HTTPS proxy, loads the
#      target; a host outside the ACL does not load
#   9. the Doppler Proxy extension, loaded in that Chromium, loads the target with
#      its saved login, refuses a wrong password, and sets the proxy back to direct
#      when disconnected (needs node 22 or later on the host)
#  10. Firefox ESR, through Marionette, runs the same extension checks, plus a
#      fresh profile with the wrong password and the settings page's permission notice
#  11. CONNECT-UDP over HTTP/3 on B's UDP 443: a datagram reaches a UDP echo on the
#      master and comes back; a host outside the ACL gets 403; no or a wrong
#      password gets 407
#  12. vpn mode (root setting): TLS on 443 for the proxy with the real client address,
#      other names relayed to a fallback, the private address refused
#
# Everything the script starts is removed when it exits.
#
# Usage: test/containers/run.sh
#        DOPPLER_TEST_RELEASE=v0.1.3 test/containers/run.sh
#
# With DOPPLER_TEST_RELEASE set, the doppler binary on all three containers is
# the published release of that tag (install.sh downloads it). The snapshot
# tool, which the release does not ship, is built from that tag's source.
# install.sh itself still comes from the checkout.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
image=doppler-e2e
release=${DOPPLER_TEST_RELEASE:-}
net=doppler-e2e-net
M=doppler-e2e-master
A=doppler-e2e-a
B=doppler-e2e-b
C=doppler-e2e-browser
F=doppler-e2e-browser-fresh
FF=doppler-e2e-firefox
FFF=doppler-e2e-firefox-fresh
FFW=doppler-e2e-firefox-warn
tmp=$(mktemp -d)
fails=0

cleanup() {
  for n in $M $A $B $C $F $FF $FFF $FFW; do docker rm -f "$n" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }

# wait_for CONTAINER TEXT SECONDS: succeeds when the service log has TEXT.
wait_for() {
  i=0
  while [ "$i" -lt "$3" ]; do
    if docker exec "$1" sh -c "journalctl -u doppler --no-pager | grep -q '$2'" 2>/dev/null; then
      return 0
    fi
    sleep 2
    i=$((i + 2))
  done
  return 1
}

# install_source CONTAINER [VAR=VALUE...]: runs install.sh from the checkout.
install_source() {
  c=$1
  shift
  if [ -n "$release" ]; then
    set -- "DOPPLER_VERSION=$release" "$@"
  fi
  docker exec "$c" env "$@" sh -c 'cd /tmp/src && sh install.sh > /tmp/install.log 2>&1' ||
    { docker exec "$c" tail -20 /tmp/install.log; return 1; }
}

# edit_config CONTAINER PYTHON_EXPR: rewrites /etc/doppler/config.yml. The
# expression gets the file text as s and must return the new text.
edit_config() {
  docker cp "$1:/etc/doppler/config.yml" "$tmp/cfg.$1"
  python3 -c "import sys; p=sys.argv[1]; s=open(p).read(); open(p,'w').write($2)" "$tmp/cfg.$1"
  docker cp "$tmp/cfg.$1" "$1:/etc/doppler/config.yml"
  docker exec "$1" sh -c 'chown doppler:nogroup /etc/doppler/config.yml && chmod 640 /etc/doppler/config.yml'
}

token() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='; }
hash() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

echo "Building the test image..."
docker build -q -t "$image" "$here" >/dev/null

docker network create "$net" >/dev/null
for n in $M $A $B; do
  docker run -d --name "$n" --hostname "$n" --network "$net" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$image" >/dev/null
done
sleep 6

tar --exclude=.git --exclude=dist --exclude=certs --exclude=config.yml -C "$repo" -cf "$tmp/src.tar" .
for n in $M $A $B; do
  docker cp "$tmp/src.tar" "$n:/tmp/src.tar"
  docker exec "$n" sh -c 'mkdir -p /tmp/src && tar -xf /tmp/src.tar -C /tmp/src'
done
# Source for the snapshot tool: the checkout, or the release tag's tree.
snapdir=/tmp/src
if [ -n "$release" ]; then
  git -C "$repo" archive --format=tar "$release" > "$tmp/snap.tar"
  docker cp "$tmp/snap.tar" "$M:/tmp/snap.tar"
  docker exec "$M" sh -c 'mkdir -p /tmp/snap && tar -xf /tmp/snap.tar -C /tmp/snap'
  snapdir=/tmp/snap
fi

# Tokens and the served-replica hash for B, made here and handed over as files.
token_a=$(token)
token_b=$(token)
printf '%s\n' "$token_a" > "$tmp/token-a"
printf '%s\n' "$token_b" > "$tmp/token-b"
docker cp "$tmp/token-a" "$A:/tmp/token-a"
docker cp "$tmp/token-b" "$B:/tmp/token-b"
hash_a=$(hash "$token_a")
hash_b=$(hash "$token_b")

echo "Installing the master${release:+ from release $release}..."
install_source $M DOPPLER_TLS_NAMES=$M || exit 1
docker exec $M sh -c "cd $snapdir && go build -o /usr/local/bin/snapshot ./cmd/snapshot"
docker exec $M snapshot keygen -dir /etc/doppler/master >/dev/null
pub=$(docker exec $M cat /etc/doppler/master/master.pub)
cat > "$tmp/shared.yml" <<'EOF2'
ACL:
  default: block
  permit:
    - "example.com"
EOF2
docker cp "$tmp/shared.yml" "$M:/tmp/shared.yml"
cat > "$tmp/sync-master.yml" <<EOF2
sync:
  listen: ":5444"
  snapshot_file: "/etc/doppler/snapshot.json"
  replicas:
    replica-a: "$hash_a"
EOF2
docker cp "$tmp/sync-master.yml" "$M:/tmp/sync-master.yml"
docker exec $M sh -c 'cat /tmp/sync-master.yml >> /etc/doppler/config.yml'
docker exec $M snapshot publish -key /etc/doppler/master/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
docker exec $M systemctl restart doppler
docker exec $M sh -c 'cat /etc/doppler/certs/ca.crt' > "$tmp/master-ca.crt"
docker cp "$tmp/master-ca.crt" "$A:/tmp/master-ca.crt"
docker cp "$tmp/master-ca.crt" "$B:/tmp/master-ca.crt"

echo "Installing replica A..."
install_source $A DOPPLER_MASTER_URL=https://$M:5444/config DOPPLER_MASTER_PUBLIC_KEY="$pub" \
  DOPPLER_SYNC_TOKEN_FILE=/tmp/token-a DOPPLER_MASTER_CA=/tmp/master-ca.crt DOPPLER_TLS_NAMES=$A || exit 1
# A serves copies, so it needs a sync listener, and B's hash in its list.
# Match the real key at the start of a line, not the commented example "# sync:".
edit_config $A "s.replace('\nsync:\n', '\nsync:\n  listen: \":5444\"\n', 1)"
install_source $A DOPPLER_SERVE_NAME=replica-b DOPPLER_SERVE_TOKEN_SHA256=$hash_b || exit 1
docker exec $A systemctl restart doppler

echo "Installing replica B..."
docker exec $A sh -c 'cat /etc/doppler/certs/ca.crt' > "$tmp/a-ca.crt"
docker cp "$tmp/a-ca.crt" "$B:/tmp/a-ca.crt"
install_source $B DOPPLER_MASTER_URL=https://$A:5444/config DOPPLER_MASTER_PUBLIC_KEY="$pub" \
  DOPPLER_SYNC_TOKEN_FILE=/tmp/token-b DOPPLER_MASTER_CA=/tmp/a-ca.crt DOPPLER_TLS_NAMES=$B || exit 1

echo "Checks"
if wait_for $A "applied version 1 from" 120; then pass "1a A applied version 1"; else fail "1a A applied version 1"; fi
if wait_for $B "applied version 1 from" 120; then pass "1b B applied version 1 through A"; else fail "1b B applied version 1 through A"; fi

if [ "$(docker exec $B sh -c 'curl -s -o /dev/null -w %{http_code} -x http://127.0.0.1:5000 --max-time 15 http://example.com/')" = 200 ]; then
  pass "2a B allows example.com"; else fail "2a B allows example.com"; fi
if [ "$(docker exec $B sh -c 'curl -s -o /dev/null -w %{http_code} -x http://127.0.0.1:5000 --max-time 15 http://other.test/')" = 403 ]; then
  pass "2b B blocks other.test"; else fail "2b B blocks other.test"; fi

docker exec $M systemctl stop doppler
docker exec $A systemctl stop doppler
docker exec $B systemctl restart doppler
if wait_for $B "restored version 1 from" 30; then pass "3 B restored version 1 with the master and A down"; else fail "3 B restored version 1 with the master and A down"; fi
docker exec $M systemctl start doppler
docker exec $A systemctl start doppler

# Rotation: B goes offline, the master rotates to a new key, and publishes under it.
docker exec $B systemctl stop doppler
docker exec $M snapshot keygen -dir /etc/doppler/master-k2 >/dev/null
docker exec $M snapshot publish -key /etc/doppler/master/master.key -next /etc/doppler/master-k2/master.pub \
  -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
printf '# after rotation\n' >> "$tmp/shared.yml"
docker cp "$tmp/shared.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $A "applied version 3 from" 120; then pass "4a A followed the rotation (version 3)"; else fail "4a A followed the rotation (version 3)"; fi
docker exec $B systemctl start doppler
if wait_for $B "applied version 3 from" 120; then pass "4b B followed the rotation while offline"; else fail "4b B followed the rotation while offline"; fi

printf '# after rotation, version 4\n' >> "$tmp/shared.yml"
docker cp "$tmp/shared.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $A "applied version 4 from" 120 && wait_for $B "applied version 4 from" 120; then
  pass "5 version 4 published under the new key reached A and B"
else
  fail "5 version 4 published under the new key reached A and B"
fi

# Lockout: publish a configuration with auth, then check B's brute-force block.
# Blocking is per instance and per client IP, so the master (another IP) is not
# blocked by B's failures.
docker exec $M sh -c "cd $snapdir && go build -o /usr/local/bin/hashpw ./cmd/hashpw"
pw='Correct-horse-42!'
hash_pw=$(docker exec $M sh -c "printf '%s\n' '$pw' | hashpw -c /etc/doppler/config.yml")
cat > "$tmp/shared-auth.yml" <<EOF2
ACL:
  default: block
  permit:
    - "example.com"
auth:
  enabled: true
  max_failures: 5
  users:
    tester: "$hash_pw"
EOF2
docker cp "$tmp/shared-auth.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $B "applied version 5 from" 120; then pass "6a B applied version 5 (auth enabled)"; else fail "6a B applied version 5 (auth enabled)"; fi

# proxy_code CONTAINER PASSWORD: the status B's TLS proxy returns for tester.
proxy_code() {
  docker exec "$1" curl -s -o /dev/null -w '%{http_code}' --max-time 15 \
    --proxy https://127.0.0.1:5443 --proxy-cacert /etc/doppler/certs/ca.crt \
    -U "tester:$2" http://example.com/
}
bad=""
for i in 1 2 3 4 5; do bad="$bad $(proxy_code $B wrong-password)"; done
if [ "$bad" = " 407 407 407 407 407" ]; then pass "6b five bad logins from B's view each get 407"; else fail "6b five bad logins from B's view each get 407 (got:$bad)"; fi
blocked=$(proxy_code $B "$pw")
if [ "$blocked" != 200 ]; then pass "6c correct password from the blocked IP is refused (status $blocked)"; else fail "6c correct password from the blocked IP is refused (status $blocked)"; fi
# The master is another client IP. --proxy-insecure: B's certificate names B, not the master's view of it.
other=$(docker exec $M curl -s -o /dev/null -w '%{http_code}' --max-time 15 --proxy-insecure \
  --proxy https://$B:5443 -U "tester:$pw" http://example.com/)
if [ "$other" = 200 ]; then pass "6d correct password from another IP is accepted"; else fail "6d correct password from another IP is accepted (status $other)"; fi

# Load: B proxies to a target on the master's network. Its ACL permits the
# master by name. Auth is off in this version, so the load is not blocked.
docker exec -d $M sh -c 'mkdir -p /srv/load && printf "doppler load target\n" > /srv/load/index.html && cd /srv/load && exec python3 -m http.server 8000 --bind 0.0.0.0'
sleep 2
cat > "$tmp/shared-target.yml" <<EOF2
ACL:
  default: block
  permit:
    - "example.com"
    - "$M"
EOF2
docker cp "$tmp/shared-target.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $B "applied version 6 from" 120; then pass "7a B applied version 6 (target permitted)"; else fail "7a B applied version 6 (target permitted)"; fi
docker exec $B sh -c "curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:5000 --max-time 15 http://$M:8000/index.html" > "$tmp/probe" || true
if [ "$(cat "$tmp/probe")" = 200 ]; then pass "7b B reaches the target through its proxy"; else fail "7b B reaches the target through its proxy (status $(cat "$tmp/probe"))"; fi

load=$(docker exec $B sh -c "seq 1000 | xargs -P 20 -I{} curl -s -o /dev/null -w '%{http_code} %{time_total}\n' --max-time 10 -x http://127.0.0.1:5000 http://$M:8000/index.html")
stats=$(printf '%s\n' "$load" | python3 -c '
import sys, math
rows = [l.split() for l in sys.stdin if l.strip()]
times = sorted(float(r[1]) for r in rows)
errors = sum(1 for r in rows if r[0] != "200")
p95 = times[math.ceil(0.95 * len(times)) - 1] if times else 0
print(len(rows), errors, round(p95 * 1000))
')
set -- $stats
echo "load: $1 requests, $2 errors, p95 $3 ms (20 in parallel)"
if [ "$1" = 1000 ] && [ $(( $2 * 100 )) -lt $1 ]; then pass "7c error rate under 1%"; else fail "7c error rate under 1% ($2 of $1)"; fi
if [ "$3" -lt 500 ]; then pass "7d p95 under 500 ms ($3 ms)"; else fail "7d p95 under 500 ms ($3 ms)"; fi

# Browser: a real Chromium in its own container, using B as its HTTPS proxy and
# trusting B's CA. The target page must load; a host outside the ACL must not.
docker run -d --name $C --network $net -p 127.0.0.1::9223 --entrypoint sleep "$image" infinity >/dev/null
docker exec $B sh -c 'cat /etc/doppler/certs/ca.crt' > "$tmp/b-ca.crt"
docker cp "$tmp/b-ca.crt" "$C:/tmp/b-ca.crt"
docker exec $C sh -c 'mkdir -p $HOME/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -N --empty-password && certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n doppler -i /tmp/b-ca.crt'
browse() {
  docker exec $C chromium --headless --no-sandbox --disable-gpu --proxy-server="https://$B:5443" \
    --dump-dom "$1" 2>/dev/null || true
}
if browse "http://$M:8000/index.html" | grep -q "doppler load target"; then pass "8a Chromium loads the target through B"; else fail "8a Chromium loads the target through B"; fi
if browse "http://other.test/" | grep -q "doppler load target"; then fail "8b Chromium does not reach a host outside the ACL"; else pass "8b Chromium does not reach a host outside the ACL"; fi

# Extension: the Doppler Proxy extension in Chromium. It gets a PAC URL and a
# login from the test; the checks run through DevTools from the host.
# browser_start NAME starts Chromium with the extension in a container that
# already trusts B's CA, and prints the host port of its DevTools endpoint.
browser_start() {
  docker cp "$repo/extension/chrome" "$1:/tmp/ext"
  docker exec -d "$1" chromium --headless=new --no-sandbox --disable-gpu \
    --remote-debugging-port=9222 --remote-debugging-address=0.0.0.0 --load-extension=/tmp/ext about:blank
  # Chromium listens on 127.0.0.1 only, so socat forwards 9223 to it for the host.
  docker exec -d "$1" socat TCP-LISTEN:9223,fork,reuseaddr TCP:127.0.0.1:9222
  for i in $(seq 30); do docker exec "$1" curl -s -o /dev/null http://127.0.0.1:9222/json/version && break; sleep 1; done
  port=$(docker port "$1" 9223 | head -1)
  echo "${port##*:}"
}
# cdp_check PORT [ONLYBAD]: runs extension-check.mjs against a browser.
cdp_check() {
  CDP=http://127.0.0.1:$1 PAC=https://$B:5443/proxy.pac USER=tester PASS="$pw" BADPASS=wrong-password \
    GOOD="http://$M:8000/index.html" OTHER=http://other.test/ MARKER="doppler load target" ONLYBAD="${2:-}" \
    node "$here/extension-check.mjs"
}

cat > "$tmp/shared-login.yml" <<EOF2
ACL:
  default: block
  permit:
    - "example.com"
    - "$M"
auth:
  enabled: true
  max_failures: 5
  users:
    tester: "$hash_pw"
EOF2
docker cp "$tmp/shared-login.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $B "applied version 7 from" 120; then pass "9a B applied version 7 (login required)"; else fail "9a B applied version 7 (login required)"; fi
# C runs the login, the ACL and the disconnect checks.
cdp_port=$(browser_start $C)
if cdp_check "$cdp_port"; then pass "9b extension: login, ACL and disconnect checks pass"; else fail "9b extension: login, ACL and disconnect checks pass"; fi

# A fresh browser that only ever had the wrong password must refuse the target.
docker run -d --name $F --network $net -p 127.0.0.1::9223 --entrypoint sleep "$image" infinity >/dev/null
docker cp "$tmp/b-ca.crt" "$F:/tmp/b-ca.crt"
docker exec $F sh -c 'mkdir -p $HOME/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -N --empty-password && certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n doppler -i /tmp/b-ca.crt'
fresh_port=$(browser_start $F)
if cdp_check "$fresh_port" 1; then pass "9c extension, fresh browser: a wrong password is refused"; else fail "9c extension, fresh browser: a wrong password is refused"; fi

# CONNECT-UDP: B serves HTTP/3 on UDP 443 with a restart (connect_udp_addr needs
# one). The client runs in the master's container, against a UDP echo there.
echo "Enabling CONNECT-UDP on B..."
edit_config $B "s.replace('public_host: \"\"', 'public_host: \"$B\"') + '\nconnect_udp_addr: \"0.0.0.0:443\"\n'"
docker exec $B systemctl restart doppler
if wait_for $B "CONNECT-UDP (HTTP/3) listening" 60; then pass "11a B listens for CONNECT-UDP on UDP 443"; else fail "11a B listens for CONNECT-UDP on UDP 443"; fi
if wait_for $B "restored version 7 from" 60; then :; else echo "note: B did not report restoring version 7 after the restart"; fi

cat > "$tmp/udp-echo.py" <<'PYEOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    data, addr = s.recvfrom(2048)
    s.sendto(data, addr)
PYEOF
docker cp "$tmp/udp-echo.py" "$M:/tmp/udp-echo.py"
docker exec -d $M python3 /tmp/udp-echo.py 9999
sleep 1
(cd "$repo" && go build -o "$tmp/udpcheck" ./cmd/udpcheck) || exit 1
docker cp "$tmp/udpcheck" "$M:/tmp/udpcheck"
docker cp "$tmp/b-ca.crt" "$M:/tmp/b-ca.crt"

# udp_check TARGET [USER:PASSWORD]: one tunnel from the master through B.
udp_check() {
  docker exec "$M" /tmp/udpcheck -ca /tmp/b-ca.crt -server "$B:443" -target "$1" ${2:+-auth "$2"}
}
out=$(udp_check "$M:9999" "tester:$pw" || true)
if printf '%s\n' "$out" | grep -q "echo=ok"; then pass "11b a datagram reaches the target through B and comes back"; else fail "11b a datagram reaches the target through B and comes back ($out)"; fi
out=$(udp_check "other.test:9999" "tester:$pw" || true)
if printf '%s\n' "$out" | grep -q "status=403"; then pass "11c a host outside the ACL is refused (403)"; else fail "11c a host outside the ACL is refused (403) ($out)"; fi
out=$(udp_check "$M:9999" "tester:wrong-password" || true)
if printf '%s\n' "$out" | grep -q "status=407"; then pass "11d a wrong password is refused (407)"; else fail "11d a wrong password is refused (407) ($out)"; fi
out=$(udp_check "$M:9999" || true)
if printf '%s\n' "$out" | grep -q "status=407"; then pass "11e no credentials is refused (407)"; else fail "11e no credentials is refused (407) ($out)"; fi

# Firefox: the extension in Firefox ESR, driven through Marionette inside the
# container. FF runs the login, ACL and disconnect checks; FFF is a fresh
# profile that only has the wrong password.
python3 - "$repo/extension/firefox" "$tmp/ext.xpi" <<'PYEOF'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(os.listdir(src)):
        z.write(os.path.join(src, f), f)
PYEOF
ca_b64=$(openssl x509 -in "$tmp/b-ca.crt" -outform DER | base64 -w0)

ff_run() { # NAME ONLYBAD [WARN]: starts Firefox in NAME and runs the driver; returns its status
  docker run -d --name "$1" --network "$net" --entrypoint sleep "$image" infinity >/dev/null
  docker exec "$1" mkdir -p /tmp/ff
  docker cp "$tmp/ext.xpi" "$1:/tmp/ff/ext.xpi"
  docker cp "$here/firefox/mt.py" "$1:/tmp/ff/mt.py"
  docker cp "$here/firefox/firefox-check.py" "$1:/tmp/ff/firefox-check.py"
  docker exec -d "$1" sh -c 'mkdir -p /tmp/ffprof && exec firefox-esr --headless --no-remote --profile /tmp/ffprof --marionette -remote-allow-system-access about:blank'
  for i in $(seq 60); do docker exec "$1" python3 -c "import socket; socket.create_connection(('127.0.0.1', 2828), 1)" 2>/dev/null && break; sleep 1; done
  docker exec -e PAC="https://$B:5443/proxy.pac" -e USER=tester -e PASS="$pw" -e BADPASS=wrong-password \
    -e GOOD="http://$M:8000/index.html" -e OTHER=http://other.test/ -e MARKER="doppler load target" \
    -e CA_B64="$ca_b64" -e ONLYBAD="$2" -e WARN="${3:-}" "$1" timeout 300 python3 /tmp/ff/firefox-check.py
}
if ff_run $FF ""; then pass "10a extension in Firefox: login, ACL and disconnect checks pass"; else fail "10a extension in Firefox: login, ACL and disconnect checks pass"; fi
if ff_run $FFF 1; then pass "10b extension in fresh Firefox: a wrong password is refused"; else fail "10b extension in fresh Firefox: a wrong password is refused"; fi
# Without the private-window permission, Firefox refuses the proxy change, and the settings page must say how to fix it.
if ff_run $FFW "" 1; then pass "10c without the private-window permission, the settings page shows the steps"; else fail "10c without the private-window permission, the settings page shows the steps"; fi

# vpn mode: the node serves the proxy on TLS 443 for B's name, and relays every
# other connection, untouched, to a fallback web server on the same node. The
# plain listener is not started. The master's address is private, so with
# mode vpn it is refused even though its name is permitted.
cat > "$tmp/shared-vpn.yml" <<EOF2
ACL:
  default: block
  permit:
    - "example.com"
    - "$M"
auth:
  enabled: true
  max_failures: 6
  users:
    tester: "$hash_pw"
EOF2
docker cp "$tmp/shared-vpn.yml" "$M:/tmp/shared.yml"
docker exec $M snapshot publish -key /etc/doppler/master-k2/master.key -config /tmp/shared.yml -out /etc/doppler/snapshot.json >/dev/null
if wait_for $B "applied version 8 from" 120; then pass "12a B applied version 8 (login, ACL)"; else fail "12a B applied version 8 (login, ACL)"; fi

# The fallback: a small HTTPS server on 127.0.0.1:8443, with its own certificate.
cat > "$tmp/web.py" <<'PYEOF'
import http.server, ssl, os
os.chdir("/srv/web")
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/web.crt", "/tmp/web.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF
docker exec $B sh -c 'openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /tmp/web.key -out /tmp/web.crt -days 1 -subj /CN=web.test -addext "subjectAltName=DNS:web.test" >/dev/null 2>&1 && mkdir -p /srv/web && printf "fallback web page\n" > /srv/web/index.html'
docker cp "$tmp/web.py" "$B:/tmp/web.py"
docker exec -d $B python3 /tmp/web.py
sleep 2

# Switch B to vpn mode (a root setting): TLS on 443, plain listener off, fallback to the web server.
docker cp "$B:/etc/doppler/config.yml" "$tmp/cfg.vpn"
python3 - "$tmp/cfg.vpn" "$B" <<'PYEOF'
import sys
p, host = sys.argv[1], sys.argv[2]
s = open(p).read()
import re
s, n = re.subn(r'^tls_addr:.*$', 'tls_addr: "0.0.0.0:443"', s, flags=re.M)
if n != 1:
    sys.exit("tls_addr line not found")
s = s.replace('public_host: ""', 'public_host: "%s"' % host)
s += '\nmode: vpn\nfallback: "https://127.0.0.1:8443"\n'
open(p, 'w').write(s)
PYEOF
docker cp "$tmp/cfg.vpn" "$B:/etc/doppler/config.yml"
docker exec $B sh -c 'chown doppler:nogroup /etc/doppler/config.yml && chmod 640 /etc/doppler/config.yml'
docker exec $B systemctl restart doppler
if wait_for $B "vpn mode: TLS on" 60; then pass "12b B runs in vpn mode (TLS on 443, plain listener off)"; else fail "12b B runs in vpn mode (TLS on 443, plain listener off)"; fi

# The proxy answers for B's name through 443; the master is another client.
t0=$(docker exec $B date '+%Y-%m-%d %H:%M:%S' || true)
vpn_proxy=$(docker exec $M curl -s -o /dev/null -w '%{http_code}' --max-time 15 --proxy-insecure \
  --proxy https://$B:443 -U "tester:$pw" http://example.com/ || true)
if [ "$vpn_proxy" = 200 ]; then pass "12c the proxy answers on 443 for B's name (200)"; else fail "12c the proxy answers on 443 for B's name (status $vpn_proxy)"; fi

# Any other name reaches the fallback web server unchanged (passthrough).
b_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $B)
fallback=$(docker exec $M curl -s -k --max-time 15 --resolve "web.test:443:$b_ip" https://web.test/ || true)
if [ "$fallback" = "fallback web page" ]; then pass "12d another name on 443 is relayed to the fallback web server"; else fail "12d another name on 443 is relayed to the fallback web server (got: $fallback)"; fi

# The master's private address is refused even though its name is permitted.
vpn_intranet=$(docker exec $M curl -s -o /dev/null -w '%{http_code}' --max-time 15 --proxy-insecure \
  --proxy https://$B:443 -U "tester:$pw" "http://$M:8000/index.html" || true)
if [ "$vpn_intranet" = 403 ]; then pass "12e vpn mode: the master's private address is refused (403) though its name is permitted"; else fail "12e vpn mode: the master's private address is refused (403) though its name is permitted (status $vpn_intranet)"; fi

# The access log names the real client (the master), not a local relay.
seen=$(docker exec $B sh -c "journalctl -u doppler --no-pager --since '$t0'" || true)
master_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $M)
if printf '%s' "$seen" | grep -q "\"client\":\"$master_ip\"" && ! printf '%s' "$seen" | grep -q '"client":"127.0.0.1"'; then pass "12f the access log records the real client address ($master_ip), never 127.0.0.1"; else fail "12f the access log records the real client address (expected $master_ip)"; printf '%s\n' "$seen" | tail -3 | sed 's/^/  seen: /'; fi

out=$(udp_check "$M:9999" "tester:$pw" || true)
if printf '%s\n' "$out" | grep -q "status=403"; then pass "12g vpn mode: CONNECT-UDP to the private address is refused (403)"; else fail "12g vpn mode: CONNECT-UDP to the private address is refused (403) ($out)"; fi

echo
if [ "$fails" -eq 0 ]; then echo "All checks passed."; else echo "$fails check(s) failed."; fi
[ "$fails" -eq 0 ]
