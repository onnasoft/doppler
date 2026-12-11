# Doppler

[![Latest release](https://img.shields.io/github/v/release/onnasoft/doppler?label=latest)](https://github.com/onnasoft/doppler/releases/latest)

**A lightweight HTTP CONNECT proxy for controlled outbound network access.**

Doppler is an HTTP CONNECT proxy written in Go that allows administrators to control outbound connections through configurable domain and IP-based access policies.

It was originally conceived for environments where outbound network traffic needs to be restricted by default, allowing connections only to explicitly authorized destinations.

Doppler can also be used as a personal proxy to route internet traffic through a remote server, such as an AWS instance.

## Why Doppler?

In environments with strict network requirements, controlling outbound traffic is just as important as protecting incoming connections.

Applications may need access to specific external services while all other destinations remain restricted.

Doppler addresses this problem by providing a centralized proxy with configurable access rules.

Instead of relying exclusively on application-level restrictions, outbound connections can be evaluated against a centralized policy.

## Key Features

- **HTTP CONNECT proxy:** tunnels to remote destinations, plus plain HTTP and WebSocket forwarding.
- **Domain policies:** exact names, `*.example.com` wildcards, case-insensitive, trailing dot ignored, internationalized names.
- **IP policies:** single addresses and CIDR ranges, IPv4 and IPv6, with special-purpose ranges (loopback, private, link-local) blocked by default.
- **Explicit precedence:** block always wins; unresolvable names are denied; the default policy applies to everything else.
- **DNS-safe connections:** each name is resolved once, and the connection goes only to addresses that passed the policy.
- **Authentication:** bcrypt-hashed users, only accepted over TLS, with a per-IP lockout after repeated failures.
- **Limits:** concurrent connections, tunnel duration, idle timeout, header size, dial timeout, bandwidth per direction.
- **Access logs:** one structured JSON line per request, with the user, destination, resolved IPs, decision, reason, duration and bytes. Credentials are never logged.
- **Metrics:** Prometheus format on a separate listener, optionally restricted by client address.
- **Proxy auto-configuration:** serves a PAC file so browsers pick the proxy automatically.
- **Operations:** YAML configuration validated at startup, reloaded with `SIGHUP`, graceful shutdown that closes open tunnels, and an installer with systemd service.

## How It Works

Doppler acts as an intermediary between client applications and external destinations.

When a client requests a connection through the proxy using HTTP CONNECT, Doppler evaluates the requested destination against its access policies.

The proxy resolves the hostname, evaluates the hostname and its resolved IP addresses against the configured rules, and decides whether the connection should be established.

```text
Client Application
        |
        v
   Doppler Proxy
        |
        v
  Authentication
        |
        v
  Access Policies
        |
        +---- Block ----> Connection Rejected
        |
        +---- Permit ---> Destination Connection
                              |
                              v
                           Internet
```

## Access Control

Doppler supports three policy components:

- `permit`: destinations explicitly allowed.
- `block`: destinations explicitly denied.
- `defaultPolicy` (`ACL.default`): the decision applied when no rule matches. Use `block` for restrictive environments.

Configuration lives under `ACL` in `config.yml`:

```yaml
ACL:
  default: block
  permit:
    - example.com          # exact name only
    - "*.example.com"      # any subdomain of example.com
    - 203.0.113.10         # single IP address
    - 10.0.0.0/8          # CIDR range
  block:
    - "*.blocked.example"
    - 198.51.100.0/24
```

### Entry formats

| Entry | Matches |
|---|---|
| `example.com` | exactly `example.com`; **not** its subdomains |
| `*.example.com` | any subdomain at any depth (`a.example.com`, `a.b.example.com`); **not** `example.com` itself |
| `203.0.113.10` | that IP address |
| `10.0.0.0/8` | every address in the range (IPv4 or IPv6) |

Names are case-insensitive, a trailing dot is ignored, and internationalized names match their punycode form (`münchen.de` and `xn--mnchen-3ya.de` are the same name). A wildcard is only accepted as a leading `*.`; `*` alone matches nothing. A subdomain is never matched by an exact name, so list `example.com` and `*.example.com` both if you want the apex and its subdomains.

Name entries are compared with the requested hostname. Address entries (single IP or CIDR) are compared with **every address the hostname resolves to**, and with the address itself when the request is for an IP literal.

### Special-purpose addresses

With `block_special_ranges: true` (the default), addresses that are not meant to be reached through a public proxy are denied, even under `default: permit`:

- loopback (`127.0.0.0/8`, `::1`)
- private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`)
- link-local (`169.254/16`, `fe80::/10`), including cloud metadata endpoints such as `169.254.169.254`
- multicast, unspecified (`0.0.0.0`, `::`)
- reserved and documentation ranges (`100.64/10`, `240/4`, `192.0.2/24`, `198.51.100/24`, `203.0.113/24`, and similar)

A special address is allowed only when it is explicitly permitted by IP or CIDR (for example `permit: [127.0.0.1]`), or when the name it belongs to is explicitly permitted. Set `block_special_ranges: false` to turn this off.

### Intranet mode and VPN mode

`mode` is a root setting. It decides whether intranet addresses (private, loopback, link-local and other special-purpose ranges) can be reached:

```yaml
mode: vpn        # or "intranet", or leave empty
```

- **`vpn`**: a special-purpose address is always denied, even when it is permitted by IP, CIDR or name. `block_special_ranges` has no effect. The node also changes how it listens (see below).
- **`intranet`**: special-purpose addresses follow the normal ACL. They are reachable when the policy allows them.
- **empty** (default): the legacy behaviour, controlled by `block_special_ranges` (default `true`).

`mode` is local to each node. It is not part of the shared configuration, so each replica sets its own.

#### What changes in vpn mode

- The plain listener (`addr`) is not started. The proxy is served only over TLS.
- `tls_addr` (for example `0.0.0.0:443`) is shared with the fallback. The node reads the server name (SNI) of each TLS connection without decrypting it:
  - a connection for `public_host` goes to the proxy, which sees the **real client address**;
  - any other connection, including one without a name, is relayed unchanged to `fallback`.
- `fallback` is an `https://host:port` URL, for example `https://127.0.0.1:8443`. It is the web server that answers the other names. The node does not terminate those connections.
- `public_host`, `tls_addr`, `tls_cert`, `tls_key` and `fallback` are required.

```yaml
mode: vpn
public_host: vpn.example.com
tls_addr: "0.0.0.0:443"
tls_cert: /etc/doppler/certs/fullchain.pem
tls_key: /etc/doppler/certs/privkey.pem
fallback: "https://127.0.0.1:8443"
connect_udp_addr: "0.0.0.0:443"
```

Port 443 TCP and UDP belong to Doppler. Port 80 and the web server can stay where they are, with the web server on a loopback port that `fallback` names.

At startup, a `vpn` node logs each `permit` entry that names an intranet address, because that entry has no effect.

### Policy evaluation

Rules are evaluated in this order. The first matching step decides:

1. **Block on name:** the requested hostname matches a `block` entry → **deny**.
2. **Resolve once:** the hostname is resolved one time. The resolved addresses are used for every later check and for the connection.
3. **Block on address:** any resolved address matches a `block` entry (single IP or CIDR) → **deny**. This applies even when the name is permitted, and even when only one of several addresses is blocked.
4. **Permit on name:** the hostname matches a `permit` entry → **allow**.
5. **DNS failure:** the hostname cannot be resolved and was not allowed in step 4 → **deny**, regardless of `defaultPolicy`. Explicitly permitted names still go through, and the connection then fails with an error.
6. **Special-purpose address:** with `block_special_ranges` on, any resolved address in a special range that is not explicitly permitted by IP → **deny**.
7. **Permit on address:** any resolved address matches a `permit` entry → **allow**.
8. **Default:** otherwise `defaultPolicy` applies.

Block always beats permit. Connections are made only to the addresses that passed step 3, so DNS cannot answer differently between the check and the connection.

These rules apply to CONNECT tunnels, plain HTTP forwarding, and WebSocket requests.

**Limitations:** the decision is based on the DNS answer at request time. Hosts behind shared IPs (CDNs, load balancers) are matched by those shared addresses, so an address rule can block or allow more than one site. Test the policy against the destinations you care about before relying on it.

## Tunnel lifecycle

For CONNECT tunnels and WebSocket connections, Doppler:

- **Closes both sockets** when the tunnel ends, so a closed client also closes the destination connection, and the other way around.
- **Half-closes** when one side finishes sending: the peer sees EOF but can still send its reply.
- **Closes idle tunnels** after `idle_timeout` seconds with no traffic (default 300; `0` disables this).
- **Applies `limit` (KB/s) to each direction, per user.** All of a user's tunnels share the rate: two downloads together get the limit, not each one. Without a login, the client IP is the identity.
- **Connects only to the addresses the ACL approved** (see "Policy evaluation").
- **Does not use DNS TTL:** the decision is taken per request from the DNS answer at that moment. Doppler creates no firewall rules and keeps no address allowed or blocked after the request ends.
- **Does not reuse destination connections:** each CONNECT tunnel, and each forwarded HTTP request, opens its own connection to the destination, and closes it when the request ends. Nothing is pooled, so a connection approved for one request is never reused for another.
- **Shuts down cleanly:** on SIGINT or SIGTERM, Doppler refuses new tunnels, closes the open ones (both sides see the close), and then stops the HTTP listeners, waiting up to 5 seconds for in-flight requests.

Destination connection attempts time out after 10 seconds.

## Access logs

With `access_log: true` (the default), Doppler writes one JSON line per proxied request to stdout. Under systemd these lines go to the journal: `journalctl -u doppler -f`.

```json
{"time":"2026-11-25T23:58:01-05:00","event":"connect","client":"127.0.0.1","user":"julio","method":"CONNECT","dest":"example.com:443","resolved":["93.184.215.14"],"decision":"allow","reason":"permit_name","status":200,"duration_ms":5321,"bytes_up":1840,"bytes_down":9902}
{"time":"2026-11-25T23:58:09-05:00","event":"connect","client":"10.0.0.7","method":"CONNECT","dest":"blocked.example:443","decision":"deny","reason":"block_name","status":403,"duration_ms":0,"bytes_up":0,"bytes_down":0}
```

| Field | Meaning |
|---|---|
| `time` | When the request arrived (RFC 3339). |
| `event` | `connect`, `http`, `websocket`, or `unknown`. |
| `client` | Client IP address. |
| `user` | Authenticated user name, when auth is enabled. |
| `method`, `dest` | HTTP method and `host:port` requested. |
| `resolved` | IP addresses the name resolved to. |
| `decision` | `allow` or `deny`. |
| `reason` | Why: `permit_name`, `permit_address`, `block_name`, `block_address`, `special_range`, `dns_failure`, `default_permit`, `default_block`, `too_many_connections`, `tls_required`, `auth_missing`, `auth_blocked`, `auth_failed`, `upstream_error`, `internal_error`, `shutting_down`, `unsupported_request`. |
| `status` | HTTP status returned to the client. |
| `duration_ms` | Time from arrival to the end of the request or tunnel. |
| `bytes_up`, `bytes_down` | Bytes sent by the client and by the destination. |

Never logged: passwords, `Proxy-Authorization` headers, request paths, query strings, or payloads. Only the host of a forwarded HTTP request is recorded.

Failed logins and blocked IPs are also logged on the `[AUTH]` lines, regardless of `access_log`.

## Metrics

Metrics are served on their own HTTP listener, separate from the proxy ports, so a collector can scrape them without touching proxy traffic. The installer turns them on at `127.0.0.1:9100`, which only processes on the same machine can reach. Set `metrics_addr` to another address to change that. It is off when `metrics_addr` is empty, which is the case for a configuration written by hand:

```yaml
metrics_addr: ":9100"               # e.g. 0.0.0.0:9100 to accept scrapes from the network
metrics_allow:                       # optional: only these IPs or CIDR ranges may scrape
  - 10.0.0.0/8
```

`GET /metrics` returns counters in the Prometheus text format. With `metrics_allow` empty, any client that can reach `metrics_addr` can read them, so restrict the port with a firewall or with `metrics_allow`. Other paths return `404`.

| Metric | Labels | Meaning |
|---|---|---|
| `doppler_connections_active` | | Proxied connections in progress (gauge). |
| `doppler_requests_total` | `event` | Proxied requests: `connect`, `http`, `websocket`, `unknown`. |
| `doppler_decisions_total` | `decision`, `reason` | Allow and deny decisions, with the reason (see the access log reasons). DNS failures are `reason="dns_failure"`. |
| `doppler_auth_failures_total` | `reason` | Failed authentication: `auth_missing`, `auth_blocked`, `auth_failed`, `auth_requires_tls`. |
| `doppler_connection_errors_total` | `reason` | Errors connecting upstream or internally. |
| `doppler_bytes_total` | `direction` | Bytes transferred, `up` (client to destination) or `down`. |

Replicas (instances with `sync.sources`) also report their configuration sync:

| Metric | Labels | Meaning |
|---|---|---|
| `doppler_config_version` | | Version of the shared configuration the replica is running (gauge). `0` before any snapshot is accepted. |
| `doppler_config_age_seconds` | | Seconds since the last successful check of the sources, when a snapshot was applied or the replica was already up to date. Absent until the first successful check after start. Grows while the sources are unreachable. |
| `doppler_config_sync_errors_total` | `reason` | Failed sync attempts: `fetch` (source unreachable or bad answer), `signature` (snapshot not signed by the pinned key), `invalid_config` (snapshot refused: invalid configuration or `key_next`), `save` (state file not written), `restore` (saved state not used at startup), `stream` (stream failed or ended). |

Metrics are kept in memory and reset when the service restarts. They are updated even when `access_log` is off.

## Resource limits

| Option | Default | Effect |
|---|---|---|
| `max_connections` | 1024 | Concurrent proxied connections (tunnels and forwarded requests). Extra requests get `503`. `0` = no limit. |
| `idle_timeout` | 300 s | Tunnels with no traffic for this long are closed. Also limits idle keep-alive connections on the HTTP server. `0` = never. |
| `max_tunnel_seconds` | 0 | Closes a tunnel after this long, even if it is active. `0` = no limit. |
| `limit` | 0 | Throughput per direction, in KB/s, shared by all of one user's tunnels (or by the client IP when there is no login). `0` = no limit. |
| `max_header_bytes` | 16384 | Maximum request header size. `0` = Go default (1 MB). |
| `dial_timeout` | 10 s | How long to wait for a destination to accept the connection. |
| `auth.max_failures` and related | 5 / 15 min | Failed logins per IP before a temporary block. |

The service unit sets `LimitNOFILE=8192`, because every tunnel uses two sockets.

## Configuration

### Validation

At startup Doppler checks the whole configuration and refuses to start if anything is wrong, listing every problem:

```
2026/11/26 00:15:05 invalid configuration:
  - addr: "5000" is not host:port
  - ACL.default: must be "permit" or "block" (got "allow")
  - ACL.permit: "10.0.0.0/33" is not a valid CIDR range
```

It checks addresses and ports, `ACL.default`, every permit and block entry (IP, CIDR, name or leading `*.` wildcard), non-negative numbers, `metrics_allow`, TLS files, and, when auth is on, that TLS is enabled, users exist, and every password is a bcrypt hash.

### Reload

Send `SIGHUP` to reload the file without restarting:

```bash
sudo systemctl kill -s HUP doppler
```

The new file is validated first. If it is invalid, Doppler logs the reason and keeps the running configuration. If it is valid, it takes effect for the next request or connection: ACL, auth users and limits, access logging, and `metrics_allow`.

A reload does **not** affect tunnels that are already open. They keep the policy under which they were approved until they end, `idle_timeout` closes them, or `max_tunnel_seconds` is reached. To apply a policy change to an open tunnel, the tunnel must end by one of those means.

Some settings are read only when the listeners start: `addr`, `tls_addr`, `tls_cert`, `tls_key`, `metrics_addr`, `max_connections`, `read_timeout`, `write_timeout`, and `max_header_bytes`. If a reload changes one of them, Doppler logs that it needs a restart and keeps the running value. Restart the service to apply it.

## Testing

```bash
go test ./...                 # all tests, about 20 seconds
go test -race ./...           # same, with the race detector (what CI runs)
go test ./handler -run='^$' -fuzz=FuzzParseBasic -fuzztime=60s   # longer fuzzing
```

The tests run the real proxy in memory against local servers, and the service binary for startup, reload and shutdown. They do not depend on the service, the public internet, or the machine's DNS (names are resolved by a fixed table where needed). CI (`.github/workflows/ci.yml`) runs format, vet, race-enabled tests and a build on every push and pull request.

| Area | Covered by |
|---|---|
| Domains: permit, block, both lists, default allow/deny, case, trailing dot | `handler/proxy_test.go`, `internal/utils/acl_test.go` |
| Wildcards `*.example.com` and apex behavior | `handler/suite_test.go`, `internal/utils/acl_test.go` |
| Internationalized names (punycode) | `handler/suite_test.go`, `internal/utils/acl_test.go` |
| Multiple resolved IPs, DNS failure | `handler/proxy_test.go` |
| Direct IP, IPv4, IPv6, IPv4-mapped, CIDR, special ranges | `handler/proxy_test.go`, `internal/utils/acl_test.go` |
| Authentication: success, failure, over TLS only, rate limit | `handler/proxy_test.go`, `handler/auth_test.go` |
| Invalid and malformed CONNECT | `handler/proxy_test.go`, `handler/suite_test.go` |
| WebSocket upgrade and policy | `handler/websocket_test.go` |
| Client and destination disconnects, half-close, goroutine cleanup | `handler/lifecycle_test.go`, `internal/utils/relay_test.go` |
| Destination timeout (`dial_timeout`) | `handler/suite_test.go` |
| Concurrent tunnels, pipelined data | `handler/proxy_test.go`, `handler/lifecycle_test.go` |
| Limits: connections, tunnel duration, idle timeout, header size | `handler/lifecycle_test.go`, `internal/utils/relay_test.go`, `server/server_test.go` |
| PAC endpoint: TLS and loopback rules, public_host, missing file | `server/server_test.go` |
| Access log fields and secrets | `handler/access_test.go` |
| Metrics, allow list, separate listener | `internal/utils/metrics_test.go`, `handler/metrics_test.go`, `server/server_test.go` |
| Config validation and reload | `config/config_test.go` |
| Startup rejection, SIGHUP reload, SIGTERM shutdown (real binary) | `main_test.go` |
| Fuzzing: auth header, ACL entries, YAML config, name and IP matching | `handler/fuzz_test.go`, `config/fuzz_test.go`, `internal/utils/fuzz_test.go` |

The IPv6 destination test is skipped when the machine has no IPv6 loopback.

## Installation and Usage

### Requirements

- Go 1.26 or later (see `go.mod`).
- Linux with systemd for the service installer.

### Run on a server

```bash
server/run.sh                       # uses config.yml in the repository root
server/run.sh /etc/doppler/config.yml
```

Builds the current code, generates the TLS certificate if the configuration points to missing `tls.crt`/`tls.key` files, copies `proxy.pac` next to the configuration, and runs Doppler in the foreground. Stop it with Ctrl+C or `SIGTERM`. Use `install.sh` instead if you want it to start at boot.

### Run locally (development)

```bash
./run.sh
```

Builds the binary into `dist/`, creates a self-signed certificate in `certs/` if missing, and starts Doppler with HTTP on `:5080` and TLS on `:5443`.

### Install as a service

Install the latest release (Linux, amd64 or arm64):

```bash
curl -fsSL https://github.com/onnasoft/doppler/releases/latest/download/install.sh | sudo sh
```

To install a specific release, download its `install.sh` from that release and set `DOPPLER_VERSION`:

```bash
curl -fsSL https://github.com/onnasoft/doppler/releases/download/v0.1.1/install.sh | sudo DOPPLER_VERSION=v0.1.1 sh
```

The installer downloads the release archive for your architecture, checks it against `SHA256SUMS`, and installs it to `/usr/bin/doppler`. It creates `/etc/doppler/` with the configuration, a self-signed certificate in `/etc/doppler/certs/` (if missing), and `proxy.pac`. It creates the `doppler` system user, enables `doppler.service` at boot, and starts it.

From a checkout of this repository, `sudo ./install.sh` builds the binary from the source instead. It uses the repository's `config.yml` for a first install if one exists, and `config.yml.example` otherwise.

Releases are published by `.github/workflows/release.yml` for every `v*` tag. The release marked **Latest** is the default, and it is the one `install.sh` downloads when no `DOPPLER_VERSION` is set.

Latest version: **v0.1.1** (see [all releases](https://github.com/onnasoft/doppler/releases)). The badge at the top of this page always shows the current latest release.

Existing `/etc/doppler/config.yml` is never overwritten. The installer only enables the TLS listener in it when `tls_addr` is empty.

### Install as a replica

A replica takes its shared configuration from a master and keeps serving if the master goes down. On the master, create the replica's token and note the master's public key:

```sh
go run ./cmd/snapshot token -name replica-a     # prints the token and a line for sync.replicas
cat /etc/doppler/master-k3/master.pub           # the key the master signs with now
```

Use the key the master signs with today, not the one it had at its first install. After a key rotation the old key cannot follow the rotation history, because the history starts with the first snapshot published by this version (see [Rotating the master key](#rotating-the-master-key)). A replica with no state that pins an old key denies all traffic until it is given the current key.

Then install the replica with the master's details:

The token goes in a file, not on the command line, so it does not end up in the shell history:

```sh
TOKFILE=$(mktemp)                                  # readable only by you
printf 'sync token: '; read -rs TOKEN; echo        # the token is not echoed
printf '%s\n' "$TOKEN" > "$TOKFILE"; unset TOKEN
curl -fsSL https://github.com/onnasoft/doppler/releases/latest/download/install.sh | \
  sudo DOPPLER_MASTER_URL=https://master.example.com:5444/config \
       DOPPLER_MASTER_PUBLIC_KEY='<master.pub>' \
       DOPPLER_SYNC_TOKEN_FILE="$TOKFILE" \
       DOPPLER_MASTER_CA=/path/to/master-ca.crt sh
rm -f "$TOKFILE"
```

`DOPPLER_SYNC_TOKEN` also works, but then the token is in the command line.

`DOPPLER_TLS_NAMES` adds names to this instance's certificate, comma separated: the host names and IP addresses (IPv4 or IPv6, without brackets) that other replicas use to reach it. Replicas that copy from this instance need its name in the certificate. If the certificate does not cover the names, the installer generates a new certificate and CA. Replicas that trust the old `ca.crt` then need the new one, so run the installer on them with the new `DOPPLER_MASTER_CA`.

An installation made before `ca.crt` existed gets a new certificate and CA the next time the installer runs, if its `tls.crt` was made by `gen-certs.sh`. Clients that trusted the old certificate (browsers that imported it, `curl --proxy-cacert`) must import the new one, and replicas that copy from it must be given the new `ca.crt`. A certificate that was not made by `gen-certs.sh` is kept, and the installer prints a warning.

`DOPPLER_MASTER_CA` is the master's `ca.crt` (from `gen-certs.sh`) and is needed only when the master's certificate is not from a public CA. The installer writes the `sync` block of `/etc/doppler/config.yml` and copies the CA to `/etc/doppler/master-ca.crt`. Running the installer again without the `DOPPLER_MASTER_*` variables keeps that block. To change the master, run it again with the new values; the block is replaced.

### Remove

```bash
sudo ./uninstall.sh          # stops the service, keeps /etc/doppler
sudo ./uninstall.sh --purge  # also removes /etc/doppler and the doppler user
```

### Configure

Copy `config.yml.example` to `config.yml` and edit it. Every option is documented in the example and in the sections above. The most common ones:

```yaml
addr: ":5000"              # plain HTTP listener
tls_addr: ":5443"          # TLS listener, needed for auth and for the PAC
tls_cert: "/etc/doppler/certs/tls.crt"
tls_key: "/etc/doppler/certs/tls.key"
public_host: "proxy.example.com"   # host written into the PAC file

ACL:
  default: block
  permit:
    - "*.example.com"
    - 10.0.0.0/8
  block:
    - "*.ads.example"

auth:
  enabled: true
  users:
    julio: "<bcrypt hash>"   # go run ./cmd/hashpw

metrics_addr: ":9100"
metrics_allow:
  - 10.0.0.0/8
```

Changes are checked at startup, and most of them take effect on reload: `sudo systemctl kill -s HUP doppler`. Settings that need a restart are listed in "Configuration".

### Create a user

```bash
read -rs P && printf '%s\n' "$P" | go run ./cmd/hashpw -c /etc/doppler/config.yml; unset P
```

Paste the printed hash into `auth.users` and reload. The password must meet `auth.password` (length, upper case, digit, symbol by default).

### Use it in a browser

Point the browser's automatic proxy configuration at `https://<host>:5443/proxy.pac`, using the TLS certificate you configured. On the same machine, `http://127.0.0.1:5000/proxy.pac` also works.

### Checks

Run `go test ./...` before deploying. CI (`.github/workflows/ci.yml`) runs the same checks on every push.

## Client Setup

Clients connect to Doppler's TLS port (`tls_addr`, default `5443`). Each client needs three things: the proxy address, a username and password (when auth is on), and, for self-signed certificates, a trust decision.

### Where to get the PAC

Browsers can load the proxy settings from the PAC file:

- Remote server: `https://<host>:5443/proxy.pac`
- Same machine: `https://127.0.0.1:5443/proxy.pac`

The PAC is served over HTTP only to clients on the same machine. Remote clients must use HTTPS.

### Firefox

1. Settings → General → Network Settings → **Automatic proxy configuration URL**.
2. Enter the PAC URL and press **Reload**.
3. Browse to a site. Firefox asks for the username and password.

With a self-signed certificate, Firefox first shows a certificate warning for the proxy: visit the PAC URL, accept the risk, and then reload the settings. With a certificate from a public authority (for example Let's Encrypt), there is no warning.

### Chrome or Chromium on Linux

Chrome reads the system proxy settings, so pass the PAC URL on the command line:

```bash
google-chrome --proxy-pac-url=https://<host>:5443/proxy.pac
```

With a self-signed certificate, Chrome must also trust it. Import it into the NSS database as a trusted server certificate:

```bash
certutil -d sql:$HOME/.pki/nssdb -A -t "P,," -n doppler-proxy -i tls.crt
```

Restart Chrome after importing. Snap and Flatpak builds use their own profile directories, so the certificate must be imported there.

### curl

```bash
curl -x https://<host>:5443 -U <user>:<password> https://example.com/
```

With a self-signed certificate, add `--proxy-cacert tls.crt`.

### Other applications

Applications that let you set an HTTP proxy manually can use Doppler if they support an **HTTPS** proxy (TLS to the proxy). Enter the host, port `5443`, and the username and password. Applications that only support plain HTTP proxies cannot use Doppler while auth is on, because credentials are refused on the plain listener.

### Common responses

| Status | Meaning |
|---|---|
| `407 Proxy Authentication Required` | No credentials were sent, or they are wrong. Check the username and password. |
| `403 Forbidden` | The policy denies the destination (or the name does not resolve and is not permitted). The access log shows the reason. |
| `503 Service Unavailable` | The destination could not be reached, or the connection limit is full. |
| Certificate error at the proxy | The client does not trust the certificate. Import it, or use a certificate from a public authority. |

## Transparent Traffic Redirection

Doppler can be combined with tools such as [redsocks](https://github.com/darkk/redsocks) to redirect compatible outbound traffic transparently through the proxy.

This allows applications to use the proxy without requiring individual proxy configuration.

A possible architecture is:

```text
Applications
     |
     v
Traffic Redirection
     |
     v
  Redsocks
     |
     v
Doppler Proxy
     |
     v
External Destinations
```

Transparent redirection is provided by the surrounding network configuration and tools such as redsocks, not by Doppler itself.

## CONNECT-UDP over HTTP/3

Status: the listener, ACL, authentication and Go tests are in place. The container test, UDP limits and ACME are still open; the checkboxes at the end track them.

CONNECT-UDP (RFC 9298) lets a client send UDP datagrams to a destination through the node. It runs over HTTP/3 (QUIC) on its own UDP listener, separate from the TCP CONNECT listener, which does not change.

### Ports and network

| Port | Protocol | Purpose | Change |
| :-- | :-- | :-- | :-- |
| 5000 | TCP | HTTP CONNECT and plain HTTP | none |
| 5443 | TCP | TLS listener, PAC file | none |
| 5444 | TCP | sync endpoints (master and replicas) | none |
| 443 | UDP | CONNECT-UDP over HTTP/3 | **new** |

- Open UDP 443 inbound in the cloud security group and in the host firewall.
- Allow outbound UDP from the node. Destinations use UDP ports chosen by the client.
- Doppler must bind UDP 443 as the `doppler` user. The shipped unit does not grant `CAP_NET_BIND_SERVICE`, so add it only on nodes that use CONNECT-UDP, with a drop-in:

  ```ini
  # /etc/systemd/system/doppler.service.d/connect-udp.conf
  [Service]
  AmbientCapabilities=CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=CAP_SETGID CAP_SETUID CAP_SYS_RESOURCE CAP_NET_BIND_SERVICE
  ```

  Then run `systemctl daemon-reload` and `systemctl restart doppler`. Do not run the service as root for this. The client URI uses the port in `connect_udp_addr`, so a forwarded high port would have to be the public port too.
- Networks that block QUIC or UDP 443 cannot connect. There is no TCP fallback in this design.

### Certificate

QUIC requires TLS 1.3 with a certificate valid for the name clients use. Set:

- `public_host`: the name that resolves to the node, for example `eu1.proxy.onnasoft.us`.
- `tls_cert` and `tls_key`: a server certificate for that name. A CA certificate is refused, as for `tls_addr`.

Automatic certificates (ACME) are not implemented yet; until then the certificate is issued and renewed outside Doppler.

### Configuration

```yaml
public_host: eu1.proxy.onnasoft.us
tls_cert: /etc/doppler/tls/server.crt
tls_key: /etc/doppler/tls/server.key
connect_udp_addr: "0.0.0.0:443"
auth:
  enabled: true
```

- `connect_udp_addr` empty (the default) disables the listener.
- `connect_udp_addr` requires `public_host`, `tls_cert` and `tls_key`.
- Changing `connect_udp_addr` needs a restart. A reload (SIGHUP) does not rebind the listener.

The client uses this URI template, with the same host and port as the node:

```
https://eu1.proxy.onnasoft.us:443/.well-known/masque/udp/{target_host}/{target_port}/
```

The `:authority` of each request must match the template host and port, as RFC 9298 requires.

### Access control and authentication

- The request carries `Proxy-Authorization: Basic ...` with the same users as the CONNECT listener. Failed logins count toward `auth.max_failures`.
- The target is checked with the same ACL as CONNECT, by host name or IP, before any datagram is sent. Like CONNECT, the policy has no port rules.
- Connections count toward `max_connections`.
- Only the destinations the ACL approves are dialed.

### Limits not yet applied to CONNECT-UDP

`idle_timeout`, `max_tunnel_seconds` and `limit` apply to UDP associations as they do to TCP tunnels: an association with no traffic for `idle_timeout` is closed, one open longer than `max_tunnel_seconds` is closed, and `limit` throttles each direction. `bytes_up` and `bytes_down` in the access log count the UDP payload bytes.

### Client

Browsers do not use CONNECT-UDP as a proxy for general traffic, so the client is a native program. The Linux client for the VPN is in the `doppler-vpn` repository; it uses CONNECT-IP (see below).

### Checklist

- [x] `connect_udp_addr` and `public_host` in config and validation
- [x] HTTP/3 listener with `EnableDatagrams` (quic-go), started and stopped with the other listeners
- [x] CONNECT-UDP handler: auth, ACL, dial only approved addresses, access log entries
- [x] Config validation: certificate required, CA refused, `public_host` required
- [x] Go tests: a datagram round trip, a blocked target, missing and wrong credentials
- [x] Manual check with a standalone client against a running node: tunnel opens, datagram echoed, access log entry written
- [x] Container test: UDP through the node, and a blocked destination (checks 11a–11e in `test/containers/run.sh`)
- [ ] Ship the systemd drop-in for CAP_NET_BIND_SERVICE in the install steps for CONNECT-UDP nodes
- [x] Idle timeout, `max_tunnel_seconds`, rate limit and byte counts for UDP
- [ ] ACME certificates

## CONNECT-IP: the VPN

CONNECT-IP (RFC 9484) carries whole IP packets over HTTP/3, so a client can send all its IPv4 traffic through the server. It runs on the same listener as CONNECT-UDP (`connect_udp_addr`), at `/.well-known/masque/ip/`. It is enabled by `connect_ip_pool`.

The Linux client is in the `doppler-vpn` repository, with its own README and end-to-end test.

### Configuration

```yaml
connect_udp_addr: "0.0.0.0:443"     # shared with CONNECT-UDP
public_host: "vpn.example.com"
tls_cert: /etc/doppler/certs/fullchain.pem
tls_key: /etc/doppler/certs/privkey.pem
connect_ip_pool: "10.66.0.0/24"     # addresses given to clients
tun_name: doppler0                  # the TUN device that carries the packets
```

- `connect_ip_pool` is an IPv4 prefix of `/30` or larger. Its first address is the server's own address on the TUN device; clients get the ones after it.
- The ACL, the `vpn` mode, the auth users and `limit` apply to CONNECT-IP exactly as to the other proxies. The ACL is checked on each packet's destination. Packets to a denied destination never reach the TUN device.
- `limit` is shared by all of a user's connections, as described above.

### Operator setup on the host

Doppler creates the TUN device, but the host must route and translate its traffic. Run these once (the example uses `10.66.0.0/24` and `eth0`):

```sh
# Let the kernel create the TUN device and give it the server's address.
# Doppler needs CAP_NET_ADMIN to create the device; see the systemd note below.
ip addr add 10.66.0.1/24 dev doppler0
ip link set doppler0 up

# Forward between the tunnel and the network, and translate the clients' addresses.
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat post '{ type nat hook postrouting priority 100 ; }'
nft add rule ip nat post ip saddr 10.66.0.0/24 oifname eth0 masquerade
```

If Doppler cannot open the TUN device, it does not start, and the log says why. The systemd unit therefore needs `CAP_NET_ADMIN` in addition to `CAP_NET_BIND_SERVICE`:

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
```

The address and the NAT rules do not survive a reboot unless they are made persistent (for example with a systemd-networkd `.network` file and an nftables configuration file).

### Behaviour

- The proxy decrements the TTL of each packet it delivers, as a forwarding hop should. The rest of the packet is unchanged.
- The access log records each session as `connect-ip` with the user, the assigned address in `resolved`, and the bytes in each direction.
- IPv6 packets are dropped: CONNECT-IP here is IPv4 only.
- Packets whose source is not the client's assigned address are dropped by the library.

### Tests

- `handler/connectip_test.go`: address assignment, relay in both directions, denied destinations dropped, vpn mode denying intranet even when permitted, and authentication. They use a fake TUN device.
- The end-to-end test in `doppler-vpn/test/e2e/run.sh` runs the real TUN devices, NAT and client.

### Checklist

- [x] `connect_ip_pool` and `tun_name` in config and validation
- [x] CONNECT-IP handler: auth, ACL per packet, address pool, relay both ways, access log, limit per user
- [x] Go tests with a fake TUN device
- [x] End-to-end test in containers (real TUN, NAT, ACL, route restore) in the `doppler-vpn` repository
- [ ] systemd unit and install steps for `CAP_NET_ADMIN` and the NAT rules
- [ ] IPv6, and DNS configuration from the server

## Technology Stack

- **Language:** Go 1.26.
- **Proxy protocols:** HTTP CONNECT, HTTP forwarding, WebSocket upgrade.
- **Configuration:** YAML, validated at startup.
- **Dependencies:** `gorilla/mux` (routing), `golang.org/x/crypto/bcrypt` (password hashes), `golang.org/x/net/idna` (internationalized names), `gopkg.in/yaml.v2`.
- **Observability:** JSON access log on stdout, Prometheus text metrics.

## Security Considerations

Doppler includes authentication and destination policies. They are not a complete security boundary.

- **Credentials travel only over TLS.** With `auth.enabled: true`, the plain listener refuses proxy requests, and the service does not start without `tls_addr`. Clients must trust the certificate (`tls_cert`). The installer generates a self-signed certificate for `localhost` and `127.0.0.1`; for any other host, use a certificate issued for that name.
- **The plain listener is still open** when auth is off. Keep it on a trusted network or behind a firewall.
- **The PAC file** decides where all browser traffic goes. It is served over HTTP only to clients on this machine; everything else must use the TLS port.
- **Metrics** reveal counts and reasons, not destinations or credentials. Restrict the metrics port with `metrics_allow` and a firewall.
- **Passwords** are stored as bcrypt hashes. Create them with `cmd/hashpw`, which enforces the password policy.
- **Policies are not a sandbox.** Domain and IP rules depend on DNS answers at request time, and they cannot stop traffic that bypasses the proxy. Test the policy against the destinations you care about.

Doppler is an evolving engineering project. Validate it in your environment before relying on it for security-critical traffic.

## Current Status

Doppler is a command-line proxy configured through YAML. It runs as a systemd service on Linux, with an installer and an uninstaller.

It has no graphical interface and no administrative API. Its management is done through the configuration file, `SIGHUP` reloads, and the access log and metrics endpoints.

## Configuration distribution

A master instance holds the shared configuration and signs every version. Replicas download it, verify the signature with the master's public key, and keep serving their last accepted copy if the master and every source are unavailable. Design details: [docs/config-distribution.md](docs/config-distribution.md).

### What is shared

Shared settings are `ACL`, `auth` (users as bcrypt hashes, password policy), `limit`, `idle_timeout`, `max_tunnel_seconds`, `max_connections`, `access_log` and `metrics_allow`. Listeners, certificates, `public_host`, `pac_port`, `metrics_addr` and everything under `sync` stay local. `ACL.default` must be written explicitly in the shared configuration: a missing value would fail open.

### How it works

- **Snapshot.** A JSON document `{version, issued_at, config, key_next, signature}`. `config` is the shared YAML text. The signature (Ed25519) covers the version, the issue time, a SHA-256 digest of `config`, and `key_next` when present.
- **Master.** Serves the snapshot in the file named by `sync.snapshot_file` on `GET /config`, and streams changes on `GET /config/stream` (Server-Sent Events). Both are served only on `sync.listen`, a separate TLS port, and never on the proxy ports. Open that port only to the replicas. `sync.replicas` maps each replica name to the SHA-256 of its token. Both endpoints work over TLS only, with `Authorization: Bearer <token>`: plain HTTP gets `403`, a wrong or missing token gets `401`.
- **Replica.** Sets `sync.sources` (URLs of the master or of another replica, tried in order), `sync.public_key` (the master's key, pinned), `sync.token`, and optionally `sync.ca_file`. It follows the stream of the first source that offers one. A source without a stream is polled every `sync.poll_seconds` (1 to 3600, default 60). After a failure or a closed stream, it retries with a wait that starts at 1 second and doubles up to `poll_seconds`, never more than one hour.
- **Acceptance.** A snapshot is applied only if its signature verifies with the current key, its version is higher than the accepted one, `key_next` (if any) is a valid, different key, the configuration passes the same validation as startup, and the snapshot is saved to disk before it becomes active. A failed save restores the previous configuration.
- **Persistence.** The accepted snapshot and the chain of key rotations are saved in `sync.state_file` (default `/var/lib/doppler/snapshot.json`, mode `0600`). No private or public key is stored: on start, the replica verifies the chain from the key in its own configuration. A state file that does not verify is not used.
- **Cold start.** A replica with no valid saved snapshot denies all traffic until it synchronizes.
- **Serving copies.** A replica serves its last accepted snapshot on `GET /config` and `GET /config/stream` to the replicas listed in its own `sync.replicas`. It serves nothing until it has accepted a snapshot. The receiving replica verifies the signature with the master's key, so a copy is as trusted as one from the master.
- **Shutdown.** Open streams are closed when the service stops, so the stop does not wait for replicas.

### Setting up a master

```sh
go run ./cmd/snapshot keygen -dir /etc/doppler/master          # master.pub and master.key
go run ./cmd/snapshot token -name replica-a                     # prints the token, and a hash for sync.replicas
```

Add to the master's `/etc/doppler/config.yml`:

```yaml
sync:
  listen: ":5444"
  snapshot_file: "/etc/doppler/snapshot.json"
  replicas:
    replica-a: "<sha-256 of the token>"
```

Then publish a configuration (see [Publishing a configuration](#publishing-a-configuration)).

### Setting up a replica

The installer does this when given the master's details; see [Install as a replica](#install-as-a-replica). By hand, the replica's `sync` block is:

```yaml
sync:
  sources:
    - "https://master.example.com:5444/config"
  public_key: "<master.pub>"
  token: "<token>"
  poll_seconds: 60
  state_file: "/var/lib/doppler/snapshot.json"
  ca_file: "/etc/doppler/master-ca.crt"   # only when the master uses a private CA
```

`scripts/set-replica.sh CONFIG` writes that block from the `DOPPLER_MASTER_*` and `DOPPLER_SYNC_TOKEN` variables. It replaces the settings of an existing replica block and keeps its `sync.replicas` list. It refuses a block that has `sync.replicas` but no `sources`, because that block belongs to a master.

To make a replica serve copies to another replica, give the script the other replica's name and the SHA-256 of its token (the `token` command prints both). This needs no master settings, and it does not disturb the rest of the block:

```sh
DOPPLER_SERVE_NAME=replica-b \
DOPPLER_SERVE_TOKEN_SHA256=<64 hex characters> \
  sh scripts/set-replica.sh /etc/doppler/config.yml
```

The installer takes the same two variables. Running it with them adds the entry; running it again with new master settings keeps the entries.

### Publishing a configuration

The master serves the file named by `sync.snapshot_file`. To publish a change, edit the shared configuration file and run:

```sh
go run ./cmd/snapshot publish -key /etc/doppler/master/master.key \
  -config shared.yml -out /etc/doppler/snapshot.json
```

`publish` picks the next version (one more than the file holds), validates the configuration, signs it, checks the signature, and replaces the file atomically. The new file takes the owner of the file it replaces, or of its directory, so the service can read it even though `publish` runs as root. It refuses to:

- publish a configuration a replica would reject, such as one without an explicit `ACL.default`;
- publish a configuration identical to the published one, unless `-force` is given;
- replace a file that is not a snapshot, or one signed by another key;
- use a version that is not higher than the published one, unless `-version` is given.

Keep the snapshot file: versions come from it. If it is deleted, the next publish starts again at version 1, and replicas refuse versions they have already passed.

Enabling `auth` in the shared configuration is accepted by `publish` even on a master without TLS, because the rule depends on each replica. A replica without `tls_addr` refuses the snapshot when it applies it and keeps its previous configuration.

### Failover

Only the master signs and publishes. If it is lost, another host can take over by hand, but only if it already has the signing key and a current copy of the snapshot file. Nothing switches over on its own.

Prepare the standby before a failure:

1. Build the publish tool on it. The release archive does not include it: `go build -o /usr/local/bin/snapshot ./cmd/snapshot`.
2. Copy `master.key` and `master.pub`, the snapshot file, the TLS certificate and key, and the master's `config.yml`. Keep the private key at mode `0600`. Keeping it on a second host means both hosts must be protected as the master is.
3. Copy the snapshot file again after every publish. The standby continues the version numbers from its own copy, and replicas refuse any version they already hold, so a stale copy makes the next publish useless.

Take over:

1. Make sure the lost master cannot publish. If it is still running, stop it or take it off the network.
2. On the standby, stop `doppler`, install the master configuration, and start it.
3. Give the standby the master's name (DNS, or a network alias) and a certificate that the replicas trust under that name. Replicas keep their `sync.sources` unchanged.
4. Publish the next version from the standby with the same `publish` command as above, and check that the replicas log `applied version N`.

When the original master comes back, do not run it with its old snapshot file. Its version is behind, so replicas would ignore it, but a publish from it would start a different configuration with a number the replicas may already hold. Reinstall it as a replica of the standby, or replace its snapshot file with the standby's copy before it publishes again.

Tested in systemd containers: the master was stopped and taken off the network, the standby was promoted under the master's name, and version 12 was published from it. Both replicas applied it within 4 seconds, and the policy change was enforced through a replica's TLS listener with a login.

### Rotating the master key

```sh
# 1. New key pair, kept on the master only
go run ./cmd/snapshot keygen -dir /etc/doppler/master-new

# 2. Rotation snapshot: signed with the current key and announces the new one
go run ./cmd/snapshot publish -key /etc/doppler/master/master.key \
  -next /etc/doppler/master-new/master.pub -config shared.yml -out /etc/doppler/snapshot.json

# 3. Later snapshots are signed with the new key
go run ./cmd/snapshot publish -key /etc/doppler/master-new/master.key \
  -config shared.yml -out /etc/doppler/snapshot.json -force
```

Every snapshot published after step 2 carries the rotation history in `rotations`. A replica that was offline through step 2 follows the rotation the next time it syncs, from the key it pinned, without changes to its configuration. Links that the pinned key did not sign (rotations from before the replica pinned its key) are skipped. The chain is also kept in each replica's state file, so a restart with the master down still follows it.

The history starts with the first snapshot published by this version. Rotations made before that are not in the file, so a replica that has no state and still pins an older key cannot follow them. Install new replicas with the current key in `sync.public_key`. The old private key can be destroyed once step 2 has been published and the replicas have synced past it.

### Checklist

Done, and checked in systemd containers unless noted:

- [x] Signed snapshots (Ed25519), verified by every replica with the pinned master key
- [x] Versions only move forward; a replica refuses older, equal or invalid snapshots (unit tests)
- [x] Live changes over TLS (`GET /config/stream`), with backoff capped at `poll_seconds` and at one hour
- [x] Sync endpoints on their own TLS port (`sync.listen`, default 5444 in the examples), never on the proxy ports. Replicas that used `:5443/config` must use the sync port
- [x] Polling fallback for sources without a stream
- [x] Replicas serve their accepted snapshot to other replicas (chain master → A → B)
- [x] Saved state survives restarts; a restarted replica follows the key-rotation chain, and restores from disk with the master and upstream down
- [x] Cold start denies all until the first valid snapshot
- [x] Key rotation through `key_next`, including a restart while the master is down
- [x] A replica offline during a rotation catches up on its own, from its pinned key (tested: offline through two rotations and one more publish)
- [x] Per-replica tokens, TLS only, read-only
- [x] Metrics: `doppler_config_version`, `doppler_config_age_seconds`, `doppler_config_sync_errors_total{reason}`
- [x] Publishing with validation, signing, and refusals; the published file keeps the owner so the service can read it
- [x] Publishing accepts `auth.enabled` without a local TLS listener; replicas without TLS refuse it when they apply it
- [x] Proxy logins through a replica's TLS listener: correct and wrong password, no credentials, blocked host, plain port refused
- [x] Credentials and password hashes do not appear in the replica's log
- [x] Master stop with a replica streaming takes milliseconds; open streams are closed at shutdown
- [x] Replica installer from the published release (`v0.1.2`), run in a clean container without the source tree or Go
- [x] Invalid configuration refused by `publish`; published file unchanged
- [x] Manual master failover to a standby holding the key and snapshot copy (tested; see [Failover](#failover))
- [x] Unit tests for snapshot format, tracker, state and restart rules, stream, publish, and `set-replica.sh`

Not done:

- [ ] A replica with no state that pins a key from before the rotation history existed cannot follow older rotations. Install new replicas with the current key (see [Install as a replica](#install-as-a-replica))
- [x] Replicas that serve copies can be added with the installer or `set-replica.sh` (`DOPPLER_SERVE_NAME`, `DOPPLER_SERVE_TOKEN_SHA256`); reinstalling keeps them. Tested: a served replica added and then the replica reinstalled, and the downstream replica still received version 16 through it
- [x] The installer issues a certificate for the names replicas use: `DOPPLER_TLS_NAMES` adds them to the certificate, and the certificate is generated again when it does not cover them (see [Install as a replica](#install-as-a-replica))
- [x] Installations made before the `ca.crt` change: the installer generates a new certificate and CA when it finds a `tls.crt` made by `gen-certs.sh` and no `ca.crt`. It does not touch a certificate it did not make, and prints a warning instead. Clients that trusted the old certificate, and replicas that need the new CA, must be updated. Tested in a clean container: the old install was regenerated and the PAC kept working over TLS, a foreign certificate was kept with a warning, and a current install was left unchanged
- [x] Metrics are on after install, on loopback only (`127.0.0.1:9100`). Set `metrics_addr` to expose them to other machines
- [x] The replica token can be read from a file (`DOPPLER_SYNC_TOKEN_FILE`), so it stays out of the command line and the shell history. Passing it as `DOPPLER_SYNC_TOKEN` still works, but then it is in the history
- [x] `set-replica.sh` accepts IPv6 literals in the source URL, in brackets: `https://[2001:db8::1]:5444/config`
- [x] `DOPPLER_TLS_NAMES` takes IPv6 addresses (without brackets), so a certificate for an IPv6 master gets that address in its subjectAltName. Tested: the certificate carries the address, and the installer recognizes it in any notation
- [x] Test scripts for the container runs are in the repository: `test/containers/run.sh` (with `test/containers/Dockerfile`). It runs a master, replica A and replica B from the checkout and checks sync, policy, restore from disk, and rotation. Run it with `test/containers/run.sh`; it removes its containers when it exits
- [x] Release-to-release test: `DOPPLER_TEST_RELEASE=v0.1.4 test/containers/run.sh` installs the master, replica A and replica B from that published release, and builds only the snapshot tool from the tag's source. Passed for `v0.1.4`; `v0.1.3` fails its first check because it has no `sync.listen`. Without the variable the containers run the checkout's build
- [x] `max_failures` lockout on a replica: `test/containers/run.sh` (check 6) publishes auth to B, and B answers 407 to five bad logins from one IP, refuses the correct password from that IP, and still accepts it from another IP. The block is per instance and per client IP, so the other replicas do not share it
- [x] Real browser and load, in `test/containers/run.sh` (checks 7 and 8). Load: 1000 requests through a replica's proxy, 20 in parallel, to a target on the master's network: 0 errors, p95 7 ms (the pass criteria are under 1 % errors and p95 under 500 ms). Browser: headless Chromium in its own container, trusting the replica's CA and using it as an HTTPS proxy, loads the target; a host outside the ACL does not load. This is a single-machine check in containers, not a capacity test: it does not show limits under sustained load or on a real network

## Future Improvements

- Administrative API for policy and user management.
- Optional web-based management interface.
- Per-user policies (currently the policy is global; authentication identifies the user in logs and metrics only).
- Connection-level metrics that also count active tunnels by reason.
- Automated installer tests and a test for the uninstaller.

## Origin

Doppler originated from an engineering idea inspired by a banking software project: what if outbound network requests could be centrally controlled, with everything denied unless explicitly authorized?

The initial implementation evolved into a personal proxy that could also route internet traffic through remote infrastructure, including AWS.

Today, Doppler remains an independent project exploring practical approaches to proxying and outbound network access control.

## License

Copyright (C) Julio Torres.

Doppler is free software, licensed under the [GNU Affero General Public License v3.0](LICENSE). You may use, modify and redistribute it under those terms. If you run a modified version as a network service, you must make its source code available to the users of that service.

Commercial licenses that do not carry the AGPL obligations may be available by agreement with the copyright holder. Contact the author for details.