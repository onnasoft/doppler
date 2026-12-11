package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/onnasoft/doppler/internal/snapshot"
	"golang.org/x/crypto/bcrypt"
)

// Validate returns one message per problem in c. An empty result means the
// configuration can be used. It checks syntax and ranges; it does not contact
// the network.
func Validate(c Config) []string {
	return validate(c, false)
}

// validate is Validate. With shared set, it checks a configuration that is
// published rather than run: the checks that depend on this instance's own
// listener are skipped (the TLS files, and that auth needs tls_addr). Each replica
// runs the full check with its own settings when it applies the snapshot.
func validate(c Config, shared bool) []string {
	var errs []string
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	validListen := func(field, value string, required bool) {
		if value == "" {
			if required {
				add("%s: required", field)
			}
			return
		}
		_, port, err := net.SplitHostPort(value)
		if err != nil {
			add("%s: %q is not host:port", field, value)
			return
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			add("%s: port %q is not in 1-65535", field, port)
		}
	}
	validListen("addr", c.Addr, true)
	validListen("tls_addr", c.TLSAddr, false)
	validListen("metrics_addr", c.MetricsAddr, false)

	if c.TLSAddr != "" && !shared {
		if c.TLSCert == "" || c.TLSKey == "" {
			add("tls_addr: tls_cert and tls_key are required")
		} else {
			for field, p := range map[string]string{"tls_cert": c.TLSCert, "tls_key": c.TLSKey} {
				if _, err := os.Stat(p); err != nil {
					add("%s: cannot read %q: %v", field, p, err)
				}
			}
		}
	}
	// tls_cert is what clients see on the proxy and sync ports. It must be a
	// server certificate, not a CA: browsers refuse a CA presented as a server.
	if (c.TLSAddr != "" || c.Sync.Listen != "") && !shared && c.TLSCert != "" {
		isCA, err := certIsCA(c.TLSCert)
		switch {
		case err != nil:
			add("tls_cert: %v", err)
		case isCA:
			add("tls_cert: %q is a CA certificate; use the server certificate (tls.crt), not ca.crt", c.TLSCert)
		}
	}

	switch m := strings.ToLower(c.Mode); m {
	case "", "vpn", "intranet":
	default:
		add("mode: must be \"vpn\", \"intranet\" or empty (got %q)", c.Mode)
	}
	if strings.EqualFold(c.Mode, "vpn") {
		if c.PublicHost == "" {
			add("mode vpn: public_host is required; the proxy is selected by that name")
		}
		if c.TLSAddr == "" || c.TLSCert == "" || c.TLSKey == "" {
			add("mode vpn: tls_addr, tls_cert and tls_key are required")
		}
		if msg := validFallback(c.Fallback); msg != "" {
			add("fallback: %s", msg)
		}
	}
	if d := strings.ToLower(c.ACL.Default); d != "permit" && d != "block" {
		add("ACL.default: must be \"permit\" or \"block\" (got %q)", c.ACL.Default)
	}
	for _, e := range c.ACL.Permit {
		if msg := validACLEntry(e); msg != "" {
			add("ACL.permit: %q %s", e, msg)
		}
	}
	for _, e := range c.ACL.Block {
		if msg := validACLEntry(e); msg != "" {
			add("ACL.block: %q %s", e, msg)
		}
	}

	for _, e := range c.MetricsAllow {
		if _, _, err := net.ParseCIDR(e); err != nil && net.ParseIP(e) == nil {
			add("metrics_allow: %q is not an IP or CIDR range", e)
		}
	}
	if c.PublicHost != "" && (strings.Contains(c.PublicHost, "/") || strings.ContainsAny(c.PublicHost, " \t")) {
		add("public_host: %q must be a host name or IP only", c.PublicHost)
	}
	if c.ConnectIPPool != "" {
		if c.ConnectUDPAddr == "" {
			add("connect_ip_pool: connect_udp_addr is required; CONNECT-IP is served on it")
		}
		p, err := netip.ParsePrefix(c.ConnectIPPool)
		switch {
		case err != nil:
			add("connect_ip_pool: %q is not a prefix (for example 10.66.0.0/24)", c.ConnectIPPool)
		case !p.Addr().Is4():
			add("connect_ip_pool: %q must be IPv4", c.ConnectIPPool)
		case p.Bits() > 30:
			add("connect_ip_pool: %q must be a /30 or larger", c.ConnectIPPool)
		}
		if c.TunName == "" {
			add("tun_name: must not be empty when connect_ip_pool is set")
		}
	}
	if c.ConnectUDPAddr != "" {
		validUDPListen("connect_udp_addr", c.ConnectUDPAddr, add)
		if c.PublicHost == "" {
			add("connect_udp_addr: public_host is required; clients build the CONNECT-UDP URI from it")
		}
		if c.TLSCert == "" || c.TLSKey == "" {
			add("connect_udp_addr: tls_cert and tls_key are required; QUIC needs TLS 1.3")
		} else if !shared {
			for field, p := range map[string]string{"tls_cert": c.TLSCert, "tls_key": c.TLSKey} {
				if _, err := os.Stat(p); err != nil {
					add("%s: cannot read %q: %v", field, p, err)
				}
			}
			if isCA, err := certIsCA(c.TLSCert); err != nil {
				add("tls_cert: %v", err)
			} else if isCA {
				add("tls_cert: %q is a CA certificate; use the server certificate for connect_udp_addr", c.TLSCert)
			}
		}
	}
	if c.PACPort < 0 || c.PACPort > 65535 {
		add("pac_port: %d must be between 1 and 65535, or 0 to use the tls_addr port", c.PACPort)
	}

	nonNeg := map[string]int64{
		"limit":                       int64(c.Limit),
		"read_timeout":                int64(c.ReadTimeout),
		"write_timeout":               int64(c.WriteTimeout),
		"idle_timeout":                int64(c.IdleTimeout),
		"max_connections":             int64(c.MaxConnections),
		"max_tunnel_seconds":          int64(c.MaxTunnelSeconds),
		"max_header_bytes":            int64(c.MaxHeaderBytes),
		"dial_timeout":                int64(c.DialTimeout),
		"auth.max_failures":           int64(c.Auth.MaxFailures),
		"auth.failure_window_minutes": int64(c.Auth.FailureWindowMin),
		"auth.block_minutes":          int64(c.Auth.BlockMin),
		"auth.password.min_length":    int64(c.Auth.Password.MinLength),
	}
	for field, v := range nonNeg {
		if v < 0 {
			add("%s: must not be negative (got %d)", field, v)
		}
	}

	// The sync endpoints are served only on sync.listen, so a master or a replica
	// that serves copies must set it. Otherwise nothing would serve them.
	if c.Sync.Listen != "" {
		validListen("sync.listen", c.Sync.Listen, false)
		if c.Sync.Listen == c.Addr || c.Sync.Listen == c.TLSAddr || c.Sync.Listen == c.MetricsAddr {
			add("sync.listen must differ from addr, tls_addr and metrics_addr")
		}
		if c.TLSCert == "" || c.TLSKey == "" {
			add("sync.listen: tls_cert and tls_key are required; the sync endpoints are TLS only")
		}
	} else if c.Sync.SnapshotFile != "" || len(c.Sync.Replicas) > 0 {
		add("sync.listen: required when sync.snapshot_file or sync.replicas is set; the sync endpoints are served only there")
	}

	if len(c.Sync.Sources) > 0 {
		if _, err := snapshot.ParsePublicKey(c.Sync.PublicKey); err != nil {
			add("sync.public_key: %v", err)
		}
		if c.Sync.PollSeconds < 1 || c.Sync.PollSeconds > 3600 {
			add("sync.poll_seconds: must be between 1 and 3600 (got %d)", c.Sync.PollSeconds)
		}
		if c.Sync.CAFile != "" {
			data, err := os.ReadFile(c.Sync.CAFile)
			if err != nil {
				add("sync.ca_file: %v", err)
			} else if !x509.NewCertPool().AppendCertsFromPEM(data) {
				add("sync.ca_file: no PEM certificate found in %s", c.Sync.CAFile)
			}
		}
		for _, src := range c.Sync.Sources {
			u, err := url.Parse(src)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				add("sync.sources: %q must be an https URL", src)
			}
		}
	}

	for name, hash := range c.Sync.Replicas {
		if name == "" {
			add("sync.replicas: empty replica name")
		}
		if !isSHA256Hex(hash) {
			add("sync.replicas.%s: must be the SHA-256 (64 hex characters) of its token", name)
		}
	}

	if c.Auth.Enabled {
		if c.TLSAddr == "" && !shared {
			add("auth.enabled: requires tls_addr; credentials are only accepted over TLS")
		}
		if len(c.Auth.Users) == 0 {
			add("auth.enabled: no users defined")
		}
		for user, hash := range c.Auth.Users {
			if user == "" || strings.Contains(user, ":") {
				add("auth.users: invalid user name %q", user)
			}
			if !strings.HasPrefix(hash, "$2") {
				add("auth.users.%s: not a bcrypt hash (generate one with cmd/hashpw)", user)
				continue
			}
			if _, err := bcrypt.Cost([]byte(hash)); err != nil {
				add("auth.users.%s: malformed bcrypt hash: %v", user, err)
			}
		}
	}
	return errs
}

// isSHA256Hex reports whether s is 64 hexadecimal characters.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// validACLEntry returns "" for a valid permit/block entry, or the reason it is not.
func validACLEntry(e string) string {
	if strings.TrimSpace(e) != e || e == "" {
		return "is empty or has surrounding spaces"
	}
	if strings.Contains(e, "/") {
		if _, _, err := net.ParseCIDR(e); err != nil {
			return "is not a valid CIDR range"
		}
		return ""
	}
	if net.ParseIP(e) != nil {
		return ""
	}
	name := e
	if strings.HasPrefix(name, "*.") {
		name = name[2:]
	}
	if name == "" || strings.Contains(name, "*") || strings.ContainsAny(name, " \t") {
		return "is not a valid host name (wildcards are only allowed as a leading \"*.\")"
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			return "has an empty label"
		}
	}
	return ""
}

// validUDPListen checks a host:port UDP listen address, the same way validListen
// checks TCP ones.
func validUDPListen(field, value string, add func(string, ...any)) {
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		add("%s: %q is not host:port", field, value)
		return
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		add("%s: port %q is not in 1-65535", field, port)
	}
}

// validFallback checks the vpn-mode fallback: an https URL with a host and a port.
func validFallback(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return fmt.Sprintf("%q must be an https:// URL", raw)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return fmt.Sprintf("%q must include a host and a port, for example https://127.0.0.1:8443", raw)
	}
	return ""
}

// certIsCA reports whether the first certificate in the PEM file at path is a
// CA. A file with no certificate, or one that does not parse, is an error.
func certIsCA(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("cannot read %q: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return false, fmt.Errorf("no PEM certificate found in %q", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, fmt.Errorf("cannot parse %q: %v", path, err)
	}
	return cert.IsCA, nil
}
