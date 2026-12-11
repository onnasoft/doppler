package config

import (
	"strings"
	"testing"
)

// base is a configuration that passes validation without any CONNECT-UDP settings.
func base() Config {
	return Config{Addr: "127.0.0.1:5000", ACL: ACL{Default: "permit"}}
}

func errorsContain(errs []string, want string) bool {
	for _, e := range errs {
		if strings.Contains(e, want) {
			return true
		}
	}
	return false
}

func TestConnectUDPDisabledByDefault(t *testing.T) {
	if errs := Validate(base()); len(errs) > 0 {
		t.Fatalf("base config should be valid, got %v", errs)
	}
}

func TestConnectUDPNeedsPublicHostAndCert(t *testing.T) {
	c := base()
	c.ConnectUDPAddr = "0.0.0.0:443"
	errs := Validate(c)
	if !errorsContain(errs, "public_host is required") {
		t.Errorf("missing public_host not reported: %v", errs)
	}
	if !errorsContain(errs, "tls_cert and tls_key are required") {
		t.Errorf("missing certificate not reported: %v", errs)
	}
}

func TestConnectUDPRejectsBadAddress(t *testing.T) {
	c := base()
	c.PublicHost = "proxy.example.com"
	c.TLSCert, c.TLSKey = "/nonexistent.crt", "/nonexistent.key"
	c.ConnectUDPAddr = "443"
	if errs := Validate(c); !errorsContain(errs, "connect_udp_addr") {
		t.Errorf("address without a port not reported: %v", errs)
	}
}

func TestModeValues(t *testing.T) {
	for _, mode := range []string{"", "intranet", "INTRANET"} {
		c := base()
		c.Mode = mode
		if errs := Validate(c); len(errs) > 0 {
			t.Errorf("mode %q rejected: %v", mode, errs)
		}
	}
	c := base()
	c.Mode = "lan"
	if !errorsContain(Validate(c), "mode:") {
		t.Error("unknown mode not reported")
	}
}

func TestVPNModeRequirements(t *testing.T) {
	c := base()
	c.Mode = "vpn"
	errs := Validate(c)
	for _, want := range []string{"public_host is required", "tls_addr, tls_cert and tls_key are required", "fallback"} {
		if !errorsContain(errs, want) {
			t.Errorf("vpn without %q not reported: %v", want, errs)
		}
	}
	c.Fallback = "http://127.0.0.1:8080"
	if !errorsContain(Validate(c), "must be an https:// URL") {
		t.Error("plain http fallback accepted")
	}
	c.Fallback = "https://127.0.0.1"
	if !errorsContain(Validate(c), "must include a host and a port") {
		t.Error("fallback without port accepted")
	}
	c.Fallback = "https://127.0.0.1:8443"
	c.PublicHost = "vpn.example.com"
	c.TLSAddr = "0.0.0.0:443"
	c.TLSCert = "/nonexistent.crt"
	c.TLSKey = "/nonexistent.key"
	errs = Validate(c)
	if errorsContain(errs, "fallback") || errorsContain(errs, "public_host is required") || errorsContain(errs, "tls_addr, tls_cert") {
		t.Errorf("complete vpn configuration rejected: %v", errs)
	}
}
