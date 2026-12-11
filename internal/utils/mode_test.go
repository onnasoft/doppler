package utils

import (
	"testing"

	"github.com/onnasoft/doppler/config"
)

// Mode "vpn": no intranet address is reached, whatever the permits say.
func TestVPNModeDeniesIntranetEvenWhenPermitted(t *testing.T) {
	cases := []struct {
		name string
		acl  config.ACL
		host string
	}{
		{"permitted by IP", config.ACL{Mode: "vpn", Default: "permit", Permit: []string{"10.1.2.3"}}, "10.1.2.3"},
		{"permitted by CIDR", config.ACL{Mode: "vpn", Default: "permit", Permit: []string{"10.0.0.0/8"}}, "10.9.9.9"},
		{"loopback permitted", config.ACL{Mode: "vpn", Default: "permit", Permit: []string{"127.0.0.1"}}, "127.0.0.1"},
		{"block_special_ranges false is ignored", config.ACL{Mode: "vpn", Default: "permit", BlockSpecialRanges: false}, "192.168.1.1"},
		{"ipv6 unique local", config.ACL{Mode: "vpn", Default: "permit", Permit: []string{"fd00::/8"}}, "fd00::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if d := DecideACL(c.host, c.acl); d.Allowed || d.Reason != ReasonSpecialRange {
				t.Fatalf("got allowed=%v reason=%s, want denied as %s", d.Allowed, d.Reason, ReasonSpecialRange)
			}
		})
	}
}

// Mode "vpn" still allows public destinations under the normal ACL.
func TestVPNModeAllowsPublicAddresses(t *testing.T) {
	acl := config.ACL{Mode: "vpn", Default: "block", Permit: []string{"8.8.8.8"}}
	if d := DecideACL("8.8.8.8", acl); !d.Allowed {
		t.Fatalf("public permitted address denied: %s", d.Reason)
	}
	if d := DecideACL("1.1.1.1", acl); d.Allowed {
		t.Fatalf("public address outside the ACL allowed: %s", d.Reason)
	}
}

// Mode "intranet": intranet addresses follow the ACL like any other address.
func TestIntranetModeFollowsACL(t *testing.T) {
	denied := config.ACL{Mode: "intranet", Default: "block"}
	if d := DecideACL("10.1.2.3", denied); d.Allowed {
		t.Fatalf("intranet address outside the ACL allowed: %s", d.Reason)
	}
	permitted := config.ACL{Mode: "intranet", Default: "block", Permit: []string{"10.1.2.3"}}
	if d := DecideACL("10.1.2.3", permitted); !d.Allowed {
		t.Fatalf("permitted intranet address denied: %s", d.Reason)
	}
	open := config.ACL{Mode: "intranet", Default: "permit"}
	if d := DecideACL("10.1.2.3", open); !d.Allowed {
		t.Fatalf("intranet under default permit denied: %s", d.Reason)
	}
}

// Empty mode keeps the legacy behaviour: block_special_ranges decides.
func TestLegacyModeUnchanged(t *testing.T) {
	on := config.ACL{Default: "permit", BlockSpecialRanges: true}
	if d := DecideACL("10.1.2.3", on); d.Allowed {
		t.Fatalf("special range allowed with block_special_ranges true: %s", d.Reason)
	}
	off := config.ACL{Default: "permit", BlockSpecialRanges: false}
	if d := DecideACL("10.1.2.3", off); !d.Allowed {
		t.Fatalf("special range denied with block_special_ranges false: %s", d.Reason)
	}
	permitted := config.ACL{Default: "permit", BlockSpecialRanges: true, Permit: []string{"10.1.2.3"}}
	if d := DecideACL("10.1.2.3", permitted); !d.Allowed {
		t.Fatalf("explicit IP permit should override block_special_ranges: %s", d.Reason)
	}
}

func TestSpecialPermitsListsIntranetEntries(t *testing.T) {
	got := SpecialPermits([]string{"10.0.0.0/8", "8.8.8.8", "192.168.1.5", "example.com"})
	want := map[string]bool{"10.0.0.0/8": true, "192.168.1.5": true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("unexpected %q in %v", g, got)
		}
	}
}
