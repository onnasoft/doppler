package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func syncErrors(t *testing.T, mutate func(*Config)) string {
	t.Helper()
	c := defaults()
	c.ACL.Default = "block"
	c.TLSAddr = ":5443"
	c.TLSCert = filepath.Join(t.TempDir(), "tls.crt")
	c.TLSKey = filepath.Join(t.TempDir(), "tls.key")
	os.WriteFile(c.TLSCert, []byte("x"), 0o600)
	os.WriteFile(c.TLSKey, []byte("x"), 0o600)
	mutate(&c)
	return strings.Join(Validate(c), "\n")
}

func TestValidateSyncListenNeedsTLS(t *testing.T) {
	got := syncErrors(t, func(c *Config) {
		c.Sync.Listen = ":5444"
		c.TLSCert = ""
	})
	if !strings.Contains(got, "sync.listen: tls_cert and tls_key are required") {
		t.Fatalf("missing TLS not reported: %q", got)
	}
}

func TestValidateSyncListenMustNotCollide(t *testing.T) {
	got := syncErrors(t, func(c *Config) {
		c.Sync.Listen = ":5443"
	})
	if !strings.Contains(got, "must differ") {
		t.Fatalf("port collision not reported: %q", got)
	}
}

func TestValidateSnapshotNeedsSyncListen(t *testing.T) {
	got := syncErrors(t, func(c *Config) {
		c.Sync.SnapshotFile = "/etc/doppler/snapshot.json"
	})
	if !strings.Contains(got, "sync.listen: required") {
		t.Fatalf("snapshot served with no sync.listen: %q", got)
	}
}

func TestValidateAcceptsSyncListen(t *testing.T) {
	got := syncErrors(t, func(c *Config) {
		c.Sync.Listen = ":5444"
		c.Sync.SnapshotFile = "/etc/doppler/snapshot.json"
	})
	if strings.Contains(got, "sync.") {
		t.Fatalf("valid sync settings refused: %q", got)
	}
}
