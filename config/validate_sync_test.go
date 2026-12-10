package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// writeCert writes a self-signed certificate to path, as a CA or as a server
// certificate, and returns the path.
func writeCert(t *testing.T, path string, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         isCA,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		tmpl.BasicConstraintsValid = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestValidateRefusesCAAsTLSCert(t *testing.T) {
	dir := t.TempDir()
	c := defaults()
	c.ACL.Default = "block"
	c.TLSAddr = ":5443"
	c.TLSKey = filepath.Join(dir, "tls.key")
	os.WriteFile(c.TLSKey, []byte("x"), 0o600)

	c.TLSCert = writeCert(t, filepath.Join(dir, "ca.crt"), true)
	if got := strings.Join(Validate(c), "\n"); !strings.Contains(got, "is a CA certificate") {
		t.Fatalf("CA accepted as tls_cert: %q", got)
	}

	c.TLSCert = writeCert(t, filepath.Join(dir, "tls.crt"), false)
	if got := strings.Join(Validate(c), "\n"); strings.Contains(got, "tls_cert") {
		t.Fatalf("server certificate refused: %q", got)
	}
}
