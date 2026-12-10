package replica

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// replicaWithDownstream writes a replica configuration that also lists one
// downstream replica allowed to copy snapshots from it.
func replicaWithDownstream(t *testing.T, m masterKeys, statePath, srcURL string) *Syncer {
	t.Helper()
	body := "addr: \":5000\"\ntls_cert: \"" + leafCert(t) + "\"\ntls_key: \"k\"\nsync:\n  listen: \"127.0.0.1:45444\"\n  sources:\n    - \"" + srcURL + "\"\n" +
		"  public_key: \"" + m.pubText + "\"\n  poll_seconds: 1\n" +
		"  state_file: \"" + statePath + "\"\n" +
		"  replicas:\n    downstream: \"" + TokenHash(testToken) + "\"\n"
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	config.Reset()
	t.Cleanup(config.Reset)
	config.SetPath(p)

	c, err := config.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(c.Sync, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReplicaServesAcceptedSnapshotToDownstream(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 7, policyBlock))
	s := replicaWithDownstream(t, m, filepath.Join(t.TempDir(), "state.json"), src.url())
	s.client = src.srv.Client()
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	Share(s)
	t.Cleanup(func() { active.Store(nil) })

	rec := do(t, true, "Bearer "+testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	got, err := snapshot.Decode(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	// The copy is verified by the downstream replica with the master's key, so
	// it must pass the same check as a copy from the master.
	pub, _ := snapshot.ParsePublicKey(m.pubText)
	if err := got.Verify(pub); err != nil {
		t.Fatalf("copy from replica does not verify: %v", err)
	}
	if got.Version != 7 || got.Config != policyBlock {
		t.Fatalf("copy is version %d, want 7", got.Version)
	}
}

func TestReplicaServesNothingBeforeAcceptingAnything(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := replicaWithDownstream(t, m, filepath.Join(t.TempDir(), "state.json"), src.url())
	Share(s)
	t.Cleanup(func() { active.Store(nil) })

	if rec := do(t, true, "Bearer "+testToken); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d before any snapshot, want 503", rec.Code)
	}
}

func TestReplicaCopyRequiresToken(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := replicaWithDownstream(t, m, filepath.Join(t.TempDir(), "state.json"), src.url())
	s.client = src.srv.Client()
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	Share(s)
	t.Cleanup(func() { active.Store(nil) })

	if rec := do(t, true, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("copy served without a token: %d", rec.Code)
	}
}

// leafCert writes a server certificate (not a CA) to the test's temp dir and
// returns its path, so a configuration that names it passes validation.
func leafCert(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
