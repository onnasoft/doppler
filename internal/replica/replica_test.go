package replica

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// masterKeys is the key pair of a fake master.
type masterKeys struct {
	pubText string
	priv    ed25519.PrivateKey
}

func newMaster(t *testing.T) masterKeys {
	t.Helper()
	pubText, privText, err := snapshot.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := snapshot.ParsePrivateKey(privText)
	if err != nil {
		t.Fatal(err)
	}
	return masterKeys{pubText: pubText, priv: priv}
}

// public returns the public key matching the master's private key.
func (m masterKeys) public(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, err := snapshot.ParsePublicKey(m.pubText)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func (m masterKeys) snapshot(t *testing.T, version uint64, doc string) []byte {
	t.Helper()
	s, err := snapshot.Sign(m.priv, version, time.Now(), doc)
	if err != nil {
		t.Fatal(err)
	}
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// source is a TLS server that serves whatever body it was last given.
type source struct {
	srv  *httptest.Server
	mu   sync.Mutex
	body []byte
}

func newSource(t *testing.T, body []byte) *source {
	t.Helper()
	src := &source{body: body}
	src.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src.mu.Lock()
		defer src.mu.Unlock()
		w.Write(src.body)
	}))
	t.Cleanup(src.srv.Close)
	return src
}

func (s *source) set(body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
}

func (s *source) url() string { return s.srv.URL + "/config" }

// replicaConfig writes a replica's local configuration and points config at it.
func replicaConfig(t *testing.T, m masterKeys, statePath string, sources ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("addr: \":5000\"\nsync:\n  sources:\n")
	for _, s := range sources {
		b.WriteString("    - \"" + s + "\"\n")
	}
	b.WriteString("  public_key: \"" + m.pubText + "\"\n  poll_seconds: 1\n")
	b.WriteString("  state_file: \"" + statePath + "\"\n")
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	config.Reset()
	t.Cleanup(config.Reset)
	config.SetPath(p)
}

func newSyncer(t *testing.T, m masterKeys, srcs ...*source) *Syncer {
	t.Helper()
	return newSyncerAt(t, m, filepath.Join(t.TempDir(), "state.json"), srcs...)
}

// newSyncerAt is newSyncer with the state file at statePath, so two syncers can
// share one state file, as a restarted replica does.
func newSyncerAt(t *testing.T, m masterKeys, statePath string, srcs ...*source) *Syncer {
	t.Helper()
	urls := make([]string, 0, len(srcs))
	for _, s := range srcs {
		urls = append(urls, s.url())
	}
	replicaConfig(t, m, statePath, urls...)
	c, err := config.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	// The test servers use self-signed certificates, so trust them directly.
	client := srcs[0].srv.Client()
	s, err := New(c.Sync, client, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const policyBlock = "ACL:\n  default: block\n  permit:\n    - \"*.example.com\"\n"
const policyPermit = "ACL:\n  default: permit\n"

func TestOnceAppliesNewerSnapshot(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)

	applied, err := s.Once(context.Background())
	if err != nil || !applied {
		t.Fatalf("first sync: applied=%v err=%v", applied, err)
	}
	if s.Version() != 1 {
		t.Fatalf("accepted version = %d, want 1", s.Version())
	}
	c, _ := config.GetConfig()
	if c.ACL.Default != "block" || len(c.ACL.Permit) != 1 {
		t.Fatalf("snapshot policy not active: %+v", c.ACL)
	}
}

func TestOnceReportsUpToDate(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	if _, err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}

	applied, err := s.Once(context.Background())
	if err != nil || applied {
		t.Fatalf("same version again: applied=%v err=%v, want false,nil", applied, err)
	}
}

func TestOnceRejectsForgedSnapshotAndKeepsPolicy(t *testing.T) {
	m := newMaster(t)
	other := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	if _, err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A higher version, but signed by someone else's key.
	src.set(other.snapshot(t, 2, policyPermit))
	if _, err := s.Once(context.Background()); err == nil {
		t.Fatal("snapshot signed by another key was accepted")
	}
	if s.Version() != 1 {
		t.Fatalf("version changed to %d by a forged snapshot", s.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" {
		t.Fatalf("forged snapshot changed the policy to %q", c.ACL.Default)
	}
}

func TestOnceRejectsValidSignatureWithInvalidConfig(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	if _, err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The master signed a configuration that fails validation. It must not be
	// activated, and the accepted version must not move, so a fixed snapshot
	// with the same version number can still be published later.
	src.set(m.snapshot(t, 2, "ACL:\n  default: allow\n"))
	if _, err := s.Once(context.Background()); err == nil {
		t.Fatal("invalid configuration was activated")
	}
	if s.Version() != 1 {
		t.Fatalf("version advanced to %d for an invalid configuration", s.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" {
		t.Fatalf("invalid configuration changed the policy to %q", c.ACL.Default)
	}
}

func TestOnceFallsBackToNextSource(t *testing.T) {
	m := newMaster(t)
	down := newSource(t, nil)
	down.srv.Close() // unreachable
	up := newSource(t, m.snapshot(t, 4, policyBlock))
	s := newSyncer(t, m, down, up)

	applied, err := s.Once(context.Background())
	if err != nil || !applied {
		t.Fatalf("second source not used: applied=%v err=%v", applied, err)
	}
	if s.Version() != 4 {
		t.Fatalf("accepted version = %d, want 4", s.Version())
	}
}

func TestOnceFailsWhenNoSourceAnswers(t *testing.T) {
	m := newMaster(t)
	down := newSource(t, nil)
	down.srv.Close()
	s := newSyncer(t, m, down)

	if _, err := s.Once(context.Background()); err == nil {
		t.Fatal("no usable source, but no error")
	}
	// Before any snapshot, the replica denies everything.
	if c, _ := config.GetConfig(); c.ACL.Default != "block" || len(c.ACL.Permit) != 0 {
		t.Fatalf("replica without a snapshot must deny all, got %+v", c.ACL)
	}
}

func TestRunAppliesThenStopsOnCancel(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for s.Version() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Version() != 1 {
		t.Fatal("Run did not apply the snapshot")
	}

	// A newer version published later is picked up at the next poll.
	src.set(m.snapshot(t, 2, policyPermit))
	deadline = time.Now().Add(5 * time.Second)
	for s.Version() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Version() != 2 {
		t.Fatal("Run did not pick up version 2 at the next poll")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}

func TestNewRejectsBadSettings(t *testing.T) {
	if _, err := New(config.Sync{Sources: []string{"https://m/config"}, PublicKey: "bad", PollSeconds: 1}, nil, nil); err == nil {
		t.Error("bad public key accepted")
	}
	if _, err := New(config.Sync{PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", PollSeconds: 1}, nil, nil); err == nil {
		t.Error("no sources accepted")
	}
	if _, err := New(config.Sync{Sources: []string{"https://m/config"}, PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", PollSeconds: 0}, nil, nil); err == nil {
		t.Error("zero poll interval accepted")
	}
}

// mustPriv returns the private key of a fake master for signing in tests.
func mustPriv(t *testing.T, m masterKeys) ed25519.PrivateKey {
	t.Helper()
	return m.priv
}

func timeNow() time.Time { return time.Now() }
