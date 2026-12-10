package replica

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// replicaWithDownstream writes a replica configuration that also lists one
// downstream replica allowed to copy snapshots from it.
func replicaWithDownstream(t *testing.T, m masterKeys, statePath, srcURL string) *Syncer {
	t.Helper()
	body := "addr: \":5000\"\ntls_cert: \"c\"\ntls_key: \"k\"\nsync:\n  listen: \"127.0.0.1:45444\"\n  sources:\n    - \"" + srcURL + "\"\n" +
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
