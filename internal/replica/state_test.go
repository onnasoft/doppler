package replica

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

func TestRestartResumesFromSavedSnapshotAndNeverGoesBack(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 3, policyBlock))
	state := filepath.Join(t.TempDir(), "state.json")

	first := newSyncerAt(t, m, state, src)
	if _, err := first.Once(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The process restarts with the master unreachable: the saved snapshot is
	// restored before any network access.
	src.srv.Close()
	second := newSyncerAt(t, m, state, src)
	if err := second.Restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if second.Version() != 3 {
		t.Fatalf("restored version = %d, want 3", second.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" || len(c.ACL.Permit) != 1 {
		t.Fatalf("restored policy not active: %+v", c.ACL)
	}
}

func TestRestartRefusesOlderSnapshotFromMirror(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 5, policyBlock))
	state := filepath.Join(t.TempDir(), "state.json")

	first := newSyncerAt(t, m, state, src)
	if _, err := first.Once(t.Context()); err != nil {
		t.Fatal(err)
	}

	// After a restart, a stale but genuinely signed version 2 must not roll the
	// replica back. This is the attack the saved state closes.
	src.set(m.snapshot(t, 2, policyPermit))
	second := newSyncerAt(t, m, state, src)
	if err := second.Restore(); err != nil {
		t.Fatal(err)
	}
	applied, err := second.Once(t.Context())
	if err != nil || applied {
		t.Fatalf("stale snapshot after restart: applied=%v err=%v", applied, err)
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" {
		t.Fatalf("replica rolled back to version 2 policy: %q", c.ACL.Default)
	}
}

func TestFailedSaveRestoresPreviousConfiguration(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The state directory disappears. Version 2 is valid, but it cannot be saved,
	// so it must not stay active or be accepted.
	s.statePath = filepath.Join(t.TempDir(), "gone", "state.json")
	src.set(m.snapshot(t, 2, policyPermit))
	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("unsaved snapshot reported as applied")
	}
	if s.Version() != 1 {
		t.Fatalf("version advanced to %d without being saved", s.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" {
		t.Fatalf("unsaved snapshot left active: %q", c.ACL.Default)
	}
}

func TestFailedFirstSaveDeniesAll(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyPermit))
	s := newSyncer(t, m, src)
	s.statePath = filepath.Join(t.TempDir(), "gone", "state.json")

	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("snapshot that cannot be saved was accepted")
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" || len(c.ACL.Permit) != 0 {
		t.Fatalf("without a saved snapshot the replica must deny all, got %+v", c.ACL)
	}
}

func TestRestoreWithoutSavedFileDeniesAll(t *testing.T) {
	m := newMaster(t)
	s := newSyncer(t, m, newSource(t, m.snapshot(t, 1, policyPermit)))
	if err := s.Restore(); err != nil {
		t.Fatalf("missing state file is not an error: %v", err)
	}
	if s.Version() != 0 {
		t.Fatalf("version %d without a saved file", s.Version())
	}
}

func TestRestoreRejectsTamperedOrForeignStateFile(t *testing.T) {
	m := newMaster(t)
	other := newMaster(t)
	state := filepath.Join(t.TempDir(), "state.json")

	// A file signed by another key.
	foreign, _ := snapshot.Sign(mustPriv(t, other), 9, timeNow(), policyPermit)
	if err := saveState(state, foreign, nil); err != nil {
		t.Fatal(err)
	}
	s := newSyncerAt(t, m, state, newSource(t, m.snapshot(t, 1, policyBlock)))
	if err := s.Restore(); err == nil || !strings.Contains(err.Error(), "invalid snapshot signature") {
		t.Fatalf("foreign state file accepted: %v", err)
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" || len(c.ACL.Permit) != 0 {
		t.Fatalf("foreign state file used: %+v", c.ACL)
	}

	// A file that was edited after it was saved.
	good := m.snapshot(t, 4, policyBlock)
	edited := strings.Replace(string(good), "block", "permit", 1)
	if err := os.WriteFile(state, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(); err == nil {
		t.Fatal("edited state file accepted")
	}
}

func TestRestoreRejectsCorruptFile(t *testing.T) {
	m := newMaster(t)
	state := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(state, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSyncerAt(t, m, state, newSource(t, m.snapshot(t, 1, policyPermit)))
	if err := s.Restore(); err == nil {
		t.Fatal("corrupt state file accepted")
	}
}

func TestSaveStateIsAtomicAndPrivate(t *testing.T) {
	m := newMaster(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	snap, _ := snapshot.Sign(mustPriv(t, m), 1, timeNow(), policyBlock)
	if err := saveState(state, snap, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, want 0600", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %d entries", len(entries))
	}
}
