package replica

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// rotate returns a snapshot signed by m that announces next as the new key.
func (m masterKeys) rotate(t *testing.T, next masterKeys, version uint64, doc string) []byte {
	t.Helper()
	s, err := snapshot.SignRotation(m.priv, next.public(t), version, time.Now(), doc)
	if err != nil {
		t.Fatal(err)
	}
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReplicaFollowsRotationThenNewKey(t *testing.T) {
	m1, m2 := newMaster(t), newMaster(t)
	src := newSource(t, m1.rotate(t, m2, 1, policyBlock))
	s := newSyncer(t, m1, src)

	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !s.tracker.Key().Equal(m2.public(t)) {
		t.Fatal("replica did not switch to the announced key")
	}

	// The old key no longer signs anything the replica accepts.
	src.set(m1.snapshot(t, 2, policyPermit))
	if applied, _ := s.Once(t.Context()); applied {
		t.Fatal("snapshot signed with the rotated-out key was applied")
	}
	src.set(m2.snapshot(t, 2, policyPermit))
	if applied, err := s.Once(t.Context()); err != nil || !applied {
		t.Fatalf("snapshot from the new key not applied: %v", err)
	}
}

func TestRestartFollowsRotationChain(t *testing.T) {
	m1, m2, m3 := newMaster(t), newMaster(t), newMaster(t)
	state := filepath.Join(t.TempDir(), "state.json")
	src := newSource(t, m1.rotate(t, m2, 1, policyBlock))
	first := newSyncerAt(t, m1, state, src)
	if _, err := first.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Second rotation, by the second key.
	src.set(m2.rotate(t, m3, 2, policyBlock))
	if _, err := first.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	src.set(m3.snapshot(t, 3, policyPermit))
	if _, err := first.Once(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The configuration still pins the first key. The restart must follow both
	// rotations from it.
	src.srv.Close()
	second := newSyncerAt(t, m1, state, src)
	if err := second.Restore(); err != nil {
		t.Fatalf("restore after two rotations: %v", err)
	}
	if second.Version() != 3 || !second.tracker.Key().Equal(m3.public(t)) {
		t.Fatalf("restored version %d with wrong key", second.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "permit" {
		t.Fatalf("restored policy %q, want permit", c.ACL.Default)
	}
}

func TestRestartRefusesForgedRotationChain(t *testing.T) {
	m1, attacker := newMaster(t), newMaster(t)
	other := newMaster(t)
	state := filepath.Join(t.TempDir(), "state.json")

	// A state file whose rotation is signed by a key the configuration never
	// pinned. The chain must start at the configured key, so it is refused.
	link, _ := snapshot.SignRotation(attacker.priv, other.public(t), 1, time.Now(), policyBlock)
	fake, _ := snapshot.Sign(other.priv, 2, time.Now(), policyPermit)
	fake.Rotations = []snapshot.Snapshot{link}
	if err := saveState(state, fake); err != nil {
		t.Fatal(err)
	}

	s := newSyncerAt(t, m1, state, newSource(t, m1.snapshot(t, 1, policyBlock)))
	if err := s.Restore(); err == nil {
		t.Fatal("forged rotation chain accepted")
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" || len(c.ACL.Permit) != 0 {
		t.Fatalf("forged state used: %+v", c.ACL)
	}
}

func TestReplicaOfflineDuringRotationFollowsChain(t *testing.T) {
	m1, m2 := newMaster(t), newMaster(t)
	// The replica pinned m1 and was offline while the master moved to m2. The
	// master's snapshot carries the rotation, so the replica follows it without
	// being re-pinned.
	link, err := snapshot.SignRotation(m1.priv, m2.public(t), 5, time.Now(), policyBlock)
	if err != nil {
		t.Fatal(err)
	}
	next, err := snapshot.Sign(m2.priv, 6, time.Now(), policyPermit)
	if err != nil {
		t.Fatal(err)
	}
	next.Rotations = []snapshot.Snapshot{link}
	data, err := next.Encode()
	if err != nil {
		t.Fatal(err)
	}
	s := newSyncer(t, m1, newSource(t, data))
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatalf("missed rotation not followed: %v", err)
	}
	if s.Version() != 6 {
		t.Fatalf("version %d, want 6", s.Version())
	}
}

func TestReplicaRefusesMissedRotationSignedByUnknownKey(t *testing.T) {
	m1, m2 := newMaster(t), newMaster(t)
	attacker := newMaster(t)
	// The chain's first link is not signed by the pinned key, so the snapshot
	// that follows it is not trusted either, even though m2 signed it.
	link, err := snapshot.SignRotation(attacker.priv, m2.public(t), 5, time.Now(), policyBlock)
	if err != nil {
		t.Fatal(err)
	}
	next, err := snapshot.Sign(m2.priv, 6, time.Now(), policyPermit)
	if err != nil {
		t.Fatal(err)
	}
	next.Rotations = []snapshot.Snapshot{link}
	data, err := next.Encode()
	if err != nil {
		t.Fatal(err)
	}
	s := newSyncer(t, m1, newSource(t, data))
	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("snapshot behind a forged rotation accepted")
	}
	if s.Version() != 0 {
		t.Fatalf("version %d accepted behind a forged rotation", s.Version())
	}
	if c, _ := config.GetConfig(); c.ACL.Default != "block" {
		t.Fatal("replica did not deny all")
	}
}

func TestSavedStateHoldsNoPrivateKeyMaterial(t *testing.T) {
	m1, m2 := newMaster(t), newMaster(t)
	state := filepath.Join(t.TempDir(), "state.json")
	s := newSyncerAt(t, m1, state, newSource(t, m1.rotate(t, m2, 1, policyBlock)))
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []masterKeys{m1, m2} {
		seed := base64.StdEncoding.EncodeToString(m.priv.Seed())
		if strings.Contains(string(data), seed) {
			t.Fatal("state file contains a private signing key")
		}
	}
	// The rotation is the current snapshot, so it is saved as the snapshot and
	// the chain before it is empty.
	if !strings.Contains(string(data), `"key_next"`) {
		t.Fatal("announced key not saved with the snapshot")
	}
}
