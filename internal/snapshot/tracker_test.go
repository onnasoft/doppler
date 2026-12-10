package snapshot

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func signed(t *testing.T, priv ed25519.PrivateKey, version uint64, config string) Snapshot {
	t.Helper()
	s, err := Sign(priv, version, time.Now(), config)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTrackerAcceptsIncreasingVersions(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)

	if _, ok := tr.Current(); ok {
		t.Fatal("new tracker reports an accepted snapshot")
	}
	if tr.Version() != 0 {
		t.Fatalf("new tracker version = %d, want 0", tr.Version())
	}

	for _, v := range []uint64{1, 2, 10} {
		if err := tr.Accept(signed(t, priv, v, sampleConfig)); err != nil {
			t.Fatalf("version %d rejected: %v", v, err)
		}
		if tr.Version() != v {
			t.Fatalf("version after accepting %d = %d", v, tr.Version())
		}
	}
}

func TestTrackerRejectsOlderAndEqualVersions(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)
	if err := tr.Accept(signed(t, priv, 5, sampleConfig)); err != nil {
		t.Fatal(err)
	}

	for _, v := range []uint64{4, 1, 5} {
		err := tr.Accept(signed(t, priv, v, "ACL:\n  default: permit\n"))
		if !errors.Is(err, ErrNotNewer) {
			t.Fatalf("version %d accepted after 5: %v", v, err)
		}
	}

	current, _ := tr.Current()
	if current.Version != 5 || current.Config != sampleConfig {
		t.Fatalf("accepted snapshot changed by rejected ones: version %d", current.Version)
	}
}

func TestTrackerRollbackWithOldValidSnapshotIsRefused(t *testing.T) {
	// A stale mirror serves an old but genuinely signed snapshot. It must not
	// roll the replica back to a policy that was later changed.
	pub, priv := newKeys(t)
	tr := NewTracker(pub)
	old := signed(t, priv, 1, "ACL:\n  default: permit\n")
	if err := tr.Accept(signed(t, priv, 2, sampleConfig)); err != nil {
		t.Fatal(err)
	}
	if err := tr.Accept(old); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("rollback to version 1 accepted: %v", err)
	}
}

func TestTrackerInvalidSnapshotDoesNotChangeState(t *testing.T) {
	pub, priv := newKeys(t)
	_, otherPriv := newKeys(t)
	tr := NewTracker(pub)
	if err := tr.Accept(signed(t, priv, 3, sampleConfig)); err != nil {
		t.Fatal(err)
	}

	// Higher version, but signed by another key.
	if err := tr.Accept(signed(t, otherPriv, 99, sampleConfig)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("snapshot from another key accepted: %v", err)
	}
	// Higher version, valid key, but changed config after signing.
	forged := signed(t, priv, 100, sampleConfig)
	forged.Config = strings.Replace(forged.Config, "block", "permit", 1)
	if err := tr.Accept(forged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered snapshot accepted: %v", err)
	}
	// Version zero is never valid.
	if err := tr.Accept(signed(t, priv, 0, sampleConfig)); err == nil {
		t.Fatal("version 0 accepted")
	}

	if tr.Version() != 3 {
		t.Fatalf("state changed by rejected snapshots: version %d", tr.Version())
	}
}

func TestTrackerRejectsVersionZeroFirst(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)
	if err := tr.Accept(signed(t, priv, 0, sampleConfig)); err == nil {
		t.Fatal("version 0 accepted as first snapshot")
	}
	if _, ok := tr.Current(); ok {
		t.Fatal("state set by rejected first snapshot")
	}
}

func TestTrackerConcurrentAcceptsKeepHighest(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)

	// Build the snapshots before starting goroutines: signed calls t.Fatal,
	// which must not run outside the test goroutine.
	snaps := make([]Snapshot, 0, 50)
	for v := uint64(1); v <= 50; v++ {
		snaps = append(snaps, signed(t, priv, v, sampleConfig))
	}

	var wg sync.WaitGroup
	for _, s := range snaps {
		wg.Add(1)
		go func(s Snapshot) {
			defer wg.Done()
			_ = tr.Accept(s)
		}(s)
	}
	wg.Wait()

	if tr.Version() != 50 {
		t.Fatalf("after concurrent accepts, version = %d, want 50", tr.Version())
	}
}

func TestTrackerAcceptWithStoresOnlyWhenApplySucceeds(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)
	if err := tr.Accept(signed(t, priv, 1, sampleConfig)); err != nil {
		t.Fatal(err)
	}

	failing := errors.New("configuration rejected")
	err := tr.AcceptWith(signed(t, priv, 2, sampleConfig), func(Snapshot) error { return failing })
	if !errors.Is(err, failing) {
		t.Fatalf("apply error not returned: %v", err)
	}
	if tr.Version() != 1 {
		t.Fatalf("version advanced to %d although apply failed", tr.Version())
	}

	var applied uint64
	if err := tr.AcceptWith(signed(t, priv, 3, sampleConfig), func(s Snapshot) error {
		applied = s.Version
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if applied != 3 || tr.Version() != 3 {
		t.Fatalf("apply saw version %d, accepted %d", applied, tr.Version())
	}
}

func TestTrackerAcceptWithDoesNotApplyOlderVersions(t *testing.T) {
	pub, priv := newKeys(t)
	tr := NewTracker(pub)
	if err := tr.Accept(signed(t, priv, 5, sampleConfig)); err != nil {
		t.Fatal(err)
	}
	called := false
	err := tr.AcceptWith(signed(t, priv, 4, sampleConfig), func(Snapshot) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrNotNewer) || called {
		t.Fatalf("older version reached apply: err=%v called=%v", err, called)
	}
}
