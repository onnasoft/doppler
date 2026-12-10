package snapshot

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// A tracker that pinned the old key follows a rotation it did not see, through
// the chain the newer snapshot carries.
func TestTrackerFollowsMissedRotation(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, priv2 := newKeys(t)
	tr := NewTracker(pub1)
	if err := tr.Accept(signed(t, priv1, 1, "a")); err != nil {
		t.Fatal(err)
	}

	link, err := SignRotation(priv1, pub2, 2, time.Now(), "b")
	if err != nil {
		t.Fatal(err)
	}
	s3, err := Sign(priv2, 3, time.Now(), "c")
	if err != nil {
		t.Fatal(err)
	}
	s3.Rotations = []Snapshot{link}
	if err := tr.Accept(s3); err != nil {
		t.Fatalf("missed rotation not followed: %v", err)
	}
	if !tr.Key().Equal(pub2) {
		t.Fatal("tracker did not switch to the new key")
	}
	if tr.Version() != 3 {
		t.Fatalf("version %d, want 3", tr.Version())
	}
}

// A chain that does not start from the pinned key, or that is out of order, is
// refused and leaves the accepted snapshot unchanged.
func TestTrackerRefusesBrokenRotationChain(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, priv2 := newKeys(t)
	_, attacker := newKeys(t)

	rot := func(priv ed25519.PrivateKey, version uint64) Snapshot {
		s, err := SignRotation(priv, pub2, version, time.Now(), "b")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	plain := func(version uint64) Snapshot {
		s, err := Sign(priv1, version, time.Now(), "p")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := map[string][]Snapshot{
		"link signed by an unpinned key": {rot(attacker, 2)},
		"link without key_next":          {plain(2)},
		"link at the snapshot's version": {rot(priv1, 4)},
		"links out of order":             {rot(priv1, 3), rot(priv1, 2)},
	}
	for name, chain := range cases {
		t.Run(name, func(t *testing.T) {
			tr := NewTracker(pub1)
			if err := tr.Accept(signed(t, priv1, 1, "a")); err != nil {
				t.Fatal(err)
			}
			s4, err := Sign(priv2, 4, time.Now(), "d")
			if err != nil {
				t.Fatal(err)
			}
			s4.Rotations = chain
			if err := tr.Accept(s4); err == nil {
				t.Fatal("broken rotation chain accepted")
			}
			if tr.Version() != 1 || !tr.Key().Equal(pub1) {
				t.Fatalf("state changed: version %d", tr.Version())
			}
		})
	}
}

// A replica installed after a rotation pins the new key. The history the master
// sends still holds the rotation from the old key, which it cannot verify. That
// link is skipped, and the snapshot is accepted from the pinned key.
func TestTrackerSkipsRotationsBeforePinnedKey(t *testing.T) {
	_, priv1 := newKeys(t)
	pub2, priv2 := newKeys(t)
	pub3, priv3 := newKeys(t)
	_ = priv3

	old, err := SignRotation(priv1, pub2, 2, time.Now(), "b")
	if err != nil {
		t.Fatal(err)
	}
	rot, err := SignRotation(priv2, pub3, 4, time.Now(), "c")
	if err != nil {
		t.Fatal(err)
	}
	s5, err := Sign(priv3, 5, time.Now(), "d")
	if err != nil {
		t.Fatal(err)
	}
	s5.Rotations = []Snapshot{old, rot}

	tr := NewTracker(pub2)
	if err := tr.Accept(s5); err != nil {
		t.Fatalf("snapshot behind pre-pin history refused: %v", err)
	}
	if !tr.Key().Equal(pub3) {
		t.Fatal("tracker did not follow the rotation from the pinned key")
	}
}
