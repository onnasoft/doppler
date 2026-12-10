package snapshot

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestRotationSignedByCurrentKeyOnly(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, _ := newKeys(t)
	s, err := SignRotation(priv1, pub2, 1, time.Now(), "ACL:\n  default: block\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(pub1); err != nil {
		t.Fatalf("rotation not accepted under the current key: %v", err)
	}
	if err := s.Verify(pub2); err == nil {
		t.Fatal("rotation accepted under the new key before it took effect")
	}
	next, err := s.NextKey()
	if err != nil || !next.Equal(pub2) {
		t.Fatalf("NextKey = %v, %v; want the new key", next, err)
	}
}

func TestKeyNextIsCovered(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, _ := newKeys(t)
	pub3, _ := newKeys(t)
	s, _ := SignRotation(priv1, pub2, 1, time.Now(), "x")
	// Replacing the announced key must break the signature.
	s.KeyNext = encode(pub3)
	if err := s.Verify(pub1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("changed key_next accepted: %v", err)
	}
}

func TestOrdinarySnapshotHasNoNextKey(t *testing.T) {
	_, priv := newKeys(t)
	s, _ := Sign(priv, 1, time.Now(), "x")
	next, err := s.NextKey()
	if err != nil || next != nil {
		t.Fatalf("NextKey = %v, %v; want nil", next, err)
	}
}

func TestTrackerFollowsRotation(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, priv2 := newKeys(t)
	tr := NewTracker(pub1)

	rot, _ := SignRotation(priv1, pub2, 1, time.Now(), "a")
	if err := tr.Accept(rot); err != nil {
		t.Fatal(err)
	}
	if !tr.Key().Equal(pub2) {
		t.Fatal("tracker did not switch to the announced key")
	}

	old, _ := Sign(priv1, 2, time.Now(), "b")
	if err := tr.Accept(old); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("old key still accepted after rotation: %v", err)
	}
	fresh, _ := Sign(priv2, 2, time.Now(), "b")
	if err := tr.Accept(fresh); err != nil {
		t.Fatalf("new key rejected: %v", err)
	}
}

func TestTrackerRejectsBadKeyNextAndKeepsKey(t *testing.T) {
	pub1, priv1 := newKeys(t)

	// Not a key.
	bad, _ := Sign(priv1, 1, time.Now(), "a")
	bad.KeyNext = "not-a-key"
	bad.Signature, _ = signRaw(priv1, bad)
	tr := NewTracker(pub1)
	if err := tr.Accept(bad); err == nil {
		t.Fatal("invalid key_next accepted")
	}

	// The current key announced as the next key.
	same, _ := SignRotation(priv1, pub1, 1, time.Now(), "a")
	if err := tr.Accept(same); err == nil {
		t.Fatal("key_next equal to the current key accepted")
	}
	if !tr.Key().Equal(pub1) || tr.Version() != 0 {
		t.Fatal("rejected rotation changed the tracker")
	}
}

func TestTrackerRotationNotAppliedWhenApplyFails(t *testing.T) {
	pub1, priv1 := newKeys(t)
	pub2, _ := newKeys(t)
	tr := NewTracker(pub1)
	rot, _ := SignRotation(priv1, pub2, 1, time.Now(), "a")
	err := tr.AcceptWith(rot, func(Snapshot) error { return errors.New("save failed") })
	if err == nil {
		t.Fatal("apply error ignored")
	}
	if !tr.Key().Equal(pub1) {
		t.Fatal("key changed although the rotation was not stored")
	}
}

// encode returns the base64 text form of a public key.
func encode(pub []byte) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// signRaw signs s's message with priv, for building deliberately malformed test
// snapshots. It returns the base64 signature.
func signRaw(priv ed25519.PrivateKey, s Snapshot) (string, error) {
	sig := ed25519.Sign(priv, message(s.Version, s.IssuedAt, s.Config, s.KeyNext))
	return base64.StdEncoding.EncodeToString(sig), nil
}
