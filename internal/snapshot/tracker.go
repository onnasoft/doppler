package snapshot

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
)

// ErrNotNewer means the snapshot's version is not higher than the version the
// replica already accepted. Older versions are never applied, so a replica
// cannot be rolled back, even by a valid signed snapshot from a stale mirror.
var ErrNotNewer = errors.New("snapshot is not newer than the accepted version")

// Tracker holds the last snapshot a replica accepted. It enforces the two rules
// for accepting a snapshot: the signature must be valid for the pinned key, and
// the version must be higher than the accepted one.
//
// When an accepted snapshot carries key_next, the Tracker pins the new key for
// the snapshots that follow.
//
// A Tracker is safe for concurrent use.
type Tracker struct {
	mu      sync.Mutex
	pub     ed25519.PublicKey
	current Snapshot
	has     bool
}

// NewTracker returns a Tracker that accepts snapshots signed by pub and has not
// accepted any yet.
func NewTracker(pub ed25519.PublicKey) *Tracker {
	return &Tracker{pub: pub}
}

// Accept verifies s and stores it if it is the newest version seen. On error,
// the accepted snapshot is left unchanged.
func (t *Tracker) Accept(s Snapshot) error {
	return t.AcceptWith(s, nil)
}

// AcceptWith is Accept with one more step. After the checks pass, apply runs
// with s; if it returns an error, s is not stored. A replica activates the
// configuration in apply, so the accepted version and the running configuration
// always match. apply may be nil.
func (t *Tracker) AcceptWith(s Snapshot, apply func(Snapshot) error) error {
	if s.Version == 0 {
		return errors.New("snapshot version must be at least 1")
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if err := s.Verify(t.pub); err != nil {
		return err
	}
	if t.has && s.Version <= t.current.Version {
		return ErrNotNewer
	}
	next, err := s.NextKey()
	if err != nil {
		return fmt.Errorf("key_next: %w", err)
	}
	if next != nil && ed25519.PublicKey(next).Equal(t.pub) {
		return errors.New("key_next is the current key")
	}
	if apply != nil {
		if err := apply(s); err != nil {
			return err
		}
	}
	t.current = s
	t.has = true
	if next != nil {
		t.pub = next
	}
	return nil
}

// Key returns the public key that the next snapshot must be signed with.
func (t *Tracker) Key() ed25519.PublicKey {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append(ed25519.PublicKey(nil), t.pub...)
}

// Current returns the accepted snapshot. The second result is false if none has
// been accepted yet.
func (t *Tracker) Current() (Snapshot, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current, t.has
}

// Version returns the accepted version, or 0 if none has been accepted.
func (t *Tracker) Version() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.has {
		return 0
	}
	return t.current.Version
}
