package snapshot

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
)

// MaxSnapshotBytes bounds how much of a response is read. A configuration is
// far smaller than this, so a larger response is refused instead of buffered.
const MaxSnapshotBytes = 4 << 20

// Fetch downloads a snapshot from url and returns it only if its signature is
// valid for the pinned public key pub. Nothing from an unverified response is
// returned, so a caller cannot use a snapshot that failed verification.
//
// The source does not matter: the master, another replica, or any mirror. Only
// the signature is trusted.
//
// If token is not empty, it is sent as "Authorization: Bearer". The token is
// only for access; it does not replace the signature check.
func Fetch(ctx context.Context, client *http.Client, url string, pub ed25519.PublicKey, token string) (Snapshot, error) {
	return FetchWith(ctx, client, url, func(s Snapshot) error { return s.Verify(pub) }, token)
}

// FetchWith is Fetch with the check made by the caller. check receives the
// decoded snapshot and returns an error to refuse it. A replica passes
// Tracker.Check, which also follows the snapshot's rotation chain.
func FetchWith(ctx context.Context, client *http.Client, url string, check func(Snapshot) error, token string) (Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Snapshot{}, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return Snapshot{}, fmt.Errorf("fetch snapshot: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("fetch snapshot: HTTP %d", resp.StatusCode)
	}

	// Read one byte past the limit to tell a too-large body from an exact fit.
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxSnapshotBytes+1))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	if len(data) > MaxSnapshotBytes {
		return Snapshot{}, fmt.Errorf("snapshot larger than %d bytes", MaxSnapshotBytes)
	}

	s, err := Decode(data)
	if err != nil {
		return Snapshot{}, err
	}
	if err := check(s); err != nil {
		return Snapshot{}, fmt.Errorf("snapshot from %s: %w", url, err)
	}
	return s, nil
}
