package replica

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/onnasoft/doppler/internal/snapshot"
)

// saveState writes the accepted snapshot to path atomically: the data goes to a
// temporary file in the same directory, is synced, and then renamed over path.
// A crash leaves either the old file or the new one, never a partial file.
func saveState(path string, s snapshot.Snapshot) error {
	data, err := s.Encode()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// loadState reads the snapshot saved at path and verifies it with pub. It
// returns false and no error when there is no saved snapshot. A file that exists
// but is not a valid snapshot for pub is an error: it is not used.
func loadState(path string, pub ed25519.PublicKey) (snapshot.Snapshot, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot.Snapshot{}, false, nil
	}
	if err != nil {
		return snapshot.Snapshot{}, false, err
	}
	s, err := snapshot.Decode(data)
	if err != nil {
		return snapshot.Snapshot{}, false, fmt.Errorf("saved snapshot %s: %w", path, err)
	}
	if err := s.Verify(pub); err != nil {
		return snapshot.Snapshot{}, false, fmt.Errorf("saved snapshot %s: %w", path, err)
	}
	return s, true, nil
}
