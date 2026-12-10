package replica

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/onnasoft/doppler/internal/snapshot"
)

// stateFile is what the replica keeps on disk:
//
//   - Rotations: the earlier key rotations of the snapshot, the same list that
//     the snapshot carries (see snapshot.Snapshot.Rotations). It is kept beside
//     the snapshot so the file reads the same as before.
//   - Snapshot: the last accepted snapshot, without its rotation list.
//
// Keys are not stored. On restart the replica starts from the key in its
// configuration and follows the rotation list, so the key in use is always one
// that the pinned master key signed for. A state file that does not follow that
// chain is not used.
type stateFile struct {
	Rotations []snapshot.Snapshot `json:"rotations,omitempty"`
	Snapshot  snapshot.Snapshot   `json:"snapshot"`
}

// saveState writes the accepted snapshot and its rotation chain to path
// atomically: the data goes to a temporary file in the same directory, is
// synced, and then renamed over path. A crash leaves either the old file or the
// new one, never a partial file.
func saveState(path string, s snapshot.Snapshot) error {
	rotations := s.Rotations
	s.Rotations = nil
	data, err := json.MarshalIndent(stateFile{Rotations: rotations, Snapshot: s}, "", "  ")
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

// loadState reads the state saved at path. It returns the rotation chain and the
// snapshot. It returns false and no error when there is no saved state. A file
// that exists but is not a valid state is an error: it is not used. Verification
// against the key chain happens in Restore.
func loadState(path string) ([]snapshot.Snapshot, snapshot.Snapshot, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, snapshot.Snapshot{}, false, nil
	}
	if err != nil {
		return nil, snapshot.Snapshot{}, false, err
	}
	var f stateFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, snapshot.Snapshot{}, false, fmt.Errorf("saved snapshot %s: %w", path, err)
	}
	if f.Snapshot.Signature == "" {
		// A file written before rotations existed holds the snapshot itself.
		s, err := snapshot.Decode(data)
		if err != nil {
			return nil, snapshot.Snapshot{}, false, fmt.Errorf("saved snapshot %s: %w", path, err)
		}
		return nil, s, true, nil
	}
	return f.Rotations, f.Snapshot, true, nil
}
