package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// publish signs the shared configuration and writes it to the snapshot file the
// master serves (sync.snapshot_file). Unlike sign, it manages the version: the
// next version is one more than the file holds, so the replicas always see a
// newer snapshot. It refuses a configuration that a replica would reject, and a
// configuration identical to the one published, unless -force is given.
func publish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	keyFile := fs.String("key", "", "private key file (master.key)")
	configFile := fs.String("config", "", "shared configuration file")
	out := fs.String("out", "", "snapshot file served by the master (sync.snapshot_file)")
	version := fs.Uint64("version", 0, "version to publish (default: the file's version plus one)")
	next := fs.String("next", "", "public key file of the new master key; publishes a key rotation")
	force := fs.Bool("force", false, "publish even if the configuration did not change")
	fs.Parse(args)
	if *keyFile == "" || *configFile == "" || *out == "" {
		return errors.New("-key, -config and -out are required")
	}

	keyText, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := snapshot.ParsePrivateKey(string(keyText))
	if err != nil {
		return err
	}
	doc, err := os.ReadFile(*configFile)
	if err != nil {
		return err
	}
	if err := config.ValidateShared(doc); err != nil {
		return fmt.Errorf("configuration is not valid, nothing published: %w", err)
	}

	var nextKey ed25519.PublicKey
	if *next != "" {
		text, err := os.ReadFile(*next)
		if err != nil {
			return err
		}
		if nextKey, err = snapshot.ParsePublicKey(string(text)); err != nil {
			return err
		}
	}

	prev, hasPrev, err := readPublished(*out, priv.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if hasPrev && bytes.Equal([]byte(prev.Config), doc) && nextKey == nil && !*force {
		return fmt.Errorf("configuration is unchanged since version %d; use -force to publish it again", prev.Version)
	}

	v := *version
	if v == 0 {
		v = 1
		if hasPrev {
			v = prev.Version + 1
		}
	}
	if hasPrev && v <= prev.Version {
		return fmt.Errorf("version %d is not newer than the published version %d", v, prev.Version)
	}

	var s snapshot.Snapshot
	if nextKey == nil {
		s, err = snapshot.Sign(priv, v, time.Now(), string(doc))
	} else {
		s, err = snapshot.SignRotation(priv, nextKey, v, time.Now(), string(doc))
	}
	if err != nil {
		return err
	}
	// Carry the rotation history forward. The previous snapshot joins it when it
	// announced a key, so a replica that missed the rotation can still follow it.
	if hasPrev {
		s.Rotations = append([]snapshot.Snapshot(nil), prev.Rotations...)
		if prev.KeyNext != "" {
			flat := prev
			flat.Rotations = nil
			s.Rotations = append(s.Rotations, flat)
		}
	}
	// Check the result the way a replica will, before it replaces the file.
	if err := s.Verify(priv.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	data, err := s.Encode()
	if err != nil {
		return err
	}
	if err := writeAtomic(*out, append(data, '\n')); err != nil {
		return err
	}
	fmt.Printf("published version %d to %s (%d bytes of configuration)\n", v, *out, len(doc))
	if nextKey != nil {
		fmt.Println("key rotation announced: sign later snapshots with the new key")
	}
	return nil
}

// readPublished returns the snapshot already in path. A missing file is not an
// error. A file that is not a snapshot, or was signed by a key other than the
// one publishing (or the key it announced), is an error: publish would replace
// it with something replicas could not follow.
func readPublished(path string, pub ed25519.PublicKey) (snapshot.Snapshot, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot.Snapshot{}, false, nil
	}
	if err != nil {
		return snapshot.Snapshot{}, false, err
	}
	prev, err := snapshot.Decode(data)
	if err != nil {
		return snapshot.Snapshot{}, false, fmt.Errorf("%s is not a snapshot, not replacing it: %w", path, err)
	}
	if prev.Verify(pub) != nil {
		// The file may have been published with the key this one replaces.
		// That is the only other key a replica could have been told to follow.
		if prevNext, nerr := prev.NextKey(); nerr != nil || prevNext == nil || !prevNext.Equal(pub) {
			return snapshot.Snapshot{}, false, fmt.Errorf("%s was not signed by this key, not replacing it", path)
		}
	}
	return prev, true, nil
}

// writeAtomic replaces path with data. The file is 0640 and belongs to the owner
// of the file it replaces, or of its directory when it is new. That is the
// service user in an installed master, so the service can read it after publish
// runs as root.
func writeAtomic(path string, data []byte) error {
	uid, gid, err := ownerFor(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".publish-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chown(uid, gid); err != nil {
		tmp.Close()
		return fmt.Errorf("giving %s to its owner: %w (run publish as root)", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ownerFor returns the owner and group the published file should have: those of
// the file it replaces, or of its directory when there is none yet.
func ownerFor(path string) (int, int, error) {
	target := path
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		target = filepath.Dir(path)
	}
	info, err := os.Stat(target)
	if err != nil {
		return 0, 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("cannot read the owner of " + target)
	}
	return int(st.Uid), int(st.Gid), nil
}
