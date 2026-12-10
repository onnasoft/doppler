package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/onnasoft/doppler/internal/snapshot"
)

const goodDoc = "ACL:\n  default: block\n  permit:\n    - \"example.com\"\n"

type fixture struct {
	dir, key, cfg, out string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	_, priv, err := snapshot.GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{dir: dir, key: filepath.Join(dir, "master.key"), cfg: filepath.Join(dir, "config.yml"), out: filepath.Join(dir, "snapshot.json")}
	if err := os.WriteFile(f.key, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.write(t, goodDoc)
	return f
}

func (f fixture) write(t *testing.T, doc string) {
	t.Helper()
	if err := os.WriteFile(f.cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) publish(t *testing.T, extra ...string) error {
	t.Helper()
	args := append([]string{"-key", f.key, "-config", f.cfg, "-out", f.out}, extra...)
	return publish(args)
}

func (f fixture) published(t *testing.T) snapshot.Snapshot {
	t.Helper()
	data, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPublishStartsAtVersionOneAndIncrements(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	if v := f.published(t).Version; v != 1 {
		t.Fatalf("first version %d, want 1", v)
	}
	f.write(t, goodDoc+"  # changed\n")
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	if v := f.published(t).Version; v != 2 {
		t.Fatalf("second version %d, want 2", v)
	}
}

func TestPublishRefusesInvalidConfigAndKeepsFile(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(f.out)

	// No explicit ACL.default: a replica would refuse it too.
	f.write(t, "ACL:\n  permit:\n    - \"example.com\"\n")
	if err := f.publish(t); err == nil || !strings.Contains(err.Error(), "ACL.default") {
		t.Fatalf("invalid configuration published: %v", err)
	}
	after, _ := os.ReadFile(f.out)
	if string(before) != string(after) {
		t.Fatal("published file changed after a refused publish")
	}
}

func TestPublishRefusesUnchangedConfigUnlessForced(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	if err := f.publish(t); err == nil {
		t.Fatal("unchanged configuration published without -force")
	}
	if err := f.publish(t, "-force"); err != nil {
		t.Fatalf("forced publish refused: %v", err)
	}
	if v := f.published(t).Version; v != 2 {
		t.Fatalf("forced version %d, want 2", v)
	}
}

func TestPublishRefusesVersionNotNewer(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t, "-version", "5"); err != nil {
		t.Fatal(err)
	}
	f.write(t, goodDoc+"# x\n")
	if err := f.publish(t, "-version", "5"); err == nil {
		t.Fatal("equal version published")
	}
	if err := f.publish(t, "-version", "4"); err == nil {
		t.Fatal("older version published")
	}
}

func TestPublishRefusesFileFromAnotherKey(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	// Replace the signing key with another one.
	_, other, _ := snapshot.GenerateKeys()
	if err := os.WriteFile(f.key, []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.write(t, goodDoc+"# x\n")
	if err := f.publish(t); err == nil || !strings.Contains(err.Error(), "not signed by this key") {
		t.Fatalf("file of another key replaced: %v", err)
	}
}

func TestPublishRefusesFileThatIsNotASnapshot(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(f.out, []byte("not a snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.publish(t); err == nil {
		t.Fatal("non-snapshot file replaced")
	}
}

func TestPublishRotationThenNewKey(t *testing.T) {
	f := newFixture(t)
	if err := f.publish(t); err != nil {
		t.Fatal(err)
	}
	// The new key pair.
	newPub, newPriv, _ := snapshot.GenerateKeys()
	nextFile := filepath.Join(f.dir, "new.pub")
	os.WriteFile(nextFile, []byte(newPub+"\n"), 0o644)
	f.write(t, goodDoc+"# rotated\n")
	if err := f.publish(t, "-next", nextFile); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if s := f.published(t); s.KeyNext != newPub {
		t.Fatalf("rotation does not announce the new key: %q", s.KeyNext)
	}

	// After the rotation the file is signed by the old key, and the new key is
	// the only one allowed to replace it.
	if err := os.WriteFile(f.key, []byte(newPriv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.write(t, goodDoc+"# after\n")
	if err := f.publish(t); err != nil {
		t.Fatalf("publish with the new key after rotation: %v", err)
	}
	pub, _ := snapshot.ParsePublicKey(newPub)
	if err := f.published(t).Verify(pub); err != nil {
		t.Fatalf("published snapshot does not verify with the new key: %v", err)
	}
	// The rotation is carried in the snapshot, so a replica that missed it can
	// still follow it.
	if chain := f.published(t).Rotations; len(chain) != 1 || chain[0].KeyNext != newPub {
		t.Fatalf("rotation not carried in the snapshot: %+v", chain)
	}
}
