package config

import (
	"strings"
	"testing"
)

// replicaFile is a local configuration for a replica. Its own ACL and listener
// are the ones a replica must not use for shared settings.
const replicaFile = `addr: ":5000"
sync:
  sources:
    - "https://master.example:5443/config"
  public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
ACL:
  default: permit
  permit:
    - "*.local-only.example"
`

// resetCurrent forgets the running configuration, as at process start.
func resetCurrent(t *testing.T) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
}

func TestParseSharedRequiresExplicitDefault(t *testing.T) {
	if _, err := ParseShared([]byte("ACL:\n  permit:\n    - example.com\n")); err == nil {
		t.Fatal("document without ACL.default accepted; it would fail open")
	}
	if _, err := ParseShared([]byte("limit: 3\n")); err == nil {
		t.Fatal("document without any ACL accepted")
	}
	shared, err := ParseShared([]byte("ACL:\n  default: block\n"))
	if err != nil {
		t.Fatalf("explicit default rejected: %v", err)
	}
	if shared.ACL.Default != "block" {
		t.Fatalf("default = %q, want block", shared.ACL.Default)
	}
}

func TestApplySharedTakesSharedSettingsOnlyFromSnapshot(t *testing.T) {
	resetCurrent(t)
	configPath = writeConfig(t, t.TempDir(), replicaFile)

	doc := "addr: \":9999\"\n" + // local setting in the snapshot: must be ignored
		"public_host: \"evil.example\"\n" +
		"limit: 7\n" +
		"ACL:\n  default: block\n  permit:\n    - \"*.example.com\"\n"
	warnings, err := ApplyShared([]byte(doc))
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	c, _ := GetConfig()
	if c.ACL.Default != "block" || len(c.ACL.Permit) != 1 || c.ACL.Permit[0] != "*.example.com" {
		t.Errorf("snapshot ACL not applied: %+v", c.ACL)
	}
	if c.ACL.Permit[0] == "*.local-only.example" {
		t.Error("local file ACL leaked into the replica")
	}
	if c.Limit != 7 {
		t.Errorf("shared limit = %d, want 7", c.Limit)
	}
	if c.Addr != ":5000" {
		t.Errorf("local addr taken from snapshot: %q", c.Addr)
	}
	if c.PublicHost != "" {
		t.Errorf("local public_host taken from snapshot: %q", c.PublicHost)
	}
}

func TestApplySharedRejectsInvalidAndKeepsRunning(t *testing.T) {
	resetCurrent(t)
	configPath = writeConfig(t, t.TempDir(), replicaFile)
	if _, err := ApplyShared([]byte("ACL:\n  default: block\n")); err != nil {
		t.Fatal(err)
	}

	if _, err := ApplyShared([]byte("ACL:\n  default: allow\n")); err == nil || !strings.Contains(err.Error(), "ACL.default") {
		t.Fatalf("invalid snapshot accepted: %v", err)
	}
	if _, err := ApplyShared([]byte("ACL:\n  permit:\n    - example.com\n")); err == nil {
		t.Fatal("snapshot without ACL.default accepted")
	}
	if c, _ := GetConfig(); c.ACL.Default != "block" {
		t.Fatalf("rejected snapshot changed the running policy to %q", c.ACL.Default)
	}
}

func TestApplySharedKeepsRestartOnlySettingsWithWarning(t *testing.T) {
	resetCurrent(t)
	configPath = writeConfig(t, t.TempDir(), replicaFile)
	if _, err := ApplyShared([]byte("max_connections: 10\nACL:\n  default: block\n")); err != nil {
		t.Fatal(err)
	}

	warnings, err := ApplyShared([]byte("max_connections: 20\nACL:\n  default: block\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "max_connections") {
		t.Fatalf("expected a restart warning for max_connections, got %v", warnings)
	}
	if c, _ := GetConfig(); c.MaxConnections != 10 {
		t.Errorf("restart-only max_connections changed at runtime: %d", c.MaxConnections)
	}
}

func TestReplicaWithoutSnapshotDeniesAll(t *testing.T) {
	resetCurrent(t)
	configPath = writeConfig(t, t.TempDir(), replicaFile)

	c, err := GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.ACL.Default != "block" || len(c.ACL.Permit) != 0 {
		t.Fatalf("replica before any snapshot must deny all, got default=%q permit=%v", c.ACL.Default, c.ACL.Permit)
	}
	if c.Addr != ":5000" {
		t.Errorf("local settings lost before sync: addr %q", c.Addr)
	}
}

func TestReloadInReplicaDoesNotReadSharedSettingsFromFile(t *testing.T) {
	resetCurrent(t)
	dir := t.TempDir()
	configPath = writeConfig(t, dir, replicaFile)
	if _, err := ApplyShared([]byte("ACL:\n  default: block\n")); err != nil {
		t.Fatal(err)
	}

	// The operator edits the local file to permit everything. A replica must
	// keep the snapshot's policy until the master publishes a new one.
	configPath = writeConfig(t, dir, strings.Replace(replicaFile, "default: permit", "default: permit\n  block:\n    - bad.example", 1))
	if _, err := Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	c, _ := GetConfig()
	if c.ACL.Default != "block" || len(c.ACL.Block) != 0 {
		t.Fatalf("replica took shared policy from the local file: %+v", c.ACL)
	}
}

func TestReloadInStandaloneStillAppliesFileACL(t *testing.T) {
	resetCurrent(t)
	dir := t.TempDir()
	configPath = writeConfig(t, dir, "ACL:\n  default: block\n")
	if _, err := Reload(); err != nil {
		t.Fatal(err)
	}
	configPath = writeConfig(t, dir, "ACL:\n  default: permit\n")
	if _, err := Reload(); err != nil {
		t.Fatal(err)
	}
	if c, _ := GetConfig(); c.ACL.Default != "permit" {
		t.Fatalf("standalone reload did not apply the file ACL: %q", c.ACL.Default)
	}
}

// A published configuration with auth is valid even though the publisher has no
// TLS listener: replicas with a TLS listener accept it, and any replica without
// one refuses it when it applies the snapshot.
func TestValidateSharedAllowsAuthWithoutLocalTLS(t *testing.T) {
	doc := []byte("ACL:\n  default: block\nauth:\n  enabled: true\n  users:\n    julio: \"$2a$10$LVzaC8Dg5w6HeJGvaY9VsepX7EqECaQVgTlzAMVUCqjdlj5yxQYaS\"\n")
	if err := ValidateShared(doc); err != nil {
		t.Fatalf("valid shared auth refused: %v", err)
	}
	local := defaults()
	local.Auth = Auth{Enabled: true, Users: map[string]string{"julio": "x"}}
	if errs := Validate(local); len(errs) == 0 {
		t.Fatal("local auth without tls_addr accepted")
	}
}
