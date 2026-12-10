package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testURL   = "https://master.example.com:5443/config"
	testKey   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	testToken = "Abc123_-Abc123_-Abc123_-Abc123_-"
)

func runSetReplica(t *testing.T, config string, env map[string]string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", "set-replica.sh", config)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func validEnv() map[string]string {
	return map[string]string{
		"DOPPLER_MASTER_URL":        testURL,
		"DOPPLER_MASTER_PUBLIC_KEY": testKey,
		"DOPPLER_SYNC_TOKEN":        testToken,
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWritesSyncBlockForReplica(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\ntls_addr: \"\"\nACL:\n  default: block\n")
	if out, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	body := read(t, p)
	for _, want := range []string{
		"sync:\n  sources:\n    - \"" + testURL + "\"",
		"  public_key: \"" + testKey + "\"",
		"  token: \"" + testToken + "\"",
		"  state_file: \"/var/lib/doppler/snapshot.json\"",
		"ACL:\n  default: block",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "ca_file") {
		t.Fatal("ca_file written without DOPPLER_MASTER_CA")
	}
}

func TestReplacesExistingSyncBlockAndKeepsOtherSettings(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\nsync:\n  sources:\n    - \"https://old.example.com:5443/config\"\n  public_key: \"OLD\"\n# a comment\nACL:\n  default: permit\n")
	env := validEnv()
	env["DOPPLER_MASTER_CA"] = "/etc/doppler/master-ca.crt"
	if out, err := runSetReplica(t, p, env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	body := read(t, p)
	if strings.Contains(body, "old.example.com") || strings.Contains(body, "OLD") {
		t.Fatalf("old sync block kept:\n%s", body)
	}
	if strings.Count(body, "sync:") != 1 {
		t.Fatalf("sync block duplicated:\n%s", body)
	}
	if !strings.Contains(body, "ACL:\n  default: permit") {
		t.Fatalf("settings after the sync block lost:\n%s", body)
	}
	if !strings.Contains(body, "  ca_file: \"/etc/doppler/master-ca.crt\"") {
		t.Fatalf("ca_file missing:\n%s", body)
	}
}

func TestRefusesMasterConfiguration(t *testing.T) {
	master := "sync:\n  snapshot_file: \"/etc/doppler/snapshot.json\"\n  replicas:\n    replica-a: \"abc\"\n"
	p := writeConfig(t, master)
	out, err := runSetReplica(t, p, validEnv())
	if err == nil || !strings.Contains(out, "sync.replicas") {
		t.Fatalf("master configuration edited: %v %s", err, out)
	}
	if read(t, p) != master {
		t.Fatal("file changed although it was refused")
	}
}

func TestRejectsBadValuesAndLeavesFileAlone(t *testing.T) {
	original := "addr: \":5000\"\n"
	cases := map[string]map[string]string{
		"http url":       {"DOPPLER_MASTER_URL": "http://master.example.com/config"},
		"url injection":  {"DOPPLER_MASTER_URL": "https://a.example.com/config\"\n  evil: \"x"},
		"short key":      {"DOPPLER_MASTER_PUBLIC_KEY": "abc="},
		"quote in token": {"DOPPLER_SYNC_TOKEN": "abc\"def" + strings.Repeat("a", 40)},
		"missing token":  {"DOPPLER_SYNC_TOKEN": ""},
		"relative ca":    {"DOPPLER_MASTER_CA": "master-ca.crt"},
		"space in state": {"DOPPLER_STATE_FILE": "/var/lib/doppler/a b.json"},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeConfig(t, original)
			env := validEnv()
			for k, v := range override {
				env[k] = v
			}
			if out, err := runSetReplica(t, p, env); err == nil {
				t.Fatalf("accepted; output %s", out)
			}
			if read(t, p) != original {
				t.Fatal("file changed on a rejected value")
			}
		})
	}
}

func TestIsIdempotent(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	if _, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatal(err)
	}
	first := read(t, p)
	if _, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != first {
		t.Fatalf("second run changed the file:\n%s", read(t, p))
	}
}

const testHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func serveEnv(name, hash string) map[string]string {
	return map[string]string{"DOPPLER_SERVE_NAME": name, "DOPPLER_SERVE_TOKEN_SHA256": hash}
}

func TestServedReplicaIsAddedToAReplica(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	if out, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if out, err := runSetReplica(t, p, serveEnv("replica-b", testHash)); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	body := read(t, p)
	for _, want := range []string{
		"  sources:\n    - \"" + testURL + "\"",
		"  token: \"" + testToken + "\"",
		"  replicas:\n    replica-b: \"" + testHash + "\"",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Count(body, "sync:") != 1 {
		t.Fatalf("sync block duplicated:\n%s", body)
	}
}

func TestServedReplicasAccumulateAndReplaceByName(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	if _, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("1", 64)
	for _, env := range []map[string]string{
		serveEnv("replica-b", testHash),
		serveEnv("replica-c", other),
		serveEnv("replica-b", other), // same name: the entry is replaced
	} {
		if out, err := runSetReplica(t, p, env); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	body := read(t, p)
	if strings.Count(body, "replica-b:") != 1 || !strings.Contains(body, "replica-b: \""+other+"\"") {
		t.Fatalf("replica-b not replaced once:\n%s", body)
	}
	if !strings.Contains(body, "replica-c: \""+other+"\"") {
		t.Fatalf("replica-c lost:\n%s", body)
	}
}

func TestReinstallingReplicaKeepsServedReplicas(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	if _, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatal(err)
	}
	if _, err := runSetReplica(t, p, serveEnv("replica-b", testHash)); err != nil {
		t.Fatal(err)
	}
	// Running the installer again with new master settings must not drop the
	// replicas this instance serves.
	env := validEnv()
	env["DOPPLER_MASTER_URL"] = "https://other.example.com:5443/config"
	if out, err := runSetReplica(t, p, env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	body := read(t, p)
	if !strings.Contains(body, "replica-b: \""+testHash+"\"") {
		t.Fatalf("served replica dropped on reinstall:\n%s", body)
	}
	if !strings.Contains(body, "other.example.com") {
		t.Fatalf("master settings not updated:\n%s", body)
	}
}

func TestServeNeedsAReplicaConfiguration(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	out, err := runSetReplica(t, p, serveEnv("replica-b", testHash))
	if err == nil || !strings.Contains(out, "not a replica yet") {
		t.Fatalf("served replica added to a plain config: %v %s", err, out)
	}
	if read(t, p) != "addr: \":5000\"\n" {
		t.Fatal("file changed although it was refused")
	}
}

func TestServeRejectsBadValues(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	if _, err := runSetReplica(t, p, validEnv()); err != nil {
		t.Fatal(err)
	}
	before := read(t, p)
	for name, env := range map[string]map[string]string{
		"hash too short":   serveEnv("replica-b", "abc"),
		"hash upper case":  serveEnv("replica-b", strings.ToUpper(testHash)),
		"name with quotes": serveEnv("b\"x", testHash),
		"name empty":       serveEnv("", testHash),
	} {
		if out, err := runSetReplica(t, p, env); err == nil {
			t.Fatalf("%s accepted: %s", name, out)
		}
	}
	if read(t, p) != before {
		t.Fatal("file changed on a rejected value")
	}
}

func genCerts(t *testing.T, dir string, names string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", "gen-certs.sh", dir)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "DOPPLER_TLS_NAMES=" + names}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestGenCertsCoversRequestedNames(t *testing.T) {
	dir := t.TempDir()
	if out, err := genCerts(t, dir, "doppler-c, 10.0.0.5"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	text, err := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "tls.crt"), "-noout", "-text").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DNS:localhost", "IP Address:127.0.0.1", "DNS:doppler-c", "IP Address:10.0.0.5"} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("missing %s in certificate:\n%s", want, text)
		}
	}
}

func TestGenCertsRefusesInvalidName(t *testing.T) {
	dir := t.TempDir()
	if out, err := genCerts(t, dir, "bad;name"); err == nil {
		t.Fatalf("invalid name accepted: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls.crt")); err == nil {
		t.Fatal("certificate written for an invalid name")
	}
}

func TestAcceptsIPv6SourceURL(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	env := validEnv()
	env["DOPPLER_MASTER_URL"] = "https://[2001:db8::1]:5444/config"
	if out, err := runSetReplica(t, p, env); err != nil {
		t.Fatalf("IPv6 URL refused: %v: %s", err, out)
	}
	if !strings.Contains(read(t, p), "    - \"https://[2001:db8::1]:5444/config\"") {
		t.Fatalf("IPv6 URL not written:\n%s", read(t, p))
	}
}

func TestRejectsMalformedIPv6SourceURL(t *testing.T) {
	p := writeConfig(t, "addr: \":5000\"\n")
	before := read(t, p)
	for _, u := range []string{
		"https://[2001:db8::1/config",         // missing bracket
		"https://[2001:db8::1]\"x/config",     // quote in the host
		"https://[]:5444/config",              // empty brackets
		"https://[2001:db8::1]:5444/config/x", // extra path
	} {
		env := validEnv()
		env["DOPPLER_MASTER_URL"] = u
		if out, err := runSetReplica(t, p, env); err == nil {
			t.Fatalf("%q accepted: %s", u, out)
		}
	}
	if read(t, p) != before {
		t.Fatal("file changed on a rejected URL")
	}
}

func TestGenCertsCoversIPv6Name(t *testing.T) {
	dir := t.TempDir()
	if out, err := genCerts(t, dir, "2001:db8::1"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	text, err := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "tls.crt"), "-noout", "-checkip", "2001:db8:0:0:0:0:0:1").CombinedOutput()
	if err != nil || !strings.Contains(string(text), "does match") {
		t.Fatalf("IPv6 name not in certificate: %v %s", err, text)
	}
}
