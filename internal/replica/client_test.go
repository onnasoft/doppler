package replica

import (
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// fetchWith downloads the source's snapshot with client and checks it against
// the master's key.
func fetchWith(t *testing.T, client *http.Client, src *source, m masterKeys) error {
	t.Helper()
	pub, err := snapshot.ParsePublicKey(m.pubText)
	if err != nil {
		t.Fatal(err)
	}
	_, err = snapshot.Fetch(context.Background(), client, src.url(), pub, "")
	return err
}

func writeCAFile(t *testing.T, src *source) string {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: src.srv.Certificate().Raw})
	p := filepath.Join(t.TempDir(), "master-ca.pem")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPClientTrustsMasterThroughCAFile(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))

	client, err := HTTPClient(config.Sync{CAFile: writeCAFile(t, src)})
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchWith(t, client, src, m); err != nil {
		t.Fatalf("master not trusted through ca_file: %v", err)
	}
}

func TestHTTPClientWithoutCAFileRejectsSelfSignedMaster(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))

	client, err := HTTPClient(config.Sync{})
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchWith(t, client, src, m); err == nil {
		t.Fatal("self-signed master accepted without ca_file")
	}
}

func TestHTTPClientRejectsBadCAFile(t *testing.T) {
	if _, err := HTTPClient(config.Sync{CAFile: filepath.Join(t.TempDir(), "absent.pem")}); err == nil {
		t.Error("missing ca_file accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := HTTPClient(config.Sync{CAFile: bad}); err == nil {
		t.Error("file without a certificate accepted")
	}
}
