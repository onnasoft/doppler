package replica

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/onnasoft/doppler/config"
)

const testToken = "s3cr3t-token-for-replica-a"

// serveWith writes a master configuration, points config at it and returns a
// request that may be sent over TLS or plain HTTP.
func serveWith(t *testing.T, snapshotFile string, replicas map[string]string) {
	t.Helper()
	body := "addr: \":5000\"\ntls_cert: \"" + leafCert(t) + "\"\ntls_key: \"k\"\nsync:\n  listen: \"127.0.0.1:45444\"\n  poll_seconds: 60\n  snapshot_file: \"" + snapshotFile + "\"\n  replicas:\n"
	for name, hash := range replicas {
		body += "    " + name + ": \"" + hash + "\"\n"
	}
	body += "ACL:\n  default: permit\n"
	p := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	config.Reset()
	t.Cleanup(config.Reset)
	config.SetPath(p)
}

func snapshotFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// do sends GET /config to ServeSnapshot. secure simulates the TLS listener.
func do(t *testing.T, secure bool, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/config", nil)
	if secure {
		req.TLS = &tls.ConnectionState{}
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	ServeSnapshot(rec, req)
	return rec
}

func TestServeSnapshotWithValidToken(t *testing.T) {
	file := snapshotFile(t, `{"version":1}`)
	serveWith(t, file, map[string]string{"replica-a": TokenHash(testToken)})

	rec := do(t, true, "Bearer "+testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if rec.Body.String() != `{"version":1}` {
		t.Fatalf("body %q", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("snapshot may be cached by intermediaries")
	}
}

func TestServeSnapshotRejectsMissingOrWrongToken(t *testing.T) {
	file := snapshotFile(t, `{"version":1}`)
	serveWith(t, file, map[string]string{"replica-a": TokenHash(testToken)})

	for name, auth := range map[string]string{
		"no header":     "",
		"wrong token":   "Bearer not-the-token",
		"not bearer":    "Basic " + testToken,
		"raw token":     testToken,
		"token as hash": "Bearer " + TokenHash(testToken),
	} {
		t.Run(name, func(t *testing.T) {
			rec := do(t, true, auth)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d, want 401", rec.Code)
			}
			if strings.Contains(rec.Body.String(), `"version"`) {
				t.Fatal("snapshot leaked to an unauthorized client")
			}
		})
	}
}

func TestServeSnapshotRevokedReplicaIsRefused(t *testing.T) {
	file := snapshotFile(t, `{"version":1}`)
	serveWith(t, file, map[string]string{"replica-b": TokenHash("other")})

	if rec := do(t, true, "Bearer "+testToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token of a removed replica accepted: %d", rec.Code)
	}
}

func TestServeSnapshotRefusesPlainHTTP(t *testing.T) {
	file := snapshotFile(t, `{"version":1}`)
	serveWith(t, file, map[string]string{"replica-a": TokenHash(testToken)})

	rec := do(t, false, "Bearer "+testToken)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain HTTP status %d, want 403", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"version"`) {
		t.Fatal("snapshot served over plain HTTP")
	}
}

func TestServeSnapshotDisabledWithoutFile(t *testing.T) {
	serveWith(t, "", map[string]string{"replica-a": TokenHash(testToken)})
	if rec := do(t, true, "Bearer "+testToken); rec.Code != http.StatusNotFound {
		t.Fatalf("endpoint without snapshot_file: status %d, want 404", rec.Code)
	}
}

func TestServeSnapshotReadsFileOnEachRequest(t *testing.T) {
	file := snapshotFile(t, `{"version":1}`)
	serveWith(t, file, map[string]string{"replica-a": TokenHash(testToken)})
	if err := os.WriteFile(file, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := do(t, true, "Bearer "+testToken); rec.Body.String() != `{"version":2}` {
		t.Fatalf("new snapshot not served: %q", rec.Body.String())
	}
}

func TestServeSnapshotMissingFile(t *testing.T) {
	serveWith(t, filepath.Join(t.TempDir(), "absent.json"), map[string]string{"replica-a": TokenHash(testToken)})
	if rec := do(t, true, "Bearer "+testToken); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing file: status %d, want 503", rec.Code)
	}
}

func TestTokenHashIsStableHex(t *testing.T) {
	h := TokenHash("x")
	if len(h) != 64 || h != TokenHash("x") || h == TokenHash("y") {
		t.Fatalf("bad token hash %q", h)
	}
}
