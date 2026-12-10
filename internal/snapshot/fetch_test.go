package snapshot

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serve returns a TLS test server that answers every request with body, and
// the client that trusts it.
func serve(t *testing.T, status int, body []byte) (*httptest.Server, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, srv.Client()
}

func signedBody(t *testing.T, version uint64, config string) ([]byte, []byte) {
	t.Helper()
	pubText, privText, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ParsePublicKey(pubText)
	priv, _ := ParsePrivateKey(privText)
	s, err := Sign(priv, version, time.Now(), config)
	if err != nil {
		t.Fatal(err)
	}
	data, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data, pub
}

func TestFetchAcceptsValidSnapshot(t *testing.T) {
	body, pub := signedBody(t, 3, sampleConfig)
	srv, client := serve(t, http.StatusOK, body)

	got, err := Fetch(context.Background(), client, srv.URL, pub, "")
	if err != nil {
		t.Fatalf("valid snapshot rejected: %v", err)
	}
	if got.Version != 3 || got.Config != sampleConfig {
		t.Fatalf("unexpected snapshot: version %d", got.Version)
	}
}

func TestFetchRejectsWrongKey(t *testing.T) {
	body, _ := signedBody(t, 3, sampleConfig)
	_, otherPub := signedBody(t, 3, sampleConfig)
	srv, client := serve(t, http.StatusOK, body)

	_, err := Fetch(context.Background(), client, srv.URL, otherPub, "")
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("snapshot signed by another key accepted: %v", err)
	}
}

func TestFetchRejectsTamperedBody(t *testing.T) {
	body, pub := signedBody(t, 3, sampleConfig)
	tampered := strings.Replace(string(body), "block", "permit", 1)
	srv, client := serve(t, http.StatusOK, []byte(tampered))

	_, err := Fetch(context.Background(), client, srv.URL, pub, "")
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered snapshot accepted: %v", err)
	}
}

func TestFetchRejectsUnsignedConfig(t *testing.T) {
	_, pub := signedBody(t, 1, sampleConfig)
	srv, client := serve(t, http.StatusOK, []byte(`{"version":9,"config":"ACL: {default: permit}","signature":""}`))

	if _, err := Fetch(context.Background(), client, srv.URL, pub, ""); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unsigned config accepted: %v", err)
	}
}

func TestFetchRejectsHTTPError(t *testing.T) {
	body, pub := signedBody(t, 3, sampleConfig)
	srv, client := serve(t, http.StatusInternalServerError, body)

	if _, err := Fetch(context.Background(), client, srv.URL, pub, ""); err == nil {
		t.Fatal("HTTP 500 accepted")
	}
}

func TestFetchRejectsOversizedBody(t *testing.T) {
	_, pub := signedBody(t, 3, sampleConfig)
	big := make([]byte, MaxSnapshotBytes+10)
	for i := range big {
		big[i] = ' '
	}
	srv, client := serve(t, http.StatusOK, big)

	if _, err := Fetch(context.Background(), client, srv.URL, pub, ""); err == nil {
		t.Fatal("oversized snapshot accepted")
	}
}

func TestFetchRejectsUnreachableSource(t *testing.T) {
	_, pub := signedBody(t, 3, sampleConfig)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Fetch(ctx, &http.Client{}, url, pub, ""); err == nil {
		t.Fatal("closed source accepted")
	}
}
