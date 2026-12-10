package replica

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os"
	"strings"

	"github.com/onnasoft/doppler/config"
)

// TokenHash returns the value stored in sync.replicas for a token: its SHA-256
// in hex. The master stores only this hash, so a leaked config file does not
// reveal a token that can read the snapshot.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ServeSnapshot handles GET /config on the master. It serves the signed snapshot
// in sync.snapshot_file to replicas that present a token listed in
// sync.replicas.
//
// The response is served only over TLS, because the snapshot contains password
// hashes and the token travels in a header. Replicas still verify the signature,
// so the master does not need to be trusted with the transport beyond access.
func ServeSnapshot(w http.ResponseWriter, r *http.Request) {
	conf, err := config.GetConfig()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if r.TLS == nil {
		http.Error(w, "snapshots are served over TLS only", http.StatusForbidden)
		return
	}
	if conf.Sync.SnapshotFile == "" {
		http.NotFound(w, r)
		return
	}
	if !authorized(r, conf.Sync.Replicas) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="doppler-config"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	data, err := os.ReadFile(conf.Sync.SnapshotFile)
	if err != nil {
		http.Error(w, "snapshot not available", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

// authorized reports whether the request carries a token whose hash is listed.
// Every entry is compared, so the time taken does not show which replica matched.
func authorized(r *http.Request, replicas map[string]string) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	got := []byte(TokenHash(strings.TrimPrefix(auth, prefix)))
	ok := false
	for _, want := range replicas {
		if subtle.ConstantTimeCompare(got, []byte(want)) == 1 {
			ok = true
		}
	}
	return ok
}
