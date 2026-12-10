package replica

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"github.com/onnasoft/doppler/config"
)

// TokenHash returns the value stored in sync.replicas for a token: its SHA-256
// in hex. The master stores only this hash, so a leaked config file does not
// reveal a token that can read the snapshot.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// active is the replica's syncer, once Share has been called. It supplies the
// snapshot that ServeSnapshot serves when this instance has no snapshot_file.
var active atomic.Pointer[Syncer]

// Share makes s's accepted snapshot the one GET /config serves on this instance,
// so downstream replicas can copy it from here. It is called once, at startup.
func Share(s *Syncer) {
	active.Store(s)
}

// ServeSnapshot handles GET /config. It serves a signed snapshot to clients that
// present a token listed in sync.replicas:
//
//   - a master serves the file in sync.snapshot_file;
//   - a replica serves the last snapshot it accepted (see Share).
//
// The response is served only over TLS, because the snapshot contains password
// hashes and the token travels in a header. Clients still verify the signature,
// so a copy from a replica is as trustworthy as one from the master.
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
	if !authorized(r, conf.Sync.Replicas) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="doppler-config"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	data, status, msg := servedSnapshot(conf)
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

// servedSnapshot returns the bytes to serve and an HTTP status for failure.
func servedSnapshot(conf config.Config) ([]byte, int, string) {
	if conf.Sync.SnapshotFile != "" {
		data, err := os.ReadFile(conf.Sync.SnapshotFile)
		if err != nil {
			return nil, http.StatusServiceUnavailable, "snapshot not available"
		}
		return data, http.StatusOK, ""
	}
	s := active.Load()
	if s == nil {
		return nil, http.StatusNotFound, "no snapshot is published here"
	}
	snap, ok := s.Current()
	if !ok {
		return nil, http.StatusServiceUnavailable, "no snapshot accepted yet"
	}
	data, err := snap.Encode()
	if err != nil {
		return nil, http.StatusInternalServerError, "internal error"
	}
	return data, http.StatusOK, ""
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
