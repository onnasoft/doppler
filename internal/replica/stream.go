package replica

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
	"github.com/onnasoft/doppler/internal/utils"
)

// streamStop is closed by CloseStreams to end every open stream. It is replaced
// only in tests.
var streamStop = struct {
	sync.Mutex
	ch chan struct{}
}{ch: make(chan struct{})}

// CloseStreams ends every stream served by this instance. The server calls it at
// shutdown: a stream never ends by itself, so the HTTP server would otherwise
// wait for it until its shutdown grace period runs out. A replica that loses its
// stream reconnects when the instance is back.
func CloseStreams() {
	streamStop.Lock()
	defer streamStop.Unlock()
	select {
	case <-streamStop.ch:
	default:
		close(streamStop.ch)
	}
}

func currentStreamStop() <-chan struct{} {
	streamStop.Lock()
	defer streamStop.Unlock()
	return streamStop.ch
}

// errNoStream means the source does not offer a stream (it answered 404). The
// replica then polls it instead.
var errNoStream = errors.New("source offers no stream")

// Timing of the stream. They are variables so tests can shorten them.
var (
	// streamTick is how often the server checks for a new snapshot to push.
	streamTick = 2 * time.Second
	// keepAlive is how often the server writes a comment so that intermediaries
	// and the client see the connection is alive.
	keepAlive = 30 * time.Second
)

// ServeStream handles GET /config/stream. It sends the snapshot the instance
// serves on GET /config as an SSE event at once, then again every time it
// changes. It is subject to the same rules as GET /config: TLS only, and a token
// listed in sync.replicas.
//
// Each event is a complete signed snapshot on one line of JSON:
//
//	event: snapshot
//	data: {"version":...,"config":"...","signature":"..."}
func ServeStream(w http.ResponseWriter, r *http.Request) {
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

	rc := http.NewResponseController(w)
	// The server's write_timeout would end a long-lived stream. Lift it for this
	// connection only; the client may stay connected for days.
	_ = rc.SetWriteDeadline(time.Time{})

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	last, err := sendSnapshot(w, rc, nil, data)
	if err != nil {
		return
	}

	stop := currentStreamStop()
	tick := time.NewTicker(streamTick)
	defer tick.Stop()
	alive := time.NewTicker(keepAlive)
	defer alive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-stop:
			return
		case <-alive.C:
			if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-tick.C:
			conf, err := config.GetConfig()
			if err != nil {
				continue
			}
			cur, status, _ := servedSnapshot(conf)
			if status != http.StatusOK {
				continue
			}
			if last, err = sendSnapshot(w, rc, last, cur); err != nil {
				return
			}
		}
	}
}

// sendSnapshot writes data as one event if it differs from last. It returns the
// compacted bytes it compared against, so the next call can tell what changed.
func sendSnapshot(w http.ResponseWriter, rc *http.ResponseController, last, data []byte) ([]byte, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return last, err
	}
	if last != nil && bytes.Equal(last, compact.Bytes()) {
		return last, nil
	}
	if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", compact.Bytes()); err != nil {
		return last, err
	}
	if err := rc.Flush(); err != nil {
		return last, err
	}
	return compact.Bytes(), nil
}

// follow connects to the first source that offers a stream and applies every
// snapshot it sends. It returns when the stream ends.
//
// healthy is true when the stream delivered a change or stayed connected for
// healthyStream. err says why it ended; errNoStream means no source offers one.
func (s *Syncer) follow(ctx context.Context) (healthy bool, err error) {
	var last error
	offered := false
	for _, src := range s.sources {
		body, err := s.openStream(ctx, src)
		if errors.Is(err, errNoStream) {
			continue
		}
		offered = true
		if err != nil {
			last = err
			continue
		}
		defer body.Close()
		return s.consume(ctx, src, body)
	}
	if !offered {
		return false, errNoStream
	}
	return false, last
}

// openStream starts the stream of one source. The source URL is the snapshot URL
// (https://host/config); its stream is that URL with /stream appended.
func (s *Syncer) openStream(ctx context.Context, src string) (io.ReadCloser, error) {
	url := strings.TrimSuffix(src, "/") + "/stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	// A stream is open for a long time, so it must not share the snapshot
	// download's timeout.
	streamClient := *s.client
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("open stream %s: %w", url, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, errNoStream
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("open stream %s: HTTP %d", url, resp.StatusCode)
	}
	return resp.Body, nil
}

// consume reads SSE events from body and applies each snapshot. Events other
// than "snapshot" and comments are ignored. It returns when the body ends or an
// event is malformed or too large.
func (s *Syncer) consume(ctx context.Context, src string, body io.Reader) (bool, error) {
	started := time.Now()
	delivered := false
	reader := bufio.NewReader(body)

	var event string
	var data strings.Builder
	for {
		if ctx.Err() != nil {
			return delivered || time.Since(started) >= healthyStream, ctx.Err()
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			healthy := delivered || time.Since(started) >= healthyStream
			if errors.Is(err, io.EOF) {
				return healthy, errors.New("stream closed by source")
			}
			return healthy, err
		}
		line = strings.TrimRight(line, "\r\n")

		switch {
		case line == "":
			if event == "snapshot" && data.Len() > 0 {
				if applied := s.deliver(src, []byte(data.String())); applied {
					delivered = true
				}
			}
			event = ""
			data.Reset()
		case strings.HasPrefix(line, ":"):
			// Comment, used as keep-alive.
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			if data.Len()+len(line) > snapshot.MaxSnapshotBytes {
				return delivered, fmt.Errorf("stream event larger than %d bytes", snapshot.MaxSnapshotBytes)
			}
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
}

// deliver decodes one event and accepts it. It reports whether the snapshot
// became the running one. Problems are logged, and the stream keeps going.
func (s *Syncer) deliver(src string, data []byte) bool {
	snap, err := snapshot.Decode(data)
	if err != nil {
		utils.CountConfigSyncError("stream")
		s.logf("sync: bad event from %s: %v", src, err)
		return false
	}
	// A stream starts by repeating the current snapshot. One at or below the
	// accepted version is dropped before it is verified: it could only be refused,
	// and after a key rotation the old key no longer verifies it.
	if snap.Version <= s.tracker.Version() {
		return false
	}
	err = s.acceptFrom(src, snap)
	switch {
	case err == nil:
		return true
	case errors.Is(err, snapshot.ErrNotNewer):
		return false
	default:
		s.logf("sync: event version %d from %s not applied: %v", snap.Version, src, err)
		return false
	}
}
