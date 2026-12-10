package replica

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/onnasoft/doppler/config"
)

func TestNextBackoffNeverExceedsPollInterval(t *testing.T) {
	poll := 60 * time.Second
	d := minBackoff
	for i := 0; i < 40; i++ {
		d = nextBackoff(d, poll)
		if d > poll {
			t.Fatalf("retry wait %s exceeds the poll interval %s", d, poll)
		}
	}
	if d != poll {
		t.Fatalf("retry wait settled at %s, want the poll interval", d)
	}
}

func TestNextBackoffCapsAtOneHourForLongPoll(t *testing.T) {
	d := minBackoff
	for i := 0; i < 40; i++ {
		d = nextBackoff(d, min(3600*time.Second, maxInterval))
	}
	if d != time.Hour {
		t.Fatalf("retry wait settled at %s, want 1h", d)
	}
}

func TestNewRejectsPollOverOneHour(t *testing.T) {
	m := newMaster(t)
	c := config.Sync{Sources: []string{"https://x/config"}, PublicKey: m.pubText, PollSeconds: 3601, StateFile: "s"}
	if _, err := New(c, nil, nil); err == nil {
		t.Fatal("poll interval above one hour accepted")
	}
	c.PollSeconds = 3600
	if _, err := New(c, nil, nil); err != nil {
		t.Fatalf("one hour rejected: %v", err)
	}
}

// pushServer serves /config (snapshot) and /config/stream, which sends the
// current snapshot and then each new one pushed to ch.
func pushServer(t *testing.T, first []byte, ch chan []byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/config/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		send := func(b []byte) {
			// The real server compacts the JSON onto one line; SSE data may not
			// contain raw newlines.
			var c bytes.Buffer
			json.Compact(&c, b)
			w.Write([]byte("event: snapshot\ndata: " + c.String() + "\n\n"))
			w.(http.Flusher).Flush()
		}
		send(first)
		for {
			select {
			case <-r.Context().Done():
				return
			case b := <-ch:
				send(b)
			}
		}
	})
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		w.Write(first)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestStreamDeliversChangeWithoutPolling(t *testing.T) {
	m := newMaster(t)
	ch := make(chan []byte, 1)
	srv := pushServer(t, m.snapshot(t, 1, policyBlock), ch)

	s := syncerForURL(t, m, srv, srv.URL+"/config")
	s.poll = time.Hour // a poll would not happen within this test

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()

	waitVersion(t, s, 1)
	ch <- m.snapshot(t, 2, policyPermit)
	waitVersion(t, s, 2)

	cancel()
	<-done
	if c, _ := config.GetConfig(); c.ACL.Default != "permit" {
		t.Fatalf("pushed policy not active: %q", c.ACL.Default)
	}
}

func TestSourceWithoutStreamIsPolled(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	s.poll = time.Hour

	if _, err := s.follow(t.Context()); err == nil {
		t.Fatal("follow on a source without a stream returned no error")
	}
	// Run must still fetch the snapshot once and then wait for the poll.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()
	waitVersion(t, s, 1)
	cancel()
	<-done
}

// syncerForURL builds a Syncer that trusts srv and reads from url.
func syncerForURL(t *testing.T, m masterKeys, srv *httptest.Server, url string) *Syncer {
	t.Helper()
	replicaConfig(t, m, filepath.Join(t.TempDir(), "state.json"), url)
	c, err := config.GetConfig()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(c.Sync, srv.Client(), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func waitVersion(t *testing.T, s *Syncer, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.Version() != want {
		if time.Now().After(deadline) {
			t.Fatalf("version %d, want %d", s.Version(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// resetStreams gives the test a fresh stop channel, undoing CloseStreams.
func resetStreams() {
	streamStop.Lock()
	defer streamStop.Unlock()
	streamStop.ch = make(chan struct{})
}

func TestCloseStreamsEndsServedStream(t *testing.T) {
	resetStreams()
	t.Cleanup(resetStreams)
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := replicaWithDownstream(t, m, filepath.Join(t.TempDir(), "state.json"), src.url())
	s.client = src.srv.Client()
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	Share(s)
	t.Cleanup(func() { active.Store(nil) })

	req := httptest.NewRequest(http.MethodGet, "/config/stream", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		ServeStream(rec, req)
		close(done)
	}()

	time.Sleep(200 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("stream ended before CloseStreams")
	default:
	}
	CloseStreams()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream still open after CloseStreams")
	}
}
