// Package replica keeps an instance's shared configuration in step with its
// sources. Each source serves a signed snapshot; a snapshot is applied only if
// its signature is valid for the pinned master key, its version is newer than
// the accepted one, and its configuration is valid.
//
// If every source fails, the instance keeps running with the configuration it
// has. Before any snapshot is accepted, it denies all traffic (see config).
package replica

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
)

// minBackoff is the first retry delay after a failed round. It doubles up to
// the poll interval.
const minBackoff = time.Second

// Syncer pulls snapshots from its sources and activates the newest valid one.
type Syncer struct {
	sources []string
	token   string
	pub     ed25519.PublicKey
	tracker *snapshot.Tracker
	client  *http.Client
	poll    time.Duration
	logf    func(format string, args ...any)
}

// New returns a Syncer for the sync settings in c. The public key must be valid;
// config.Validate checks that before a replica starts. client should have a
// timeout. logf receives progress and errors; nil discards them.
func New(c config.Sync, client *http.Client, logf func(string, ...any)) (*Syncer, error) {
	pub, err := snapshot.ParsePublicKey(c.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("sync.public_key: %w", err)
	}
	if len(c.Sources) == 0 {
		return nil, errors.New("sync.sources is empty")
	}
	if c.PollSeconds < 1 {
		return nil, errors.New("sync.poll_seconds must be at least 1")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Syncer{
		sources: c.Sources,
		token:   c.Token,
		pub:     pub,
		tracker: snapshot.NewTracker(pub),
		client:  client,
		poll:    time.Duration(c.PollSeconds) * time.Second,
		logf:    logf,
	}, nil
}

// Once asks the sources in order and activates the first snapshot that is newer
// than the accepted version, verifies and is a valid configuration.
//
// It returns true if a new version was applied, and false with no error if
// every reachable source is at the accepted version or older. It returns an
// error only when no source gave a usable answer.
func (s *Syncer) Once(ctx context.Context) (bool, error) {
	var problems []string
	upToDate := false

	for _, src := range s.sources {
		snap, err := snapshot.Fetch(ctx, s.client, src, s.pub, s.token)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}

		err = s.tracker.AcceptWith(snap, func(next snapshot.Snapshot) error {
			warnings, err := config.ApplyShared([]byte(next.Config))
			for _, w := range warnings {
				s.logf("sync: %s", w)
			}
			return err
		})
		switch {
		case err == nil:
			s.logf("sync: applied version %d from %s", snap.Version, src)
			return true, nil
		case errors.Is(err, snapshot.ErrNotNewer):
			upToDate = true
		default:
			problems = append(problems, fmt.Sprintf("%s: version %d not applied: %v", src, snap.Version, err))
		}
	}

	if upToDate {
		return false, nil
	}
	return false, fmt.Errorf("no source gave a usable snapshot: %s", strings.Join(problems, "; "))
}

// Run synchronizes until ctx is done. The first attempt is immediate. After a
// success it waits the poll interval. After a failure it waits, doubling the
// delay from minBackoff up to the poll interval.
func (s *Syncer) Run(ctx context.Context) {
	wait := time.Duration(0)
	backoff := minBackoff
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}

		_, err := s.Once(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = backoff
			s.logf("sync: %v; retrying in %s", err, wait)
			backoff *= 2
			if backoff > s.poll {
				backoff = s.poll
			}
			continue
		}
		backoff = minBackoff
		wait = s.poll
	}
}

// Version returns the accepted snapshot version, or 0 if none is accepted.
func (s *Syncer) Version() uint64 {
	return s.tracker.Version()
}
