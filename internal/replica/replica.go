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
	sources   []string
	token     string
	statePath string
	pub       ed25519.PublicKey
	tracker   *snapshot.Tracker
	client    *http.Client
	poll      time.Duration
	logf      func(format string, args ...any)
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
	if c.StateFile == "" {
		return nil, errors.New("sync.state_file is required")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Syncer{
		sources:   c.Sources,
		token:     c.Token,
		statePath: c.StateFile,
		pub:       pub,
		tracker:   snapshot.NewTracker(pub),
		client:    client,
		poll:      time.Duration(c.PollSeconds) * time.Second,
		logf:      logf,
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

		// Read the current snapshot before AcceptWith, which holds the tracker's
		// lock while it runs the activation below.
		prev, hadPrev := s.tracker.Current()
		err = s.tracker.AcceptWith(snap, func(next snapshot.Snapshot) error {
			return s.activate(next, prev, hadPrev)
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

// activate makes next the running configuration and saves it. If the save
// fails, the previous configuration is restored, so the running state never
// goes ahead of what is on disk.
func (s *Syncer) activate(next, prev snapshot.Snapshot, hadPrev bool) error {
	if err := s.apply(next); err != nil {
		return err
	}
	if err := saveState(s.statePath, next); err != nil {
		s.restore(prev, hadPrev)
		return fmt.Errorf("saving snapshot: %w", err)
	}
	return nil
}

// apply activates a snapshot's configuration and logs its warnings.
func (s *Syncer) apply(snap snapshot.Snapshot) error {
	warnings, err := config.ApplyShared([]byte(snap.Config))
	for _, w := range warnings {
		s.logf("sync: %s", w)
	}
	return err
}

// restore puts back the previous snapshot, or the deny-all configuration when
// there was none.
func (s *Syncer) restore(prev snapshot.Snapshot, hadPrev bool) {
	if hadPrev {
		if err := s.apply(prev); err != nil {
			s.logf("sync: restoring version %d failed: %v", prev.Version, err)
		}
		return
	}
	if _, err := config.ApplyDenyAll(); err != nil {
		s.logf("sync: restoring deny-all failed: %v", err)
	}
}

// Restore loads the snapshot saved in the state file, verifies it and makes it
// the running configuration. It is meant to run once, before the listeners
// start. If the file is missing, the replica keeps denying everything until its
// first sync. If the file is invalid, it is not used and the error is returned.
func (s *Syncer) Restore() error {
	snap, ok, err := loadState(s.statePath, s.pub)
	if err != nil || !ok {
		return err
	}
	// The restored snapshot goes through the same checks as a download. The
	// tracker then refuses anything older than it.
	err = s.tracker.AcceptWith(snap, func(next snapshot.Snapshot) error {
		return s.apply(next)
	})
	if err != nil {
		return fmt.Errorf("restoring saved snapshot: %w", err)
	}
	s.logf("sync: restored version %d from %s", snap.Version, s.statePath)
	return nil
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

// Current returns the last accepted snapshot. The second result is false if
// none has been accepted yet.
func (s *Syncer) Current() (snapshot.Snapshot, bool) {
	return s.tracker.Current()
}

// Version returns the accepted snapshot version, or 0 if none is accepted.
func (s *Syncer) Version() uint64 {
	return s.tracker.Version()
}
