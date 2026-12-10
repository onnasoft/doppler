// Package replica keeps an instance's shared configuration in step with its
// sources. Each source serves a signed snapshot; a snapshot is applied only if
// its signature is valid for the pinned master key, its version is newer than
// the accepted one, and its configuration is valid.
//
// Changes arrive over a stream (GET .../stream, Server-Sent Events) when the
// source offers one. Otherwise the replica polls. Every wait is at most one
// hour.
//
// If every source fails, the instance keeps running with the configuration it
// has. Before any snapshot is accepted, it denies all traffic (see config).
package replica

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/onnasoft/doppler/config"
	"github.com/onnasoft/doppler/internal/snapshot"
	"github.com/onnasoft/doppler/internal/utils"
)

const (
	// minBackoff is the first retry delay after a failed attempt. It doubles up
	// to maxInterval.
	minBackoff = time.Second
	// maxInterval caps every wait: the reconnection backoff and the poll interval.
	maxInterval = time.Hour
	// healthyStream is how long a stream must stay connected before its end
	// resets the backoff, even if it delivered no change.
	healthyStream = time.Minute
)

// Syncer pulls snapshots from its sources and activates the newest valid one.
type Syncer struct {
	sources   []string
	token     string
	statePath string
	tracker   *snapshot.Tracker
	client    *http.Client
	poll      time.Duration
	logf      func(format string, args ...any)
}

// New returns a Syncer for the sync settings in c. The public key must be valid;
// config.Validate checks that before a replica starts. client may be nil, in
// which case a client with requestTimeout is used. logf receives progress and
// errors; nil discards them.
func New(c config.Sync, client *http.Client, logf func(string, ...any)) (*Syncer, error) {
	pub, err := snapshot.ParsePublicKey(c.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("sync.public_key: %w", err)
	}
	if len(c.Sources) == 0 {
		return nil, errors.New("sync.sources is empty")
	}
	if c.PollSeconds < 1 || time.Duration(c.PollSeconds)*time.Second > maxInterval {
		return nil, fmt.Errorf("sync.poll_seconds must be between 1 and %d", int(maxInterval/time.Second))
	}
	if c.StateFile == "" {
		return nil, errors.New("sync.state_file is required")
	}
	if client == nil {
		client = &http.Client{Timeout: requestTimeout}
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	utils.EnableConfigSyncMetrics()
	return &Syncer{
		sources:   c.Sources,
		token:     c.Token,
		statePath: c.StateFile,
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
		snap, err := snapshot.FetchWith(ctx, s.client, src, s.tracker.Check, s.token)
		if err != nil {
			utils.CountConfigSyncError(syncReason(err, "fetch"))
			problems = append(problems, err.Error())
			continue
		}

		err = s.acceptFrom(src, snap)
		switch {
		case err == nil:
			utils.MarkConfigSynced(time.Now())
			return true, nil
		case errors.Is(err, snapshot.ErrNotNewer):
			upToDate = true
		default:
			problems = append(problems, fmt.Sprintf("%s: version %d not applied: %v", src, snap.Version, err))
		}
	}

	if upToDate {
		utils.MarkConfigSynced(time.Now())
		return false, nil
	}
	return false, fmt.Errorf("no source gave a usable snapshot: %s", strings.Join(problems, "; "))
}

// acceptFrom verifies snap, activates it and saves it. It returns nil when the
// snapshot became the running one, and snapshot.ErrNotNewer when the accepted
// version is already this one or newer.
func (s *Syncer) acceptFrom(src string, snap snapshot.Snapshot) error {
	// Read the current snapshot and key before AcceptWith, which holds the
	// tracker's lock while it runs the activation. The key read here is the one
	// AcceptWith verifies with: only accepted snapshots change it.
	prev, hadPrev := s.tracker.Current()
	snap.Rotations = keptRotations(prev, hadPrev, snap.Rotations)
	err := s.tracker.AcceptWith(snap, func(next snapshot.Snapshot) error {
		return s.activate(next, prev, hadPrev)
	})
	if err != nil {
		if !errors.Is(err, snapshot.ErrNotNewer) {
			utils.CountConfigSyncError(syncReason(err, "invalid_config"))
		}
		return err
	}
	utils.SetConfigVersion(snap.Version)
	s.logf("sync: applied version %d from %s", snap.Version, src)
	return nil
}

// keptRotations returns the rotation chain to store with a new snapshot. It
// keeps the rotations this replica already accepted, the previous snapshot among
// them when it announced a key, and adds the ones the source sent that are newer.
// A source that sends no chain therefore cannot make the replica forget a
// rotation it followed.
func keptRotations(prev snapshot.Snapshot, hadPrev bool, incoming []snapshot.Snapshot) []snapshot.Snapshot {
	var out []snapshot.Snapshot
	if hadPrev {
		out = append(out, prev.Rotations...)
		if prev.KeyNext != "" {
			flat := prev
			flat.Rotations = nil
			out = append(out, flat)
		}
	}
	var last uint64
	if len(out) > 0 {
		last = out[len(out)-1].Version
	}
	for _, l := range incoming {
		if l.Version > last {
			out = append(out, l)
			last = l.Version
		}
	}
	return out
}

// activate makes next the running configuration and saves it. If the save
// fails, the previous configuration is restored, so the running state never
// goes ahead of what is on disk.
func (s *Syncer) activate(next snapshot.Snapshot, prev snapshot.Snapshot, hadPrev bool) error {
	if err := s.apply(next); err != nil {
		return err
	}
	if err := saveState(s.statePath, next); err != nil {
		s.restore(prev, hadPrev)
		return &stageError{stage: "save", err: fmt.Errorf("saving snapshot: %w", err)}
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
	err := s.restoreSaved()
	if err != nil {
		utils.CountConfigSyncError("restore")
	}
	return err
}

func (s *Syncer) restoreSaved() error {
	rotations, snap, ok, err := loadState(s.statePath)
	if err != nil || !ok {
		return err
	}
	if len(snap.Rotations) == 0 {
		snap.Rotations = rotations
	}
	// The saved snapshot carries its rotation chain. Starting from the
	// configured key, it is verified link by link, so the key that signed it is
	// one the pinned master key vouched for.
	t := snapshot.NewTracker(s.tracker.Key())
	err = t.AcceptWith(snap, func(next snapshot.Snapshot) error {
		return s.apply(next)
	})
	if err != nil {
		return fmt.Errorf("restoring saved snapshot: %w", err)
	}
	s.tracker = t
	utils.SetConfigVersion(snap.Version)
	s.logf("sync: restored version %d from %s", snap.Version, s.statePath)
	if len(snap.Rotations) > 0 {
		s.logf("sync: followed %d master key rotation(s) recorded in %s", len(snap.Rotations), s.statePath)
	}
	return nil
}

// Run keeps the replica synchronized until ctx is done.
//
// Each round it catches up with a poll, then follows a stream from the first
// source that offers one. When the stream ends it reconnects after a wait that
// starts at one second and doubles up to one hour. A source that offers no
// stream is polled every poll interval instead.
func (s *Syncer) Run(ctx context.Context) {
	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.Once(ctx); err != nil && ctx.Err() == nil {
			s.logf("sync: %v", err)
		}

		healthy, err := s.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, errNoStream) {
			utils.CountConfigSyncError("stream")
		}

		var wait time.Duration
		switch {
		case errors.Is(err, errNoStream):
			wait = s.poll
			backoff = minBackoff
		case healthy:
			// The stream was up for a while or delivered changes: reconnect soon.
			wait = minBackoff
			backoff = minBackoff
		default:
			wait = backoff
			s.logf("sync: stream unavailable (%v); retrying in %s", err, wait)
			backoff = nextBackoff(backoff, min(s.poll, maxInterval))
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// stageError marks a failure at a known step of accepting a snapshot, so the
// sync error metric can say which step failed.
type stageError struct {
	stage string
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// syncReason names the metric reason for err. A signature failure is always
// "signature". Otherwise a stage error gives its stage, and anything else gets
// fallback.
func syncReason(err error, fallback string) string {
	var se *stageError
	switch {
	case errors.Is(err, snapshot.ErrInvalidSignature):
		return "signature"
	case errors.As(err, &se):
		return se.stage
	default:
		return fallback
	}
}

// nextBackoff doubles d and caps the result at limit. limit is the poll interval,
// so a replica never waits longer to retry than it would to poll, and never longer
// than maxInterval.
func nextBackoff(d, limit time.Duration) time.Duration {
	d *= 2
	if d > limit {
		return limit
	}
	return d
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
