package config

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v2"
)

// denyAllDocument is the shared configuration a replica uses until it has
// accepted a snapshot: every destination is denied and no user can log in.
const denyAllDocument = "ACL:\n  default: block\n"

// withShared returns local with the shared settings taken from shared. Local
// settings (listeners, certificates, public host, PAC port, metrics address,
// sync) are always kept from local.
func withShared(local, shared Config) Config {
	next := local
	next.Auth = shared.Auth
	next.ACL = shared.ACL
	next.Limit = shared.Limit
	next.IdleTimeout = shared.IdleTimeout
	next.MaxTunnelSeconds = shared.MaxTunnelSeconds
	next.MaxConnections = shared.MaxConnections
	next.AccessLog = shared.AccessLog
	next.MetricsAllow = shared.MetricsAllow
	return next
}

// ParseShared reads a configuration document and returns its shared settings.
// Local settings in the document are ignored. The document must state
// ACL.default explicitly: a missing value would fall back to "permit", and a
// replicated policy must never fail open by omission.
func ParseShared(doc []byte) (Config, error) {
	var explicit struct {
		ACL struct {
			Default *string `yaml:"default"`
		} `yaml:"ACL"`
	}
	if err := yaml.Unmarshal(doc, &explicit); err != nil {
		return Config{}, fmt.Errorf("shared configuration: %w", err)
	}
	if explicit.ACL.Default == nil {
		return Config{}, errors.New("shared configuration must set ACL.default explicitly")
	}

	shared := defaults()
	if err := yaml.Unmarshal(doc, &shared); err != nil {
		return Config{}, fmt.Errorf("shared configuration: %w", err)
	}
	return shared, nil
}

// ApplyShared makes active the local configuration with the shared settings of
// doc. It is the only way a replica takes shared settings from a snapshot, so
// the local file's own policy and users are never used in that case.
//
// On error the running configuration is kept. Restart-only settings are kept
// too, with a warning, as in Reload.
func ApplyShared(doc []byte) ([]string, error) {
	shared, err := ParseShared(doc)
	if err != nil {
		return nil, err
	}
	activateMu.Lock()
	defer activateMu.Unlock()

	local, err := loadLocal()
	if err != nil {
		return nil, err
	}
	warnings, err := activate(withShared(local, shared), !sharedStarted)
	if err == nil {
		sharedStarted = true
	}
	return warnings, err
}

// sharedStarted is true once a snapshot has been applied. Until then the
// listeners have not started on shared settings, so restart-only values from
// the first snapshot are adopted rather than kept. Guarded by activateMu.
var sharedStarted bool

// ApplyDenyAll makes active the deny-all shared configuration, keeping the local
// settings. A replica uses it when it cannot restore or accept a snapshot.
func ApplyDenyAll() ([]string, error) {
	return ApplyShared([]byte(denyAllDocument))
}

// denyAll returns the configuration a replica uses before it accepts a snapshot.
func denyAll(local Config) (Config, error) {
	shared, err := ParseShared([]byte(denyAllDocument))
	if err != nil {
		return Config{}, err
	}
	return withShared(local, shared), nil
}

// loadLocal reads the config file at configPath, which is the local part of a
// replica's configuration.
func loadLocal() (Config, error) {
	if configPath == "" {
		return Config{}, errors.New("no configuration loaded")
	}
	return Load(configPath)
}

// isReplica reports whether the local configuration asks for shared settings
// from a master.
func isReplica(c Config) bool {
	return len(c.Sync.Sources) > 0
}

// Reset forgets the running configuration and the snapshot state, so the next
// GetConfig loads the file again. It is meant for tests.
func Reset() {
	activateMu.Lock()
	defer activateMu.Unlock()
	current.Store(nil)
	sharedStarted = false
}

// ValidateShared checks a shared configuration document the way a replica would
// check it before accepting it, without changing the running configuration. It
// returns an error describing every problem, or nil if the document can be
// published.
func ValidateShared(doc []byte) error {
	shared, err := ParseShared(doc)
	if err != nil {
		return err
	}
	if errs := validate(withShared(defaults(), shared), true); len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
