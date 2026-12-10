package config

import (
	"fmt"
	"strings"
	"sync"
)

// activateMu serializes activations, so a SIGHUP reload and a snapshot cannot
// interleave their reads and writes of the running configuration.
var activateMu sync.Mutex

// Reload reads the config file again and, if it is valid, makes it the active
// configuration. The new config takes effect for the next request or connection.
//
// Settings the listeners read only at startup cannot change while running: their
// current values are kept, and each attempted change is returned as a warning.
// If the file cannot be read or is invalid, the current configuration stays.
//
// On a replica (sync.sources is set), the shared settings come from the last
// accepted snapshot, not from the file: Reload applies only the local settings.
func Reload() ([]string, error) {
	activateMu.Lock()
	defer activateMu.Unlock()

	local, err := loadLocal()
	if err != nil {
		return nil, err
	}
	if isReplica(local) {
		cur, err := GetConfig()
		if err != nil {
			return nil, err
		}
		return activate(withShared(local, cur), false)
	}
	return activate(local, false)
}

// activate validates next and makes it the running configuration. Restart-only
// settings keep their running values, with a warning for each change, unless
// startup is true: then nothing is running yet and next's values are adopted.
// The caller must hold activateMu.
func activate(next Config, startup bool) ([]string, error) {
	if errs := Validate(next); len(errs) > 0 {
		return nil, fmt.Errorf("rejected: %s", strings.Join(errs, "; "))
	}

	cur, err := GetConfig()
	if err != nil {
		return nil, err
	}
	var warnings []string
	keep := func(field string, changed bool) {
		if changed && !startup {
			warnings = append(warnings, fmt.Sprintf("%s changed; it needs a restart, keeping the running value", field))
		}
	}
	keep("addr", next.Addr != cur.Addr)
	keep("tls_addr", next.TLSAddr != cur.TLSAddr)
	keep("tls_cert", next.TLSCert != cur.TLSCert)
	keep("tls_key", next.TLSKey != cur.TLSKey)
	keep("metrics_addr", next.MetricsAddr != cur.MetricsAddr)
	keep("max_connections", next.MaxConnections != cur.MaxConnections)
	keep("read_timeout", next.ReadTimeout != cur.ReadTimeout)
	keep("write_timeout", next.WriteTimeout != cur.WriteTimeout)
	keep("max_header_bytes", next.MaxHeaderBytes != cur.MaxHeaderBytes)

	if !startup {
		next.Addr = cur.Addr
		next.TLSAddr = cur.TLSAddr
		next.TLSCert = cur.TLSCert
		next.TLSKey = cur.TLSKey
		next.MetricsAddr = cur.MetricsAddr
		next.MaxConnections = cur.MaxConnections
		next.ReadTimeout = cur.ReadTimeout
		next.WriteTimeout = cur.WriteTimeout
		next.MaxHeaderBytes = cur.MaxHeaderBytes
	}

	Set(next)
	return warnings, nil
}
