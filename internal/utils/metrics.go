package utils

import (
	"fmt"
	"io"
	"net"

	"github.com/onnasoft/doppler/config"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ActiveConnections is the number of proxied connections in progress.
var ActiveConnections atomic.Int64

var (
	metricsMu sync.Mutex
	// counters: metric name -> label set -> value
	counters = map[string]map[string]int64{}
)

// Reasons that count as authentication failures and as connection errors.
var (
	authFailureReasons = map[string]bool{"auth_missing": true, "auth_blocked": true, "auth_failed": true}
	errorReasons       = map[string]bool{"upstream_error": true, "internal_error": true}
)

func incCounter(name, labels string, n int64) {
	metricsMu.Lock()
	defer metricsMu.Unlock()
	if counters[name] == nil {
		counters[name] = map[string]int64{}
	}
	counters[name][labels] += n
}

// ObserveAccess updates the counters from one finished request.
//
// Counted: requests by kind, allow/deny decisions by reason (DNS failures are
// the reason "dns_failure"), authentication failures, connection errors, and
// bytes transferred in each direction.
func ObserveAccess(ev *AccessEvent) {
	incCounter("doppler_requests_total", fmt.Sprintf(`event="%s"`, ev.Event), 1)
	if ev.Decision != "" {
		incCounter("doppler_decisions_total", fmt.Sprintf(`decision="%s",reason="%s"`, ev.Decision, ev.Reason), 1)
	}
	if authFailureReasons[ev.Reason] {
		incCounter("doppler_auth_failures_total", fmt.Sprintf(`reason="%s"`, ev.Reason), 1)
	}
	if errorReasons[ev.Reason] {
		incCounter("doppler_connection_errors_total", fmt.Sprintf(`reason="%s"`, ev.Reason), 1)
	}
	if ev.BytesUp > 0 {
		incCounter("doppler_bytes_total", `direction="up"`, ev.BytesUp)
	}
	if ev.BytesDown > 0 {
		incCounter("doppler_bytes_total", `direction="down"`, ev.BytesDown)
	}
}

// Configuration sync state, reported by a replica. The metrics appear only once
// EnableConfigSyncMetrics has been called, so a standalone or master instance
// does not report them.
var (
	syncMu      sync.Mutex
	syncEnabled bool
	syncVersion uint64
	lastSyncAt  time.Time
)

// EnableConfigSyncMetrics turns on the doppler_config_* metrics.
func EnableConfigSyncMetrics() {
	syncMu.Lock()
	defer syncMu.Unlock()
	syncEnabled = true
}

// SetConfigVersion records the snapshot version the replica is running.
func SetConfigVersion(version uint64) {
	syncMu.Lock()
	defer syncMu.Unlock()
	syncVersion = version
}

// MarkConfigSynced records a successful check of the sources: a newer snapshot
// was applied, or the replica was already up to date. The age metric counts
// from this time.
func MarkConfigSynced(at time.Time) {
	syncMu.Lock()
	defer syncMu.Unlock()
	lastSyncAt = at
}

// CountConfigSyncError counts a failed sync attempt by reason: fetch (a source
// could not be reached or answered badly), signature (a snapshot did not verify),
// invalid_config (a valid snapshot whose configuration or key_next is refused),
// save (the state file could not be written), restore (the saved state was not
// used at startup), or stream (the stream failed or ended).
func CountConfigSyncError(reason string) {
	incCounter("doppler_config_sync_errors_total", fmt.Sprintf(`reason="%s"`, reason), 1)
}

// writeConfigSync writes the replica's sync gauges. The age is computed when the
// metrics are read; it is omitted until the first successful sync.
func writeConfigSync(w io.Writer) {
	syncMu.Lock()
	defer syncMu.Unlock()
	if !syncEnabled {
		return
	}
	fmt.Fprintf(w, "# TYPE doppler_config_version gauge\ndoppler_config_version %d\n", syncVersion)
	if !lastSyncAt.IsZero() {
		fmt.Fprintf(w, "# TYPE doppler_config_age_seconds gauge\ndoppler_config_age_seconds %.3f\n", time.Since(lastSyncAt).Seconds())
	}
}

// WriteMetrics writes all metrics in the Prometheus text format.
func WriteMetrics(w io.Writer) {
	fmt.Fprintf(w, "# TYPE doppler_connections_active gauge\ndoppler_connections_active %d\n", ActiveConnections.Load())
	writeConfigSync(w)

	metricsMu.Lock()
	defer metricsMu.Unlock()
	names := make([]string, 0, len(counters))
	for name := range counters {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "# TYPE %s counter\n", name)
		labels := make([]string, 0, len(counters[name]))
		for l := range counters[name] {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		for _, l := range labels {
			if l == "" {
				fmt.Fprintf(w, "%s %d\n", name, counters[name][l])
			} else {
				fmt.Fprintf(w, "%s{%s} %d\n", name, l, counters[name][l])
			}
		}
	}
}

// MetricsHandler serves the metrics. When metrics_allow is not empty (read on
// each request, so reloads apply), only clients whose address matches one of its
// IPs or CIDR ranges get the metrics; others get 404.
func MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conf, _ := config.GetConfig()
		if allow := conf.MetricsAllow; len(allow) > 0 {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			ip := net.ParseIP(host)
			if ip == nil || !matchIP(ip, allow) {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var b strings.Builder
		WriteMetrics(&b)
		io.WriteString(w, b.String())
	})
}
