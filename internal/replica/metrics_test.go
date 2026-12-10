package replica

import (
	"strconv"
	"strings"
	"testing"

	"github.com/onnasoft/doppler/internal/utils"
)

func metricsText() string {
	var b strings.Builder
	utils.WriteMetrics(&b)
	return b.String()
}

// errorCount returns the current value of doppler_config_sync_errors_total for
// reason, or 0 if it has not been counted.
func errorCount(t *testing.T, reason string) int64 {
	t.Helper()
	prefix := `doppler_config_sync_errors_total{reason="` + reason + `"} `
	for _, line := range strings.Split(metricsText(), "\n") {
		if strings.HasPrefix(line, prefix) {
			n, err := strconv.ParseInt(strings.TrimPrefix(line, prefix), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	return 0
}

func TestMetricsReportVersionAgeAndErrors(t *testing.T) {
	m := newMaster(t)
	other := newMaster(t)
	src := newSource(t, other.snapshot(t, 1, policyPermit)) // not signed by the pinned key
	s := newSyncer(t, m, src)

	before := errorCount(t, "signature")
	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("forged snapshot accepted")
	}
	if got := errorCount(t, "signature"); got != before+1 {
		t.Fatalf("signature errors = %d, want %d", got, before+1)
	}

	src.set(m.snapshot(t, 3, policyBlock))
	if _, err := s.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	out := metricsText()
	if !strings.Contains(out, "doppler_config_version 3\n") {
		t.Fatalf("version gauge missing or wrong:\n%s", out)
	}
	if !strings.Contains(out, "doppler_config_age_seconds ") {
		t.Fatalf("age gauge missing after a successful sync:\n%s", out)
	}
}

func TestMetricsCountSaveFailureAsSave(t *testing.T) {
	m := newMaster(t)
	src := newSource(t, m.snapshot(t, 1, policyBlock))
	s := newSyncer(t, m, src)
	s.statePath = t.TempDir() + "/missing/state.json"

	before := errorCount(t, "save")
	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("unsaved snapshot reported as applied")
	}
	if got := errorCount(t, "save"); got != before+1 {
		t.Fatalf("save errors = %d, want %d", got, before+1)
	}
}
