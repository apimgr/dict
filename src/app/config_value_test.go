package app

import (
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
)

func TestTokenIdleRetentionUsesSharedDurationUnits(t *testing.T) {
	for _, test := range []struct {
		value any
		want  int64
	}{
		{value: 0, want: 0},
		{value: 2, want: 2 * 24 * 60 * 60},
		{value: "90min", want: 90 * 60},
		{value: "2mo", want: 60 * 24 * 60 * 60},
		{value: "invalid", want: 0},
	} {
		settings := config.Values{"token": map[string]any{"idle_retention": test.value}}
		if got := tokenIdleRetentionSeconds(settings); got != test.want {
			t.Errorf("tokenIdleRetentionSeconds(%#v) = %d, want %d", test.value, got, test.want)
		}
	}
}

func TestSecurityReportRetentionUsesExactDuration(t *testing.T) {
	now := time.Date(2027, time.January, 1, 12, 0, 0, 0, time.UTC)
	settings := config.Values{"security": map[string]any{"reports": map[string]any{"retention": "36h"}}}
	cutoff, err := securityReportRetentionCutoff(settings, now)
	if err != nil || !cutoff.Equal(now.Add(-36*time.Hour)) {
		t.Fatalf("security report cutoff = %s, %v; want %s", cutoff, err, now.Add(-36*time.Hour))
	}
	if got := securityReportRetentionDays(settings); got != 2 {
		t.Fatalf("security report retention display days = %d, want 2", got)
	}
}
