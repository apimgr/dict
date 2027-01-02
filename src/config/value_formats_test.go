package config

import (
	"math"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	tests := []struct {
		value string
		bare  string
		want  time.Duration
		bad   bool
	}{
		{value: "5s", bare: "s", want: 5 * time.Second},
		{value: "2M", bare: "s", want: 2 * time.Minute},
		{value: "3MIN", bare: "s", want: 3 * time.Minute},
		{value: "2mo", bare: "s", want: 60 * 24 * time.Hour},
		{value: "2MONTH", bare: "s", want: 60 * 24 * time.Hour},
		{value: "2y", bare: "s", want: 2 * 365 * 24 * time.Hour},
		{value: "12", bare: "d", want: 12 * 24 * time.Hour},
		{value: "0", bare: "d", want: 0},
		{value: "1.5s", bare: "s", bad: true},
		{value: "-1d", bare: "d", bad: true},
		{value: "2ms", bare: "s", bad: true},
		{value: "9223372036854775807y", bare: "s", bad: true},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := ParseDuration(test.value, test.bare)
			if (err != nil) != test.bad || err == nil && got != test.want {
				t.Fatalf("ParseDuration(%q, %q) = %s, %v; want %s, error %t", test.value, test.bare, got, err, test.want, test.bad)
			}
		})
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		value string
		bare  string
		want  int64
		bad   bool
	}{
		{value: "2B", bare: "MB", want: 2},
		{value: "2k", bare: "MB", want: 2 << 10},
		{value: "2KB", bare: "MB", want: 2 << 10},
		{value: "2M", bare: "B", want: 2 << 20},
		{value: "2MB", bare: "B", want: 2 << 20},
		{value: "2g", bare: "B", want: 2 << 30},
		{value: "2TB", bare: "B", want: 2 << 40},
		{value: "12", bare: "MB", want: 12 << 20},
		{value: "0", bare: "MB", want: 0},
		{value: "2KiB", bare: "MB", bad: true},
		{value: "1.5MB", bare: "MB", bad: true},
		{value: "-1MB", bare: "MB", bad: true},
		{value: "9223372036854775807TB", bare: "MB", bad: true},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := ParseSize(test.value, test.bare)
			if (err != nil) != test.bad || err == nil && got != test.want {
				t.Fatalf("ParseSize(%q, %q) = %d, %v; want %d, error %t", test.value, test.bare, got, err, test.want, test.bad)
			}
		})
	}
}

func TestParseDurationOverflowBoundary(t *testing.T) {
	got, err := ParseDuration("9223372036s", "s")
	if err != nil || got != time.Duration(math.MaxInt64/time.Second)*time.Second {
		t.Fatalf("ParseDuration boundary = %s, %v", got, err)
	}
}

func TestValueSettingsParseIntegerBareUnits(t *testing.T) {
	settings := Values{
		"limit": map[string]any{"max_body_size": 10, "timeout": map[string]any{"read": 30}},
	}
	size, err := settings.Size("limit.max_body_size", "MB")
	if err != nil || size != 10<<20 {
		t.Fatalf("bare body size = %d, %v; want 10 MiB", size, err)
	}
	duration, err := settings.Duration("limit.timeout.read", "s")
	if err != nil || duration != 30*time.Second {
		t.Fatalf("bare read timeout = %s, %v; want 30s", duration, err)
	}
	if got := settings.Text("limit.max_body_size", "missing"); got != "10" {
		t.Fatalf("bare body size text = %q, want 10", got)
	}
}
