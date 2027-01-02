package scheduler

import (
	"testing"
	"time"
)

func TestParseScheduleAndNext(t *testing.T) {
	tests := []struct {
		name  string
		expr  string
		after time.Time
		want  time.Time
	}{
		{"cron lists and steps", "*/15 9-10 * * 1-5", time.Date(2026, 1, 5, 9, 14, 0, 0, time.UTC), time.Date(2026, 1, 5, 9, 15, 0, 0, time.UTC)},
		{"weekly descriptor", "@weekly", time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)},
		{"interval", "@every 30s", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 30, 0, time.UTC)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			schedule, err := ParseSchedule(test.expr)
			if err != nil {
				t.Fatal(err)
			}
			if got := schedule.Next(test.after, time.UTC); !got.Equal(test.want) {
				t.Fatalf("Next() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestTaskLocationCanPinCronScheduleToUTC(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	schedule, err := ParseSchedule("0 0 * * *")
	if err != nil {
		t.Fatal(err)
	}
	after := time.Date(2026, time.December, 28, 23, 30, 0, 0, time.UTC)
	if got, want := schedule.Next(after, taskLocation(TaskDefinition{UTC: true}, location)), time.Date(2026, time.December, 29, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("UTC task next run = %s, want %s", got, want)
	}
	if got, want := schedule.Next(after, taskLocation(TaskDefinition{}, location)), time.Date(2026, time.December, 29, 5, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("local task next run = %s, want %s", got, want)
	}
}

func TestParseScheduleRejectsInvalidExpressions(t *testing.T) {
	for _, expression := range []string{"", "0 25 * * *", "*/0 * * * *", "@every 5s", "@every 1.5m", "@every 1m30s", "@every 1d", "0 0 32 * *", "@yearly"} {
		if _, err := ParseSchedule(expression); err == nil {
			t.Errorf("ParseSchedule(%q) succeeded", expression)
		}
	}
}

func TestParseScheduleUsesSharedWholeDurationUnitsCaseInsensitively(t *testing.T) {
	for _, expression := range []string{"@EVERY 10S", "@Every 2M", "@HOURLY"} {
		if _, err := ParseSchedule(expression); err != nil {
			t.Errorf("ParseSchedule(%q) failed: %v", expression, err)
		}
	}
}

func TestCronNextUsesFirstValidInstantAfterSpringForwardGap(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	schedule, err := ParseSchedule("30 2 * * *")
	if err != nil {
		t.Fatal(err)
	}
	after := time.Date(2026, time.March, 8, 1, 59, 0, 0, location)
	want := time.Date(2026, time.March, 8, 3, 0, 0, 0, location)
	if got := schedule.Next(after, location); !got.Equal(want) {
		t.Fatalf("spring-forward Next() = %s, want first valid instant %s", got, want)
	}
}

func TestCronNextRunsOnlyFirstOccurrenceDuringFallBackOverlap(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	schedule, err := ParseSchedule("30 1 * * *")
	if err != nil {
		t.Fatal(err)
	}
	beforeOverlap := time.Date(2026, time.November, 1, 0, 0, 0, 0, location)
	firstOccurrence := time.Date(2026, time.November, 1, 5, 30, 0, 0, time.UTC)
	if got := schedule.Next(beforeOverlap, location); !got.Equal(firstOccurrence) {
		t.Fatalf("first fall-back occurrence = %s, want %s", got, firstOccurrence)
	}
	afterFirstOccurrence := time.Date(2026, time.November, 1, 5, 45, 0, 0, time.UTC)
	nextDay := time.Date(2026, time.November, 2, 6, 30, 0, 0, time.UTC)
	if got := schedule.Next(afterFirstOccurrence, location); !got.Equal(nextDay) {
		t.Fatalf("fall-back Next() = %s, want next day %s", got, nextDay)
	}
}
