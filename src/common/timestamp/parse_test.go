package timestamp

import (
	"errors"
	"testing"
	"time"
)

func TestParseSupportedTimestampValues(t *testing.T) {
	expected := time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC)
	values := []any{
		"2040-01-01T00:00:00Z",
		"2040-01-01T00:00:00.000000000Z",
		"2040-01-01 00:00:00",
		[]byte("2040-01-01T00:00:00Z"),
		expected.In(time.FixedZone("offset", 3600)),
	}
	for _, value := range values {
		parsed, err := Parse(value)
		if err != nil || !parsed.Equal(expected) || parsed.Location() != time.UTC {
			t.Errorf("Parse(%T) = %v, %v; want %v in UTC", value, parsed, err, expected)
		}
	}
}

func TestEpochTextTimestampRoundTrip(t *testing.T) {
	fixtures := []struct {
		epoch int64
		text  string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402300799, "9999-12-31T23:59:59Z"},
	}
	for _, fixture := range fixtures {
		fromEpoch := time.Unix(fixture.epoch, 0).UTC()
		if got := fromEpoch.Format(time.RFC3339); got != fixture.text {
			t.Errorf("epoch %d formatted as %q; want %q", fixture.epoch, got, fixture.text)
		}
		parsed, err := Parse(fixture.text)
		if err != nil || parsed.Unix() != fixture.epoch || parsed.UTC().Format(time.RFC3339) != fixture.text {
			t.Errorf("text %q did not round-trip through the shared timestamp parser", fixture.text)
		}
	}
}

func TestParseRejectsInvalidTimestampValues(t *testing.T) {
	for _, value := range []any{"not a timestamp", 2040, nil} {
		if _, err := Parse(value); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("Parse(%T) error = %v; want ErrInvalidValue", value, err)
		}
	}
}
