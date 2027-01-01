package timestamp

import (
	"errors"
	"fmt"
	"time"
)

var ErrInvalidValue = errors.New("invalid timestamp value")

var layouts = []string{
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
}

func Parse(value any) (time.Time, error) {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC(), nil
	case string:
		for _, layout := range layouts {
			if parsed, err := time.Parse(layout, typed); err == nil {
				return parsed.UTC(), nil
			}
		}
	case []byte:
		return Parse(string(typed))
	default:
		return time.Time{}, fmt.Errorf("%w: unsupported value type %T", ErrInvalidValue, value)
	}
	return time.Time{}, ErrInvalidValue
}
