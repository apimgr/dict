package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

var durationUnits = map[string]time.Duration{
	"s":     time.Second,
	"m":     time.Minute,
	"min":   time.Minute,
	"h":     time.Hour,
	"d":     24 * time.Hour,
	"w":     7 * 24 * time.Hour,
	"mo":    30 * 24 * time.Hour,
	"month": 30 * 24 * time.Hour,
	"y":     365 * 24 * time.Hour,
}

var sizeUnits = map[string]int64{
	"b":  1,
	"k":  1 << 10,
	"kb": 1 << 10,
	"m":  1 << 20,
	"mb": 1 << 20,
	"g":  1 << 30,
	"gb": 1 << 30,
	"t":  1 << 40,
	"tb": 1 << 40,
}

// Text returns a string or integer setting as text, or fallback for other values.
func (v Values) Text(path, fallback string) string {
	value, ok := v.value(path)
	if !ok {
		return fallback
	}
	text, ok := configValueText(value)
	if !ok {
		return fallback
	}
	return text
}

// Duration parses the configured duration at path with the key's bare unit.
func (v Values) Duration(path, bareUnit string) (time.Duration, error) {
	value, ok := v.value(path)
	if !ok {
		return 0, fmt.Errorf("duration setting %q is unavailable", path)
	}
	text, ok := configValueText(value)
	if !ok {
		return 0, fmt.Errorf("duration setting %q is not text or an integer", path)
	}
	return ParseDuration(text, bareUnit)
}

// Size parses the configured size at path with the key's bare unit.
func (v Values) Size(path, bareUnit string) (int64, error) {
	value, ok := v.value(path)
	if !ok {
		return 0, fmt.Errorf("size setting %q is unavailable", path)
	}
	text, ok := configValueText(value)
	if !ok {
		return 0, errors.New("size setting is not text or an integer")
	}
	return ParseSize(text, bareUnit)
}

// ParseDuration parses an AI.md duration value, using bareUnit for unitless values.
func ParseDuration(value, bareUnit string) (time.Duration, error) {
	amount, unit, err := splitWholeUnit(value, bareUnit, durationUnits)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", value, err)
	}
	factor := durationUnits[unit]
	if amount > uint64(math.MaxInt64/int64(factor)) {
		return 0, fmt.Errorf("invalid duration %q: value overflows", value)
	}
	return time.Duration(amount * uint64(factor)), nil
}

// ParseSize parses an AI.md size value, using bareUnit for unitless values.
func ParseSize(value, bareUnit string) (int64, error) {
	amount, unit, err := splitWholeUnit(value, bareUnit, sizeUnits)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %w", value, err)
	}
	factor := sizeUnits[unit]
	if amount > uint64(math.MaxInt64/factor) {
		return 0, fmt.Errorf("invalid size %q: value overflows", value)
	}
	return int64(amount) * factor, nil
}

func splitWholeUnit[T ~int64](value, bareUnit string, units map[string]T) (uint64, string, error) {
	text := strings.ToLower(strings.TrimSpace(value))
	if text == "" {
		return 0, "", fmt.Errorf("value is empty")
	}
	unit := ""
	for candidate := range units {
		if strings.HasSuffix(text, candidate) && len(text) > len(candidate) {
			if len(candidate) > len(unit) {
				unit = candidate
			}
		}
	}
	if unit == "" {
		unit = strings.ToLower(strings.TrimSpace(bareUnit))
		if unit == "" {
			unit = "b"
		}
	} else {
		text = strings.TrimSpace(strings.TrimSuffix(text, unit))
	}
	if _, ok := units[unit]; !ok {
		return 0, "", fmt.Errorf("unsupported unit %q", unit)
	}
	amount, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("expected a whole number")
	}
	return amount, unit, nil
}
