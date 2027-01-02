package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/config"
)

type Schedule struct {
	interval time.Duration
	minute   field
	hour     field
	day      field
	month    field
	weekday  field
	dayAny   bool
	weekAny  bool
}

type field struct {
	min  int
	max  int
	bits uint64
}

func ParseSchedule(expression string) (Schedule, error) {
	expression = strings.TrimSpace(expression)
	switch strings.ToLower(expression) {
	case "@hourly":
		expression = "0 * * * *"
	case "@daily", "@midnight":
		expression = "0 0 * * *"
	case "@weekly":
		expression = "0 0 * * 0"
	case "@monthly":
		expression = "0 0 1 * *"
	default:
		if strings.HasPrefix(strings.ToLower(expression), "@every ") {
			intervalText := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(expression), "@every "))
			if !(strings.HasSuffix(intervalText, "s") || strings.HasSuffix(intervalText, "m") || strings.HasSuffix(intervalText, "h")) {
				return Schedule{}, fmt.Errorf("@every interval must use seconds, minutes, or hours: %q", expression)
			}
			interval, err := config.ParseDuration(intervalText, "")
			if err != nil || interval < 10*time.Second {
				return Schedule{}, fmt.Errorf("@every interval must be at least 10s: %q", expression)
			}
			return Schedule{interval: interval}, nil
		}
	}
	parts := strings.Fields(expression)
	if len(parts) != 5 {
		return Schedule{}, fmt.Errorf("schedule must have five cron fields or a supported descriptor")
	}
	mins := []struct {
		text string
		min  int
		max  int
	}{{parts[0], 0, 59}, {parts[1], 0, 23}, {parts[2], 1, 31}, {parts[3], 1, 12}, {parts[4], 0, 7}}
	fields := make([]field, len(mins))
	for i, value := range mins {
		parsed, err := parseField(value.text, value.min, value.max)
		if err != nil {
			return Schedule{}, fmt.Errorf("cron field %d: %w", i+1, err)
		}
		fields[i] = parsed
	}
	if fields[4].bits&(1<<7) != 0 {
		fields[4].bits |= 1
		fields[4].bits &^= 1 << 7
	}
	return Schedule{minute: fields[0], hour: fields[1], day: fields[2], month: fields[3], weekday: fields[4], dayAny: parts[2] == "*", weekAny: parts[4] == "*"}, nil
}

func (s Schedule) Next(after time.Time, location *time.Location) time.Time {
	if location == nil {
		location = time.UTC
	}
	if s.interval > 0 {
		return after.Add(s.interval)
	}
	candidate := after.In(location).Truncate(time.Minute).Add(time.Minute)
	repeatedStart, repeatedEnd, hasRepeatedHour := repeatedWallInterval(candidate, location)
	previous := candidate.Add(-time.Minute)
	if wallMinute(candidate).Sub(wallMinute(previous)) > time.Minute && matchesSkippedWallMinute(s, previous, candidate) {
		return candidate
	}
	limit := candidate.AddDate(5, 0, 0)
	for candidate.Before(limit) {
		wall := wallMinute(candidate)
		if hasRepeatedHour && !wall.Before(repeatedStart) && wall.Before(repeatedEnd) {
			candidate = candidate.Add(time.Minute)
			continue
		}
		if s.matches(candidate) {
			return candidate
		}
		previous := candidate
		candidate = candidate.Add(time.Minute)
		_, previousOffset := previous.Zone()
		_, currentOffset := candidate.Zone()
		if currentOffset > previousOffset {
			if matchesSkippedWallMinute(s, previous, candidate) {
				return candidate
			}
		}
		if previousOffset > currentOffset {
			repeatedStart = wallMinute(candidate)
			repeatedEnd = repeatedStart.Add(time.Duration(previousOffset-currentOffset) * time.Second)
			hasRepeatedHour = true
		}
	}
	return time.Time{}
}

func matchesSkippedWallMinute(schedule Schedule, previous, current time.Time) bool {
	missingStart := wallMinute(previous).Add(time.Minute)
	missingEnd := wallMinute(current)
	for missing := missingStart; missing.Before(missingEnd); missing = missing.Add(time.Minute) {
		if schedule.matches(missing) {
			return true
		}
	}
	return false
}

func wallMinute(value time.Time) time.Time {
	return time.Date(value.Year(), value.Month(), value.Day(), value.Hour(), value.Minute(), 0, 0, time.UTC)
}

func repeatedWallInterval(after time.Time, location *time.Location) (time.Time, time.Time, bool) {
	current := after.In(location)
	_, currentOffset := current.Zone()
	for minutes := 0; minutes < 4*60; minutes++ {
		previous := current.Add(-time.Minute)
		_, previousOffset := previous.Zone()
		if previousOffset > currentOffset {
			start := wallMinute(current)
			end := start.Add(time.Duration(previousOffset-currentOffset) * time.Second)
			wall := wallMinute(after.In(location))
			if !wall.Before(start) && wall.Before(end) {
				return start, end, true
			}
			return time.Time{}, time.Time{}, false
		}
		current = previous
		currentOffset = previousOffset
	}
	return time.Time{}, time.Time{}, false
}

func (s Schedule) matches(value time.Time) bool {
	dayMatch := s.day.has(value.Day())
	weekMatch := s.weekday.has(int(value.Weekday()))
	calendarMatch := dayMatch && weekMatch
	if !s.dayAny && !s.weekAny {
		calendarMatch = dayMatch || weekMatch
	} else if !s.dayAny {
		calendarMatch = dayMatch
	} else if !s.weekAny {
		calendarMatch = weekMatch
	}
	return s.minute.has(value.Minute()) && s.hour.has(value.Hour()) && s.month.has(int(value.Month())) && calendarMatch
}

func (f field) has(value int) bool {
	return value >= f.min && value <= f.max && f.bits&(uint64(1)<<value) != 0
}

func parseField(text string, minimum, maximum int) (field, error) {
	result := field{min: minimum, max: maximum}
	for _, item := range strings.Split(text, ",") {
		base, stepText, stepped := strings.Cut(item, "/")
		step := 1
		if stepped {
			parsed, err := strconv.Atoi(stepText)
			if err != nil || parsed < 1 {
				return field{}, fmt.Errorf("invalid step %q", stepText)
			}
			step = parsed
		}
		start, end := minimum, maximum
		if base != "*" {
			left, right, rangeValue := strings.Cut(base, "-")
			parsed, err := strconv.Atoi(left)
			if err != nil {
				return field{}, fmt.Errorf("invalid value %q", left)
			}
			start, end = parsed, parsed
			if rangeValue {
				end, err = strconv.Atoi(right)
				if err != nil {
					return field{}, fmt.Errorf("invalid range end %q", right)
				}
			}
		}
		if start < minimum || end > maximum || start > end || (stepped && base != "*" && !strings.Contains(base, "-")) {
			return field{}, fmt.Errorf("value %q outside %d..%d or invalid stepped value", item, minimum, maximum)
		}
		for value := start; value <= end; value += step {
			result.bits |= uint64(1) << value
		}
	}
	if result.bits == 0 {
		return field{}, fmt.Errorf("field selects no values")
	}
	return result, nil
}
