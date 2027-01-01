package server

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

var serverProcessStart = time.Now()

type healthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type healthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type healthOverlay struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider,omitempty"`
}

type healthFeatures struct {
	GeoIP    string                 `json:"geoip"`
	Database *healthDatabaseFeature `json:"database,omitempty"`
	Tor      healthOverlay          `json:"tor"`
	I2P      healthOverlay          `json:"i2p"`
	Cache    healthCacheFeature     `json:"cache"`
}

type healthDatabaseFeature struct {
	Fallback bool `json:"fallback"`
}

type healthCacheFeature struct {
	Fallback bool `json:"fallback"`
}

func isRemotePrimaryDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "libsql", "turso", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

type healthCheck string

type healthStats struct {
	RequestsTotal     uint64 `json:"requests_total"`
	Requests24h       uint64 `json:"requests_24h"`
	ActiveConnections uint64 `json:"active_connections"`
}

type healthSelfHealing struct {
	Enabled     bool    `json:"enabled"`
	Exhausted   bool    `json:"exhausted"`
	Attempts    int     `json:"attempts"`
	LastAttempt *string `json:"last_attempt"`
	NextAttempt *string `json:"next_attempt"`
}

type healthMaintenance struct {
	Reason      string            `json:"reason"`
	Message     string            `json:"message"`
	Since       string            `json:"since"`
	SelfHealing healthSelfHealing `json:"self_healing"`
}

type healthResponse struct {
	Project         healthProject          `json:"project"`
	Status          string                 `json:"status"`
	PendingRestart  bool                   `json:"pending_restart,omitempty"`
	RestartReason   []string               `json:"restart_reason,omitempty"`
	DegradedReasons []string               `json:"degraded_reasons,omitempty"`
	Maintenance     *healthMaintenance     `json:"maintenance,omitempty"`
	Version         string                 `json:"version"`
	GoVersion       string                 `json:"go_version"`
	Build           healthBuild            `json:"build"`
	Uptime          string                 `json:"uptime"`
	UptimeDuration  time.Duration          `json:"-"`
	Mode            string                 `json:"mode"`
	DBType          string                 `json:"db_type"`
	DBLocality      string                 `json:"db_locality"`
	Timestamp       string                 `json:"timestamp" format:"date-time"`
	Features        healthFeatures         `json:"features"`
	Checks          map[string]healthCheck `json:"checks"`
	Stats           healthStats            `json:"stats"`
}

func disabledOverlay() healthOverlay {
	return healthOverlay{State: "disabled", Status: "disabled", Hostname: "", Provider: "none"}
}

func compactUptime(uptime time.Duration) string {
	if uptime < 0 {
		uptime = 0
	}
	seconds := int64(math.Floor(uptime.Seconds()))
	if seconds < 60 {
		return formatUnit(seconds, "s")
	}
	minutes := seconds / 60
	if minutes < 60 {
		return formatUnit(minutes, "m")
	}
	hours := minutes / 60
	minutes %= 60
	if hours < 24 {
		if minutes == 0 {
			return formatUnit(hours, "h")
		}
		return formatUnit(hours, "h") + " " + formatUnit(minutes, "m")
	}
	days := hours / 24
	hours %= 24
	result := formatUnit(days, "d")
	if hours > 0 {
		result += " " + formatUnit(hours, "h")
	}
	if minutes > 0 {
		result += " " + formatUnit(minutes, "m")
	}
	return result
}

func humanUptime(uptime time.Duration, language string) string {
	if uptime < 0 {
		uptime = 0
	}
	minutes := int64(uptime.Minutes())
	if minutes == 0 {
		return i18n.Pluralize(language, "plurals.duration.seconds", int(uptime.Seconds()), nil)
	}
	parts := make([]string, 0, 3)
	if days := minutes / (24 * 60); days > 0 {
		parts = append(parts, i18n.Pluralize(language, "plurals.duration.days", int(days), nil))
		minutes %= 24 * 60
	}
	if hours := minutes / 60; hours > 0 {
		parts = append(parts, i18n.Pluralize(language, "plurals.duration.hours", int(hours), nil))
		minutes %= 60
	}
	if minutes > 0 && len(parts) < 2 {
		parts = append(parts, i18n.Pluralize(language, "plurals.duration.minutes", int(minutes), nil))
	}
	return strings.Join(parts, " ")
}

func formatUnit(value int64, unit string) string {
	return fmt.Sprintf("%d%s", value, unit)
}
