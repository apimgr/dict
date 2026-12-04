// Package mode resolves the server's production, development, and debug modes.
package mode

import (
	"fmt"
	"strings"

	"github.com/apimgr/dict/src/config"
)

// Name identifies one supported operational mode.
type Name string

const (
	Production  Name = "production"
	Development Name = "development"
	Debug       Name = "debug"
)

// Settings is the resolved mode and diagnostics setting for one run.
type Settings struct {
	Mode  Name
	Debug bool
}

// Resolve applies CLI, environment, config, then default mode precedence.
func Resolve(flagValue, envValue, configValue string, debugFlag *bool, debugEnv string, debugEnvSet bool) (Settings, error) {
	value := flagValue
	if value == "" {
		value = envValue
	}
	if value == "" {
		value = configValue
	}
	if value == "" {
		value = string(Production)
	}
	name, err := Parse(value)
	if err != nil {
		return Settings{}, err
	}
	debug := name == Debug
	if debugEnvSet && debugEnv != "" {
		debug = config.ParseBoolOrDefault("DEBUG", debugEnv, debug)
	}
	if debugFlag != nil {
		debug = *debugFlag
	}
	return Settings{Mode: name, Debug: debug}, nil
}

// Parse accepts the documented mode shortcuts and returns the canonical name.
func Parse(value string) (Name, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "production", "prod":
		return Production, nil
	case "development", "devel", "dev":
		return Development, nil
	case "debug":
		return Debug, nil
	default:
		return "", fmt.Errorf("unsupported mode %q; use production, development, or debug", value)
	}
}
