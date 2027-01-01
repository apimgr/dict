package app

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/config"
)

func runModeMaintenance(command string, manager *config.Manager, settings config.Values, language string, output io.Writer) error {
	parts := strings.Fields(command)
	if len(parts) != 2 || parts[0] != "mode" {
		return usageError{message: "usage: --maintenance mode {production|development|debug}"}
	}
	mode := parts[1]
	switch mode {
	case "production", "development", "debug":
	default:
		return usageError{message: "usage: --maintenance mode {production|development|debug}"}
	}
	if manager == nil {
		return errors.New("configuration manager is unavailable")
	}
	if processIsRoot() && mode != "production" {
		if _, err := fmt.Fprintln(output, i18n.Text(language, "cli.server.mode_root_warning")); err != nil {
			return err
		}
	}
	if settings.String("server.mode", "production") != mode {
		if err := manager.Set("server.mode", mode); err != nil {
			return fmt.Errorf("write configured server mode: %w", err)
		}
	}
	message := strings.NewReplacer("{mode}", mode).Replace(i18n.Text(language, "cli.server.mode_changed"))
	_, err := fmt.Fprintln(output, message)
	return err
}
