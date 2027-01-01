package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func runSetupMaintenance(cfg config.ServerConfig, elevated bool) error {
	return runSetupMaintenanceWith(cfg, elevated, os.Stdin, os.Stdout, func() (bool, error) {
		settings, err := config.LoadReadOnly(cfg.Paths.Config, config.Defaults())
		if err != nil {
			return false, err
		}
		options := setupDatabaseOptions(settings, cfg.Paths.Data)
		return database.IsDatabaseEmptyForRestore(context.Background(), options)
	})
}

func runSetupMaintenanceWith(cfg config.ServerConfig, elevated bool, input io.Reader, output io.Writer, inspect func() (bool, error)) error {
	language := serverCLIHelpLanguage(cfg.Language)
	settings, err := config.LoadReadOnly(cfg.Paths.Config, config.Defaults())
	configExists := err == nil && serverConfigExists(cfg.Paths.Config)
	if err != nil && !elevated {
		return printSetupComplete(output, language)
	}
	empty := false
	inspectErr := error(nil)
	if inspect != nil {
		empty, inspectErr = inspect()
	}
	if elevated {
		if err := printSetupRecovery(output, language, inspectErr); err != nil {
			return err
		}
		if configExists {
			return nil
		}
		if inspectErr != nil {
			return nil
		}
		if !confirmSetupCreation(input, output, language) {
			return nil
		}
		port := settings.Int("server.port", config.Defaults().Int("server.port", 80))
		created, err := config.CreateServerConfigIfMissing(cfg.Paths.Config, port)
		if err != nil {
			return fmt.Errorf("create missing server configuration: %w", err)
		}
		if created {
			return writeSetupMessage(output, language, "cli.setup.created")
		}
		return nil
	}
	if inspectErr != nil || !empty {
		return printSetupComplete(output, language)
	}
	port := config.Defaults().Int("server.port", 80)
	if err == nil {
		port = settings.Int("server.port", port)
	}
	created, err := config.CreateServerConfigIfMissing(cfg.Paths.Config, port)
	if err != nil {
		return fmt.Errorf("create first-run server configuration: %w", err)
	}
	if created {
		return writeSetupMessage(output, language, "cli.setup.created")
	}
	return writeSetupMessage(output, language, "cli.setup.incomplete")
}

func setupDatabaseOptions(settings config.Values, dataDirectory string) database.DatabaseOptions {
	databaseDirectory := strings.TrimSpace(os.Getenv("DATABASE_DIR"))
	if databaseDirectory == "" {
		databaseDirectory = filepath.Join(dataDirectory, "db")
	}
	options := database.DatabaseOptions{
		Driver:    strings.TrimSpace(settings.String("db.driver", "sqlite")),
		URL:       settings.String("db.url", ""),
		Directory: databaseDirectory,
		Host:      settings.String("db.host", ""),
		Port:      settings.Int("db.port", 0),
		Name:      settings.String("db.name", "dict"),
		Username:  settings.String("db.user", "dict"),
		Password:  settings.String("db.password", ""),
		Token:     settings.String("db.token", ""),
		SSLMode:   settings.String("db.tls.mode", ""),
		SSLCA:     settings.String("db.tls.ca", ""),
		SSLCert:   settings.String("db.tls.cert", ""),
		SSLKey:    settings.String("db.tls.key", ""),
	}
	if value := strings.TrimSpace(os.Getenv("DATABASE_URL")); value != "" {
		options.URL = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_TYPE")); value != "" {
		options.Driver = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_HOST")); value != "" {
		options.Host = value
	}
	if options.URL == "" && options.Driver == "sqlite" && options.Host != "" && !filepath.IsAbs(options.Host) && !strings.HasPrefix(strings.ToLower(options.Host), "file:") {
		options.Driver = "unsupported"
	}
	if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil {
			options.Port = port
		}
	}
	if value := strings.TrimSpace(os.Getenv("DB_NAME")); value != "" {
		options.Name = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_USER")); value != "" {
		options.Username = value
	}
	if value := os.Getenv("DB_PASSWORD"); value != "" {
		options.Password = value
	}
	if value := os.Getenv("DB_TOKEN"); value != "" {
		options.Token = value
	}
	return options
}

func serverConfigExists(directory string) bool {
	info, err := os.Lstat(filepath.Join(directory, "server.yml"))
	return err == nil && (info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0)
}

func printSetupComplete(output io.Writer, language string) error {
	return writeSetupMessage(output, language, "cli.setup.complete")
}

func printSetupRecovery(output io.Writer, language string, inspectErr error) error {
	if err := writeSetupMessage(output, language, "cli.setup.recovery"); err != nil {
		return err
	}
	if inspectErr != nil {
		return writeSetupMessage(output, language, "cli.setup.database_unavailable")
	}
	return nil
}

func confirmSetupCreation(input io.Reader, output io.Writer, language string) bool {
	return confirmSetupCreationWith(input, output, language, terminalInputAvailable())
}

func confirmSetupCreationWith(input io.Reader, output io.Writer, language string, interactive bool) bool {
	if !interactive || input == nil {
		_ = writeSetupMessage(output, language, "cli.setup.confirmation_required")
		return false
	}
	if err := writeSetupMessage(output, language, "cli.setup.confirm"); err != nil {
		return false
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(answer), "yes")
}

func writeSetupMessage(output io.Writer, language, key string) error {
	_, err := fmt.Fprintln(output, i18n.Text(language, key))
	return err
}
