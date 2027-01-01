package app

import (
	"context"
	"errors"
	"fmt"
	"regexp"
)

type migrationVersionStore interface {
	SpecVersion(context.Context) (string, error)
	RecordSpecVersion(context.Context, string) error
}

type migrationStep struct {
	version string
	apply   func(context.Context) error
}

var migrationSteps = []migrationStep{}

func runMigrations(ctx context.Context, store migrationVersionStore) error {
	if len(migrationSteps) == 0 {
		return nil
	}
	if store == nil {
		return errors.New("database is unavailable")
	}
	version, err := store.SpecVersion(ctx)
	if err != nil {
		return err
	}
	return runMigrationSteps(ctx, store, version, migrationSteps)
}

func runMigrationSteps(ctx context.Context, store migrationVersionStore, version string, steps []migrationStep) error {
	if len(steps) == 0 {
		return nil
	}
	if store == nil {
		return errors.New("database is unavailable")
	}
	previous := ""
	for _, step := range steps {
		if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(step.version) || step.apply == nil {
			return fmt.Errorf("invalid migration step at version %q", step.version)
		}
		if previous != "" && step.version <= previous {
			return fmt.Errorf("migration steps are not strictly ordered at version %q", step.version)
		}
		previous = step.version
		if step.version <= version {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := step.apply(ctx); err != nil {
			return fmt.Errorf("apply migration %s: %w", step.version, err)
		}
		if err := store.RecordSpecVersion(ctx, step.version); err != nil {
			return fmt.Errorf("record migration %s: %w", step.version, err)
		}
		version = step.version
	}
	return nil
}
