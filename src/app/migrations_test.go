package app

import (
	"context"
	"errors"
	"testing"
)

type migrationTestStore struct {
	version string
	writes  []string
}

func (s *migrationTestStore) SpecVersion(context.Context) (string, error) {
	return s.version, nil
}

func (s *migrationTestStore) RecordSpecVersion(_ context.Context, version string) error {
	s.version = version
	s.writes = append(s.writes, version)
	return nil
}

func TestShippedMigrationListIsEmptyAndRunnerDoesNothing(t *testing.T) {
	if len(migrationSteps) != 0 {
		t.Fatalf("shipped migration list has %d steps, want none", len(migrationSteps))
	}
	if err := runMigrations(context.Background(), nil); err != nil {
		t.Fatalf("empty migration runner returned an error: %v", err)
	}
}

func TestMigrationRunnerFixtureStepRecordsOnlyAfterSuccess(t *testing.T) {
	store := &migrationTestStore{version: "202701010029"}
	applied := 0
	steps := []migrationStep{{
		version: "202701010030",
		apply: func(context.Context) error {
			applied++
			return nil
		},
	}}
	if err := runMigrationSteps(context.Background(), store, store.version, steps); err != nil {
		t.Fatal(err)
	}
	if applied != 1 || store.version != steps[0].version || len(store.writes) != 1 {
		t.Fatalf("fixture state: applied=%d version=%q writes=%v", applied, store.version, store.writes)
	}
	if err := runMigrationSteps(context.Background(), store, store.version, steps); err != nil {
		t.Fatal(err)
	}
	if applied != 1 || len(store.writes) != 1 {
		t.Fatalf("completed fixture step repeated: applied=%d writes=%v", applied, store.writes)
	}
}

func TestMigrationRunnerFixtureFailureDoesNotRecordVersion(t *testing.T) {
	store := &migrationTestStore{version: "202701010029"}
	wantErr := errors.New("fixture failed")
	steps := []migrationStep{{
		version: "202701010030",
		apply: func(context.Context) error {
			return wantErr
		},
	}}
	if err := runMigrationSteps(context.Background(), store, store.version, steps); !errors.Is(err, wantErr) {
		t.Fatalf("fixture failure = %v, want %v", err, wantErr)
	}
	if store.version != "202701010029" || len(store.writes) != 0 {
		t.Fatalf("failed fixture advanced the version: version=%q writes=%v", store.version, store.writes)
	}
}
