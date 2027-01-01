package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestApplyRetentionKeepsExclusiveNewestCategories(t *testing.T) {
	directory := t.TempDir()
	names := []string{
		"dict_backup_2025-01-01.tar.gz",
		"dict_backup_2025-01-05.tar.gz",
		"dict_backup_2025-01-12.tar.gz",
		"dict_backup_2025-01-19.tar.gz",
		"dict_backup_2025-01-26.tar.gz",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := ApplyRetention(directory, "dict", RetentionPolicy{
		MaxBackups: 1, KeepWeekly: 1, KeepMonthly: 1, KeepYearly: 1,
	})
	if err != nil {
		t.Fatalf("ApplyRetention() error = %v", err)
	}
	sort.Strings(deleted)
	want := []string{"dict_backup_2025-01-05.tar.gz", "dict_backup_2025-01-12.tar.gz", "dict_backup_2025-01-19.tar.gz"}
	if !reflect.DeepEqual(deleted, want) {
		t.Fatalf("deleted = %v, want %v", deleted, want)
	}
	if _, err := os.Stat(filepath.Join(directory, "dict_backup_2025-01-01.tar.gz")); err != nil {
		t.Fatalf("yearly archive was deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "dict_backup_2025-01-26.tar.gz")); err != nil {
		t.Fatalf("newest daily archive was deleted: %v", err)
	}
}

func TestApplyRetentionProtectsRollingIncrementalBase(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(source, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(directory, "dict_backup_2025-01-01.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: base, Files: []File{{Source: source, Path: "data"}}}); err != nil {
		t.Fatal(err)
	}
	intermediate := filepath.Join(directory, "dict_backup_2025-01-02.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: intermediate, Files: []File{{Source: source, Path: "data"}}, CreatedAt: time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	newest := filepath.Join(directory, "dict_backup_2025-01-03.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: newest, Files: []File{{Source: source, Path: "data"}}, CreatedAt: time.Date(2025, 1, 3, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("incremental"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateIncremental(context.Background(), Options{
		Destination: filepath.Join(directory, "dict-daily.tar.gz"),
		Files:       []File{{Source: source, Path: "data"}},
	}, base, ""); err != nil {
		t.Fatal(err)
	}
	deleted, err := ApplyRetention(directory, "dict", RetentionPolicy{MaxBackups: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != filepath.Base(intermediate) {
		t.Fatalf("deleted = %v", deleted)
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatalf("incremental base was pruned: %v", err)
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatalf("newest full was pruned: %v", err)
	}
}

func TestApplyRetentionReportsProtectedSizeOverage(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(source, []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(directory, "dict_backup_2025-01-01.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: base, Files: []File{{Source: source, Path: "data"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateIncremental(context.Background(), Options{
		Destination: filepath.Join(directory, "dict-daily.tar.gz"),
		Files:       []File{{Source: source, Path: "data"}},
	}, base, ""); err != nil {
		t.Fatal(err)
	}
	_, err := ApplyRetention(directory, "dict", RetentionPolicy{MaxBackups: 1, MaxTotalSize: 1})
	if !errors.Is(err, ErrProtectedRestoreSetExceedsSize) {
		t.Fatalf("retention size error = %v", err)
	}
}
