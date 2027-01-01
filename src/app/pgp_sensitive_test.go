package app

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPreparePGPExportTargetRejectsExistingPath(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "key.asc")
	if err := os.WriteFile(target, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePGPExportTarget(target); err == nil {
		t.Fatal("expected existing export target to be rejected")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "preserve" {
		t.Fatalf("existing target changed: %q", contents)
	}
}

func TestPreparePGPExportTargetRejectsSymlinkParent(t *testing.T) {
	directory := t.TempDir()
	actual := filepath.Join(directory, "actual")
	if err := os.Mkdir(actual, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(actual, link); err != nil {
		t.Fatal(err)
	}
	if _, err := preparePGPExportTarget(filepath.Join(link, "key.asc")); err == nil {
		t.Fatal("expected symlink parent to be rejected")
	}
}

func TestPGPPrivateExportRateLimitIsPerOperator(t *testing.T) {
	directory := t.TempDir()
	first := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if err := appendPGPPrivateExportRecord(directory, pgpPrivateExportRecord{Username: "alice", Exported: first}); err != nil {
		t.Fatal(err)
	}
	if err := enforcePGPPrivateExportLimit(directory, "alice", first.Add(59*time.Minute)); err == nil {
		t.Fatal("expected recent export by same operator to be limited")
	}
	if err := enforcePGPPrivateExportLimit(directory, "bob", first.Add(time.Minute)); err != nil {
		t.Fatalf("different operator should not be rate limited: %v", err)
	}
	if err := enforcePGPPrivateExportLimit(directory, "alice", first.Add(time.Hour)); err != nil {
		t.Fatalf("export at the one-hour boundary should be allowed: %v", err)
	}
}

func TestSensitivePGPConfirmationRequiresExactText(t *testing.T) {
	var output bytes.Buffer
	if err := requirePGPText(bufio.NewReader(bytes.NewBufferString("delete pgp key\n")), &output, "en", "DELETE PGP KEY"); err == nil {
		t.Fatal("expected case-mismatched confirmation to be rejected")
	}
	if err := requirePGPText(bufio.NewReader(bytes.NewBufferString("DELETE PGP KEY\n")), &output, "en", "DELETE PGP KEY"); err != nil {
		t.Fatalf("exact confirmation should be accepted: %v", err)
	}
}
