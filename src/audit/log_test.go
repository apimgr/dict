package audit

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendWritesChainedJSONLinesAndVerifies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{
		Name: "scheduler.task_failed", Category: "scheduler", Severity: "error",
		Actor: Actor{Type: "system"}, Source: "scheduler", Result: "failure",
		Details: map[string]any{"task_name": "disk_check", "error": "disk unavailable"},
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := logger.Append(Event{
		Name: "scheduler.task_manual_run", Category: "scheduler", Severity: "info",
		Actor: Actor{Type: "system"}, Source: "cli", Result: "success",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.ID) != 26 || first.Prev != zeroHash || second.Prev != hashEntry(first) {
		t.Fatalf("audit chain entries = first %#v second %#v", first, second)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("Verify() after append: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("audit log mode = %o, want 600", info.Mode().Perm())
	}
	lines, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(lines)), "\n") {
		var entry Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil || entry.ID == "" {
			t.Fatalf("invalid audit JSON line %q: %v", line, err)
		}
	}
}

func TestAppendSanitizesOptionalRequestUserAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "never", Keep: "none", IncludeUserAgent: true})
	if err != nil {
		t.Fatal(err)
	}
	requestAgent := strings.Repeat("a", 255) + "é\nignored"
	requestEntry, err := logger.Append(Event{
		Name: "security.rate_limit_exceeded", Category: "security", Severity: "warn",
		Actor: Actor{Type: "anonymous", UserAgent: requestAgent}, Result: "failure",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := requestEntry.Actor.UserAgent; got != strings.Repeat("a", 255) {
		t.Fatalf("request user agent = %q, want 255-byte UTF-8-safe value", got)
	}
	systemEntry, err := logger.Append(Event{
		Name: "server.started", Category: "server", Severity: "info",
		Actor: Actor{Type: "system", UserAgent: "must be omitted"}, Result: "success",
	})
	if err != nil {
		t.Fatal(err)
	}
	if systemEntry.Actor.UserAgent != "" {
		t.Fatalf("system user agent = %q, want omitted", systemEntry.Actor.UserAgent)
	}

	withoutUserAgent, err := OpenWithOptions(filepath.Join(t.TempDir(), "audit.log"), Options{Rotate: "never", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := withoutUserAgent.Append(Event{
		Name: "security.rate_limit_exceeded", Category: "security", Severity: "warn",
		Actor: Actor{Type: "anonymous", UserAgent: "configured off"}, Result: "failure",
	})
	if err != nil {
		t.Fatal(err)
	}
	if entry.Actor.UserAgent != "" {
		t.Fatalf("disabled user agent = %q, want omitted", entry.Actor.UserAgent)
	}
}

func TestEntryCountIncludesActiveAuditEntries(t *testing.T) {
	logger, err := Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.started", "server.stopped"} {
		if _, err := logger.Append(Event{Name: name, Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	count, err := logger.EntryCount()
	if err != nil || count != 2 {
		t.Fatalf("EntryCount() = %d, %v; want 2", count, err)
	}
}

func TestVerifyDetectsEditedAuditEntryAndAppendContinuesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = logger.Append(Event{Name: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "server.started", "server.edited", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := logger.Verify(); err == nil {
		t.Fatal("Verify() accepted an edited audit entry")
	}
	details := map[string]any{"file": "audit.log", "line": 2}
	reportEntry, err := logger.Append(Event{
		Name: "security.audit_chain_broken", Category: "security", Severity: "critical",
		Actor: Actor{Type: "system"}, Result: "failure", Details: details,
	})
	if err != nil {
		t.Fatal(err)
	}
	reported, err := logger.HasEventDetails("security.audit_chain_broken", details)
	if err != nil || !reported {
		t.Fatalf("HasEventDetails() = %t, %v", reported, err)
	}
	third, err := logger.Append(Event{Name: "server.recovered", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if third.Prev != hashEntry(reportEntry) {
		t.Fatalf("append after tamper did not continue from current tail: third=%#v", third)
	}
}

func TestOpenRejectsReservedNamesAndSymlinkedAuditFiles(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"audit.log.anchor", "access.log"} {
		if _, err := Open(filepath.Join(directory, name)); err == nil {
			t.Errorf("Open(%q) accepted a reserved or invalid filename", name)
		}
	}
	target := filepath.Join(directory, "target.log")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "audit.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("Open() accepted a symlinked audit file")
	}
}

func TestDailyRotationKeepsChainAndDeletesWhenRetentionIsNone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	second, err := logger.Append(Event{Name: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Prev != hashEntry(first) {
		t.Fatalf("post-rotation previous hash = %q, want %q", second.Prev, hashEntry(first))
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("Verify() after rotation: %v", err)
	}
	archives, err := logger.archives()
	if err != nil || len(archives) != 0 {
		t.Fatalf("keep:none archives = %#v, %v", archives, err)
	}
	anchor, err := os.ReadFile(anchorPath(path))
	if err != nil || strings.TrimSpace(string(anchor)) != hashEntry(first) {
		t.Fatalf("rotation anchor = %q, %v", anchor, err)
	}
}

func TestRotateIfNeededRunsWithoutSyntheticAuditEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateIfNeeded(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	archives, err := logger.archives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("daily rotation archives = %#v, %v", archives, err)
	}
	second, err := logger.Append(Event{Name: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Prev != hashEntry(first) {
		t.Fatalf("post-rotation previous hash = %q, want %q", second.Prev, hashEntry(first))
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("Verify() after scheduled rotation: %v", err)
	}
}

func TestHasEventDetailsSearchesRetainedRotatedArchives(t *testing.T) {
	for _, compress := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "compressed"}[compress], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "forever", Compress: compress})
			if err != nil {
				t.Fatal(err)
			}
			details := map[string]any{"episode_id": "019b5c0a-1f80-7e5a-91c2-f7d5b15c2b90", "cause": "operator_restart"}
			if _, err := logger.Append(Event{
				Name: "server.maintenance_exited", Category: "server", Severity: "info",
				Actor: Actor{Type: "system"}, Result: "success", Details: details,
			}); err != nil {
				t.Fatal(err)
			}
			old := time.Now().UTC().Add(-48 * time.Hour)
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
			if _, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
				t.Fatal(err)
			}
			found, err := logger.HasEventDetails("server.maintenance_exited", details)
			if err != nil || !found {
				t.Fatalf("HasEventDetails() = %t, %v; want the retained archive event", found, err)
			}
		})
	}
}

func TestHasEventDetailsRejectsTamperedRetainedArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	details := map[string]any{"episode_id": "019b5c0a-1f80-7e5a-91c2-f7d5b15c2b90"}
	if _, err := logger.Append(Event{
		Name: "server.maintenance_exited", Category: "server", Severity: "info",
		Actor: Actor{Type: "system"}, Result: "success", Details: details,
	}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	archives, err := logger.archives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("retained archives = %#v, %v", archives, err)
	}
	contents, err := os.ReadFile(archives[0].path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), "server.maintenance_exited", "server.maintenance_broken", 1))
	if err := os.WriteFile(archives[0].path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if found, err := logger.HasEventDetails("server.maintenance_exited", details); err == nil || found {
		t.Fatalf("HasEventDetails() = %t, %v; want retained-chain integrity error", found, err)
	}
}

func TestSizeRotationCompressesRetainedArchiveAndContinuesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "1MB", Keep: "2", Compress: true})
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{
		Name: "test.large", Category: "test", Severity: "info", Actor: Actor{Type: "system"}, Result: "success",
		Details: map[string]any{"payload": strings.Repeat("x", 1024*1024)},
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := logger.Append(Event{Name: "test.next", Category: "test", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Prev != hashEntry(first) {
		t.Fatalf("post-size-rotation previous hash = %q, want %q", second.Prev, hashEntry(first))
	}
	archives, err := logger.archives()
	if err != nil || len(archives) != 1 || !strings.HasSuffix(archives[0].path, ".gz") {
		t.Fatalf("compressed archive = %#v, %v", archives, err)
	}
	compressed, err := os.Open(archives[0].path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.Close()
		t.Fatal(err)
	}
	archiveData, err := io.ReadAll(reader)
	_ = reader.Close()
	_ = compressed.Close()
	if err != nil || !strings.Contains(string(archiveData), `"event":"test.large"`) {
		t.Fatalf("compressed audit archive is invalid: %v", err)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("Verify() after size rotation: %v", err)
	}
}

func TestRotationRetentionKeepsOnlyConfiguredCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.started", "server.stopped", "server.recovered", "server.restarted"} {
		if _, err := logger.Append(Event{Name: name, Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	archives, err := logger.archives()
	if err != nil || len(archives) != 1 || archives[0].suffix != 2 {
		t.Fatalf("keep:1 archives = %#v, %v", archives, err)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("Verify() after retention pruning: %v", err)
	}
}

func TestRotationAgeRetentionDeletesExpiredArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := OpenWithOptions(path, Options{Rotate: "daily", Keep: "1d"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".2020-01-01", []byte("expired archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Name: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".2020-01-01"); !os.IsNotExist(err) {
		t.Fatalf("expired archive still exists: %v", err)
	}
}

func TestOpenRecoversRotationInterruptedBeforeNewActiveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{Name: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	archive := path + "." + time.Now().UTC().Format("2006-01-02")
	if err := os.Rename(path, archive); err != nil {
		t.Fatal(err)
	}
	recovered, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := recovered.Append(Event{Name: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Prev != hashEntry(first) {
		t.Fatalf("recovered previous hash = %q, want %q", second.Prev, hashEntry(first))
	}
	if err := recovered.Verify(); err != nil {
		t.Fatalf("Verify() after interrupted rotation: %v", err)
	}
}

func TestAuditRotationOptionsValidateAllSupportedForms(t *testing.T) {
	for _, option := range []Options{
		{Rotate: "daily", Keep: "none"},
		{Rotate: "weekly,50MB", Keep: "30d", Compress: true},
		{Rotate: "monthly,1GB", Keep: "12mo"},
		{Rotate: "2M", Keep: "6mo"},
		{Rotate: "yearly", Keep: "forever"},
		{Rotate: "never", Keep: "3"},
	} {
		if err := ValidateOptions(option); err != nil {
			t.Errorf("ValidateOptions(%+v): %v", option, err)
		}
	}
	for _, option := range []Options{
		{Rotate: "hourly", Keep: "none"},
		{Rotate: "50KiB", Keep: "none"},
		{Rotate: "daily", Keep: "forever-ish"},
	} {
		if err := ValidateOptions(option); err == nil {
			t.Errorf("ValidateOptions(%+v) accepted invalid settings", option)
		}
	}
}

func hashEntry(entry Entry) string {
	encoded, err := json.Marshal(entry)
	if err != nil {
		panic(err)
	}
	return hashLine(encoded)
}
