package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWritePendingServerUpdateCreatesPrivateAtomicRecord(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "dict.update-pending.json")
	want := pendingServerUpdate{
		PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4",
		InstallPath: filepath.Join(directory, "dict"), Attempt: "1.2.4",
	}
	if err := writePendingServerUpdate(path, want); err != nil {
		t.Fatalf("write pending update: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("pending record mode = %v, want regular mode 0600", info.Mode())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got pendingServerUpdate
	if err := json.Unmarshal(contents, &got); err != nil {
		t.Fatalf("decode pending update: %v", err)
	}
	if got != want {
		t.Fatalf("pending record = %+v, want %+v", got, want)
	}
	if got, err := readPendingServerUpdate(path, currentStagedUpdateOwner()); err != nil || got != want {
		t.Fatalf("secure pending record read = %+v, %v; want %+v", got, err, want)
	}
	_, ownerReadErr := readPendingServerUpdate(path, "invalid-owner")
	if runtime.GOOS == "windows" && ownerReadErr != nil {
		t.Fatalf("Windows pending record read should depend on read access, not caller ownership: %v", ownerReadErr)
	}
	if runtime.GOOS != "windows" && ownerReadErr == nil {
		t.Fatal("Unix pending record reader accepted an invalid owner")
	}
	if err := writePendingServerUpdate(path, want); err == nil {
		t.Fatal("overwrote an existing pending update record")
	}
}

func TestDecodePendingServerUpdateRejectsUnknownAndTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dict.update-pending.json")
	valid := `{"previous_version":"1.2.3","attempted_version":"1.2.4","install_path":"/opt/dict"}`
	for _, test := range []struct {
		name    string
		content string
	}{
		{name: "unknown field", content: `{"previous_version":"1.2.3","attempted_version":"1.2.4","install_path":"/opt/dict","extra":true}`},
		{name: "trailing json", content: valid + ` {}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodePendingServerUpdate(path, []byte(test.content)); err == nil {
				t.Fatal("accepted invalid pending update JSON")
			}
		})
	}
}

func TestHasPendingServerUpdateBlocksWhenRecordExists(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "dict")
	if err := os.WriteFile(executable, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if pending, err := hasPendingServerUpdate(executable); err != nil || pending {
		t.Fatalf("no-record pending state = %t, %v; want false", pending, err)
	}
	record := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: executable}
	if err := writePendingServerUpdate(executable+".update-pending.json", record); err != nil {
		t.Fatal(err)
	}
	if pending, err := hasPendingServerUpdate(executable); err != nil || !pending {
		t.Fatalf("record pending state = %t, %v; want true", pending, err)
	}
}

func TestUpdateAttemptMatchesOnlyTheRunningRelease(t *testing.T) {
	for _, test := range []struct {
		attempt string
		version string
		want    bool
	}{
		{attempt: "1.2.4", version: "1.2.4", want: true},
		{attempt: "1.2.3", version: "1.2.4"},
		{attempt: "invalid", version: "invalid"},
		{version: "1.2.4"},
	} {
		if got := matchingServerUpdateAttempt(test.attempt, test.version); got != test.want {
			t.Fatalf("matchingServerUpdateAttempt(%q, %q) = %t, want %t", test.attempt, test.version, got, test.want)
		}
	}
}

func TestWriteServerUpdateReadyMarkerIsExclusiveAndPrivate(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeServerUpdateReadyMarker(dataDirectory, "1.2.4"); err != nil {
		t.Fatalf("write ready marker: %v", err)
	}
	markerPath := filepath.Join(updateDirectory, "1.2.4.ready")
	info, err := os.Lstat(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("ready marker mode = %v, want regular mode 0600", info.Mode())
	}
	if content, err := os.ReadFile(markerPath); err != nil || string(content) != "1.2.4\n" {
		t.Fatalf("ready marker content = %q, %v", content, err)
	}
	if err := writeServerUpdateReadyMarker(dataDirectory, "1.2.4"); err == nil {
		t.Fatal("overwrote an existing ready marker")
	}
}

func TestDecodeServerUpdateRollbackNoticeRequiresBoundedKnownDetails(t *testing.T) {
	valid := `{"previous_version":"1.2.3","attempted_version":"1.2.4","failure_stage":"readiness","reason":"updated server did not become ready"}`
	if _, err := decodeServerUpdateRollbackNotice("1.2.4.rolled_back", []byte(valid)); err != nil {
		t.Fatalf("decode valid rollback notice: %v", err)
	}
	invalid := []struct {
		name    string
		content string
	}{
		{name: "mismatched version", content: `{"previous_version":"1.2.3","attempted_version":"1.2.5","failure_stage":"readiness","reason":"updated server did not become ready"}`},
		{name: "unknown stage", content: `{"previous_version":"1.2.3","attempted_version":"1.2.4","failure_stage":"path","reason":"updated server did not become ready"}`},
		{name: "unknown field", content: `{"previous_version":"1.2.3","attempted_version":"1.2.4","failure_stage":"readiness","reason":"updated server did not become ready","path":"/opt/dict"}`},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, err := decodeServerUpdateRollbackNotice("1.2.4.rolled_back", []byte(test.content)); err == nil {
				t.Fatal("accepted invalid rollback notice")
			}
		})
	}
}

func TestConsumeServerUpdateAttemptMarkerIsOneShot(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(updateDirectory, "1.2.4.attempt")
	if err := writeExclusiveUpdateFile(markerPath, []byte("1.2.4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	consumed, err := consumeServerUpdateAttemptMarker(dataDirectory, "1.2.4")
	if err != nil || !consumed {
		t.Fatalf("consume attempt marker = %t, %v; want true, nil", consumed, err)
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("original attempt marker remains: %v", err)
	}
	consumedPath := markerPath + ".consumed"
	if contents, err := os.ReadFile(consumedPath); err != nil || string(contents) != "1.2.4\n" {
		t.Fatalf("consumed marker contents = %q, %v", contents, err)
	}
	consumed, err = consumeServerUpdateAttemptMarker(dataDirectory, "1.2.4")
	if err != nil || consumed {
		t.Fatalf("replayed attempt marker = %t, %v; want false, nil", consumed, err)
	}
}

func TestClearStagedServerReleaseRemovesOnlyUpdaterFiles(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dict.new", "dict.new.sha256", "dict.new.version", "1.2.4.ready"} {
		if err := writeExclusiveUpdateFile(filepath.Join(updateDirectory, name), []byte("staged\n"), 0600); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	if err := clearStagedServerRelease(dataDirectory); err != nil {
		t.Fatalf("clear staged update: %v", err)
	}
	for _, name := range []string{"dict.new", "dict.new.sha256", "dict.new.version"} {
		if _, err := os.Lstat(filepath.Join(updateDirectory, name)); !os.IsNotExist(err) {
			t.Errorf("staged file %s remains: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(updateDirectory, "1.2.4.ready")); err != nil {
		t.Errorf("readiness marker was removed with staged payload: %v", err)
	}
}

func TestFinalizePendingServerUpdateRequiresReadyMarkerAndCleansState(t *testing.T) {
	directory := t.TempDir()
	updateDirectory := filepath.Join(directory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(directory, "dict")
	if err := os.WriteFile(currentPath, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	previousPath := currentPath + ".previous"
	if err := os.WriteFile(previousPath, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	record := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: currentPath, Attempt: "1.2.4"}
	if err := writePendingServerUpdate(currentPath+".update-pending.json", record); err != nil {
		t.Fatal(err)
	}
	if err := finalizePendingServerUpdate(currentPath, directory, record); err == nil {
		t.Fatal("finalized an update before readiness")
	}
	if _, err := os.Stat(previousPath); err != nil {
		t.Fatalf("previous binary was removed before readiness: %v", err)
	}
	if err := writeServerUpdateReadyMarker(directory, "1.2.4"); err != nil {
		t.Fatal(err)
	}
	if err := finalizePendingServerUpdate(currentPath, directory, record); err != nil {
		t.Fatalf("finalize ready update: %v", err)
	}
	for _, path := range []string{previousPath, currentPath + ".update-pending.json", filepath.Join(updateDirectory, "1.2.4.ready")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("update state remains at %s: %v", path, err)
		}
	}
}

func TestWritePendingServerUpdateRejectsInvalidRecord(t *testing.T) {
	directory := t.TempDir()
	valid := pendingServerUpdate{
		PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4",
		InstallPath: filepath.Join(directory, "dict"),
	}
	cases := []struct {
		name   string
		path   string
		record pendingServerUpdate
	}{
		{name: "relative record path", path: "pending.json", record: valid},
		{name: "relative install path", path: filepath.Join(directory, "pending.json"), record: pendingServerUpdate{PreviousVersion: valid.PreviousVersion, AttemptedVersion: valid.AttemptedVersion, InstallPath: "dict"}},
		{name: "mismatched attempt", path: filepath.Join(directory, "pending.json"), record: pendingServerUpdate{PreviousVersion: valid.PreviousVersion, AttemptedVersion: valid.AttemptedVersion, InstallPath: valid.InstallPath, Attempt: "1.2.5"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := writePendingServerUpdate(test.path, test.record); err == nil {
				t.Fatal("accepted invalid pending update record")
			}
		})
	}
}
