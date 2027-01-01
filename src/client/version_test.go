package main

import (
	"strings"
	"testing"
)

func TestClientBuildDateUsesRFC3339UTCFromEpoch(t *testing.T) {
	if got := buildDateFromEpoch("1765112713"); got != "2025-12-07T13:05:13Z" {
		t.Fatalf("build date = %q", got)
	}
	for _, value := range []string{"", "0", "invalid", "-1"} {
		if got := buildDateFromEpoch(value); got != "N/A" {
			t.Errorf("build date for %q = %q, want N/A", value, got)
		}
	}
}

func TestClientVersionOutputIncludesBuildMetadata(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	oldVersion, oldCommit, oldBuildDate := Version, CommitID, BuildDate
	Version, CommitID, BuildDate = "1.2.3", "a1b2c3d", "2026-12-28T13:05:13Z"
	t.Cleanup(func() { Version, CommitID, BuildDate = oldVersion, oldCommit, oldBuildDate })
	var output strings.Builder
	if _, err := output.WriteString(clientVersionOutput("dict-cli", "go1.25.0", "linux", "amd64")); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"dict-cli 1.2.3 (a1b2c3d)",
		"Built: December 28, 2026 at 08:05:13 EST",
		"Go: go1.25.0",
		"OS/Arch: linux/amd64",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("client version output %q does not contain %q", output.String(), expected)
		}
	}
}

func TestClientVersionOutputUsesRequestedLocale(t *testing.T) {
	t.Setenv("TZ", "UTC")
	oldBuildDate := BuildDate
	BuildDate = "2025-12-28T13:05:13Z"
	t.Cleanup(func() { BuildDate = oldBuildDate })
	output := clientVersionOutput("dict-cli", "go1.25.0", "linux", "amd64", "ar")
	for _, expected := range []string{
		"٢٨/١٢/٢٠٢٥ ١:٠٥:١٣ م UTC",
		"go1.25.0",
		"linux/amd64",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("Arabic version output %q does not contain %q", output, expected)
		}
	}
	if strings.Contains(output, "version.") {
		t.Fatalf("Arabic version output contains an unresolved translation key: %q", output)
	}
}
