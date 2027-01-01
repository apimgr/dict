package main

import "testing"

func TestBuildMetadataDefaultsMatchSpecification(t *testing.T) {
	if CommitID != "N/A" {
		t.Fatalf("default commit id = %q, want N/A", CommitID)
	}
	if BuildEpoch != "0" || BuildDate != "N/A" {
		t.Fatalf("default build epoch/date = %q/%q, want 0/N/A", BuildEpoch, BuildDate)
	}
}

func TestBuildDateUsesRFC3339UTCFromEpoch(t *testing.T) {
	if got := buildDateFromEpoch("1765112713"); got != "2025-12-07T13:05:13Z" {
		t.Fatalf("build date = %q", got)
	}
	for _, value := range []string{"", "0", "invalid", "-1"} {
		if got := buildDateFromEpoch(value); got != "N/A" {
			t.Errorf("build date for %q = %q, want N/A", value, got)
		}
	}
}
