package tor

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestVanitySearchWritesVerifiableCandidate(t *testing.T) {
	dataDir := t.TempDir()
	runtime := NewRuntime(Config{DataDir: dataDir})
	status, err := runtime.StartVanity("a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "running" || status.Prefix != "a" || status.Workers != 1 {
		t.Fatalf("start status = %+v", status)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status = runtime.VanityStatus()
		if status.State == "found" && len(status.Candidates) == 1 {
			candidate := status.Candidates[0]
			if _, err := loadKeySet(filepath.Join(dataDir, "tor", "vanity", candidate)); err != nil {
				t.Fatalf("candidate is not a valid Tor key set: %v", err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("vanity search did not store a candidate")
}

func TestVanitySearchRejectsInvalidParametersAndCancels(t *testing.T) {
	runtime := NewRuntime(Config{DataDir: t.TempDir()})
	if _, err := runtime.StartVanity("ABC", 1); err == nil {
		t.Fatal("uppercase prefix was accepted")
	}
	if _, err := runtime.StartVanity("abcdefg", 1); err == nil {
		t.Fatal("seven-character prefix was accepted")
	}
	status, err := runtime.StartVanity("zzzzzz", 1)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "running" {
		t.Fatalf("start status = %+v", status)
	}
	stopped, candidates := runtime.StopVanity()
	if !stopped || len(candidates) != 0 {
		t.Fatalf("stop result = stopped %t candidates %v", stopped, candidates)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := runtime.ApplyVanity(ctx, "", false); err == nil {
		t.Fatal("apply without confirmation was accepted")
	}
}
