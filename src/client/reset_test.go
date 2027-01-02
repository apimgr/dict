package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientResetPolicyMatchesCurrentSpec(t *testing.T) {
	contents, err := os.ReadFile("../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	if !clientAppResetEnabled || !strings.Contains(string(contents), "## App reset\n\napp_reset: true") {
		t.Fatal("client reset policy does not match SPEC.md")
	}
	ai, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	if baseline := resetCutoffFromAIForClient(string(ai)); clientAppResetBaselineCutoff != baseline {
		t.Fatalf("client baseline cutoff %q does not match AI.md cutoff %q", clientAppResetBaselineCutoff, baseline)
	}
	if configured := resetCutoffFromSpecForClient(string(contents)); clientAppResetCutoff != configured {
		t.Fatalf("client reset cutoff %q does not match SPEC.md cutoff %q", clientAppResetCutoff, configured)
	}
	if floor := resetFloorFromSpecForClient(string(contents)); clientAppResetFloor != floor {
		t.Fatalf("client reset floor %q does not match SPEC.md floor %q", clientAppResetFloor, floor)
	}
	lines := strings.SplitN(string(ai), "\n", 2)
	if len(lines) != 2 || !strings.HasSuffix(lines[0], clientSpecVersion) {
		t.Fatalf("client spec version %q does not match AI.md title", clientSpecVersion)
	}
}

func TestCurrentClientSpecVersionUsesReachedResetCutoff(t *testing.T) {
	before := time.Date(2027, time.January, 2, 1, 32, 59, 0, time.UTC)
	if got := clientResetCutoffAt(before); got != clientAppResetBaselineCutoff {
		t.Fatalf("client active cutoff before reset cutoff = %q, want baseline %q", got, clientAppResetBaselineCutoff)
	}
	if got := currentClientSpecVersionAt(before); got != clientSpecVersion {
		t.Fatalf("client spec version before reset cutoff = %q, want title version %q", got, clientSpecVersion)
	}
	cutoffTime := time.Date(2027, time.January, 2, 1, 33, 0, 0, time.UTC)
	if got := clientResetCutoffAt(cutoffTime); got != clientAppResetCutoff {
		t.Fatalf("client active cutoff at reset time = %q, want %q", got, clientAppResetCutoff)
	}
	if got := currentClientSpecVersionAt(cutoffTime); got != clientSpecVersion {
		t.Fatalf("client spec version at reset cutoff = %q, want title version %q", got, clientSpecVersion)
	}
}

func TestClientStateIgnoresServerOwnedConfigFiles(t *testing.T) {
	directory := t.TempDir()
	for name, contents := range map[string]string{
		"server.yml":  "server:\n  port: 8080\n",
		"secrets.yml": "db:\n  password: keep\n",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.d", "20-web.yml"), []byte("web:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if exists, err := clientConfigStateExists(directory); err != nil || exists {
		t.Fatalf("server-only configuration is client state = %t, %v", exists, err)
	}
	if err := os.WriteFile(filepath.Join(directory, "work.yaml"), []byte("server:\n  url: https://dict.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if exists, err := clientConfigStateExists(directory); err != nil || !exists {
		t.Fatalf("client profile configuration state = %t, %v", exists, err)
	}
}

func TestClientAuditStateIgnoresSharedServerLogs(t *testing.T) {
	directory := t.TempDir()
	for name := range map[string]struct{}{"server.log": {}, "audit.log": {}} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("server log\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if exists, err := clientAuditLogExists(directory); err != nil || exists {
		t.Fatalf("server-only logs are client state = %t, %v", exists, err)
	}
	if err := os.WriteFile(filepath.Join(directory, "cli.log"), []byte("client audit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if exists, err := clientAuditLogExists(directory); err != nil || !exists {
		t.Fatalf("client audit log is client state = %t, %v", exists, err)
	}
}

func TestClientResetPreservesServerOwnedConfigAndClearsClientProfiles(t *testing.T) {
	directory := t.TempDir()
	paths := map[string]string{
		"server.yml":    "server:\n  port: 8080\n",
		"secrets.yml":   "db:\n  password: keep\n",
		"instance.lock": "",
		"cli.yml":       "server:\n  url: https://old.example.test\n",
		"work.yaml":     "server:\n  url: https://profile.example.test\n",
		"other.json":    "{}\n",
	}
	for name, contents := range paths {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	serverDropins := filepath.Join(directory, "server.d")
	if err := os.Mkdir(serverDropins, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(serverDropins, "20-web.yml"), []byte("web:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(directory, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := clearClientDirectory(directory, keepClientConfigEntry); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.yml", "secrets.yml", "instance.lock", "other.json", "server.d/20-web.yml", "ssl"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Errorf("server-owned entry %s was removed: %v", name, err)
		}
	}
	for _, name := range []string{"cli.yml", "work.yaml"} {
		if _, err := os.Lstat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Errorf("client profile %s was not removed: %v", name, err)
		}
	}
}

func resetCutoffFromAIForClient(contents string) string {
	const marker = "The **reset cutoff** is `"
	start := strings.Index(contents, marker)
	if start < 0 {
		return ""
	}
	value := contents[start+len(marker):]
	end := strings.IndexByte(value, '`')
	if end < 0 {
		return ""
	}
	return value[:end]
}

func resetCutoffFromSpecForClient(contents string) string {
	return resetPolicyValueFromSpecForClient(contents, "reset_cutoff:")
}

func resetFloorFromSpecForClient(contents string) string {
	return resetPolicyValueFromSpecForClient(contents, "reset_floor:")
}

func resetPolicyValueFromSpecForClient(contents, key string) string {
	inSection := false
	for _, rawLine := range strings.Split(contents, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "## ") {
			inSection = line == "## App reset"
			continue
		}
		if inSection && strings.HasPrefix(line, key) {
			return strings.TrimSpace(strings.TrimPrefix(line, key))
		}
	}
	return ""
}

func TestUnknownClientConfigKeysAreRemovedWithExactBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	original := "# retained comment\nserver:\n  url: https://dict.example.test\n  primary: https://old.example.test\nfuture:\n  value: ignored\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	removeUnknownClientConfigKeys(path, true)
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != original || strings.Contains(string(updated), "primary:") || strings.Contains(string(updated), "future:") || !strings.Contains(string(updated), "# retained comment") || !strings.Contains(string(updated), "url: https://dict.example.test") {
		t.Fatalf("updated config or backup does not match contract: updated=%q backup=%q", updated, backup)
	}
	info, err := os.Stat(path + ".bak")
	mode := os.FileMode(0)
	if info != nil {
		mode = info.Mode().Perm()
	}
	if err != nil || mode != 0600 {
		t.Fatalf("backup mode = %v, err = %v; want 0600", mode, err)
	}
}

func TestUnknownClientConfigKeysStayInReadOnlyProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	original := "server:\n  primary: https://old.example.test\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	removeUnknownClientConfigKeys(path, false)
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) != original {
		t.Fatalf("read-only profile changed: %q", updated)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("read-only backup stat error = %v; want not-exist", err)
	}
}
