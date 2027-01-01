package backup

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestCollectFilesUsesOnlySelectedPaths(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	for name, contents := range map[string]string{
		"server.yml":                          "server: {}\n",
		"secrets.yml":                         "server: {}\n",
		".service-account-created":            "marker\n",
		"server.d/branding.yml":               "branding: {}\n",
		"template/mail/custom.txt":            "custom\n",
		"security/pgp.pub.asc":                "public\n",
		"security/pgp.priv.asc.enc":           "private\n",
		"security/keyservers.state":           "[]\n",
		"ssl/server.crt":                      "certificate\n",
		"not-selected/should-not-be-included": "private\n",
	} {
		path := filepath.Join(configDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, contents := range map[string]string{
		"assets/logo.png":  "logo",
		"reports/data.txt": "data",
		"db/server.db":     "database",
	} {
		path := filepath.Join(dataDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}

	files, err := CollectFiles(configDir, dataDir, false, false)
	if err != nil {
		t.Fatalf("CollectFiles() error = %v", err)
	}
	got := make([]string, 0, len(files))
	for _, file := range files {
		got = append(got, file.Path)
	}
	sort.Strings(got)
	want := []string{
		"data/assets/logo.png", "security/keyservers.state", "security/pgp.priv.asc.enc", "security/pgp.pub.asc",
		"secrets.yml", "server.d/branding.yml", "server.yml", "template/mail/custom.txt",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collected paths = %v, want %v", got, want)
	}

	files, err = CollectFiles(configDir, dataDir, true, true)
	if err != nil {
		t.Fatalf("CollectFiles(includeData, includeSSL) error = %v", err)
	}
	got = got[:0]
	for _, file := range files {
		got = append(got, file.Path)
	}
	sort.Strings(got)
	if !contains(got, "ssl/server.crt") || !contains(got, "data/reports/data.txt") || contains(got, "data/db/server.db") {
		t.Fatalf("optional selected paths = %v", got)
	}
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
