//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsExcludedPath(t *testing.T) {
	root := filepath.Join("/var", "lib", "apimgr", "dict")
	backup := filepath.Join(root, "backup")
	for _, test := range []struct {
		name string
		path string
		want bool
	}{
		{name: "excluded directory", path: backup, want: true},
		{name: "excluded descendant", path: filepath.Join(backup, "archive.tar"), want: true},
		{name: "sibling remains included", path: filepath.Join(root, "db"), want: false},
		{name: "prefix sibling remains included", path: filepath.Join(root, "backup-old"), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isExcludedPath(test.path, []string{backup}); got != test.want {
				t.Fatalf("isExcludedPath(%q) = %t, want %t", test.path, got, test.want)
			}
		})
	}
}

func TestNestedPathExclusionResolvesRootSymlinks(t *testing.T) {
	temporary := t.TempDir()
	actualRoot := filepath.Join(temporary, "actual")
	if err := os.MkdirAll(filepath.Join(actualRoot, "backup"), 0700); err != nil {
		t.Fatal(err)
	}
	rootAlias := filepath.Join(temporary, "data")
	if err := os.Symlink(actualRoot, rootAlias); err != nil {
		t.Fatal(err)
	}
	excluded, err := nestedPathExclusion(rootAlias, filepath.Join(rootAlias, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	if len(excluded) != 1 || excluded[0] != filepath.Join(actualRoot, "backup") {
		t.Fatalf("nested path exclusion = %#v", excluded)
	}
	if !isExcludedPath(filepath.Join(actualRoot, "backup", "archive.tar"), excluded) {
		t.Fatal("backup descendant was not excluded")
	}
}

func TestNestedPathExclusionIgnoresExternalBackup(t *testing.T) {
	temporary := t.TempDir()
	root := filepath.Join(temporary, "data")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	excluded, err := nestedPathExclusion(root, filepath.Join(temporary, "backup"))
	if err != nil {
		t.Fatal(err)
	}
	if len(excluded) != 0 {
		t.Fatalf("external backup exclusion = %#v, want none", excluded)
	}
}
