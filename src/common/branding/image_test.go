package branding

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveDataURIValidatesTypeAndSize(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\nfixture")
	image, err := Resolve(context.Background(), "data:image/png;base64,"+base64.StdEncoding.EncodeToString(png), "")
	if err != nil || image.MediaType != "image/png" || string(image.Data) != string(png) {
		t.Fatalf("Resolve(valid PNG) = (%q, %d bytes, %v)", image.MediaType, len(image.Data), err)
	}

	for _, source := range []string{
		"data:image/gif;base64," + base64.StdEncoding.EncodeToString([]byte("GIF89a")),
		"data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(png),
		"data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, MaxImageSize+1)),
	} {
		if _, err := Resolve(context.Background(), source, ""); err == nil {
			t.Errorf("Resolve(%q) succeeded; want validation error", source[:min(len(source), 48)])
		}
	}
}

func TestResolveSVGRejectsActiveAndExternalContent(t *testing.T) {
	valid := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>`)
	image, err := validateImage(valid, "image/svg+xml")
	if err != nil || image.MediaType != "image/svg+xml" {
		t.Fatalf("validateImage(valid SVG) = %q, %v", image.MediaType, err)
	}
	for _, body := range []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg><foreignObject/></svg>`,
		`<svg><image href="https://example.test/image.png"/></svg>`,
		`<svg><path onclick="alert(1)"/></svg>`,
		`<svg><path style="fill:url(https://example.test/a)"/></svg>`,
		`<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>`,
	} {
		if _, err := validateImage([]byte(body), "image/svg+xml"); err == nil {
			t.Errorf("validateImage(%q) succeeded; want rejection", body)
		}
	}
}

func TestResolveLocalAssetRejectsPathsAndOversizeFiles(t *testing.T) {
	assetDir := t.TempDir()
	png := []byte("\x89PNG\r\n\x1a\nfixture")
	if err := os.WriteFile(filepath.Join(assetDir, "logo.png"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	image, err := Resolve(context.Background(), "logo.png", assetDir)
	if err != nil || image.MediaType != "image/png" {
		t.Fatalf("Resolve(local PNG) = %q, %v", image.MediaType, err)
	}
	for _, source := range []string{"../logo.png", filepath.Join(assetDir, "logo.png"), "missing.png", "logo.gif"} {
		if _, err := Resolve(context.Background(), source, assetDir); err == nil {
			t.Errorf("Resolve(%q) succeeded; want rejection", source)
		}
	}
	if err := os.WriteFile(filepath.Join(assetDir, "oversize.png"), append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, MaxImageSize+1)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(context.Background(), "oversize.png", assetDir); err == nil {
		t.Fatal("Resolve(oversize asset) succeeded; want rejection")
	}
}

func TestResolveRemoteURLRejectsNonPublicDestinations(t *testing.T) {
	for _, source := range []string{
		"http://example.test/image.png", "https://127.0.0.1/image.png", "https://10.0.0.1/image.png",
		"https://100.64.0.1/image.png", "https://169.254.169.254/latest/meta-data/", "https://[::1]/image.png",
		"https://user:password@example.test/image.png", "https://localhost/image.png", // trufflehog:ignore
	} {
		if _, err := Resolve(context.Background(), source, ""); err == nil {
			t.Errorf("Resolve(%q) succeeded; want destination rejection", source)
		}
	}
}

func TestPublicAddressRejectsSpecialUseRanges(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "192.0.2.1",
		"192.168.1.1", "198.18.0.1", "203.0.113.1", "::", "::1", "fc00::1", "fe80::1", "2001:db8::1",
	} {
		if publicAddress(netip.MustParseAddr(address)) {
			t.Errorf("publicAddress(%s) = true; want false", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicAddress(netip.MustParseAddr(address)) {
			t.Errorf("publicAddress(%s) = false; want true", address)
		}
	}
}

func TestRemoteImageCacheUsesPrivateFilesAndExpiresAfter24Hours(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "branding")
	dataPath := filepath.Join(cacheDir, "image.asset")
	metadataPath := filepath.Join(cacheDir, "image.json")
	image := Image{Data: []byte("\x89PNG\r\n\x1a\nfixture"), MediaType: "image/png"}
	if err := writeRemoteCache(cacheDir, dataPath, metadataPath, image); err != nil {
		t.Fatal(err)
	}
	if cached, ok := readRemoteCache(dataPath, metadataPath); !ok || cached.MediaType != image.MediaType || string(cached.Data) != string(image.Data) {
		t.Fatalf("readRemoteCache() = %+v, %t", cached, ok)
	}
	for _, path := range []string{dataPath, metadataPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("cache file %s mode = %o, want 600", filepath.Base(path), info.Mode().Perm())
		}
	}
	directoryInfo, err := os.Stat(cacheDir)
	if err != nil || directoryInfo.Mode().Perm() != 0o700 {
		t.Fatalf("cache directory mode = %v, %v; want 700", directoryInfo, err)
	}
	metadata := remoteCacheMetadata{MediaType: image.MediaType, StoredAt: time.Now().Add(-25 * time.Hour).UTC()}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metadataPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readRemoteCache(dataPath, metadataPath); ok {
		t.Fatal("readRemoteCache() accepted an expired image")
	}
}

func TestRemoteImageCacheRejectsSymlinkDirectory(t *testing.T) {
	root := t.TempDir()
	cacheTarget := t.TempDir()
	cacheLink := filepath.Join(root, "branding")
	if err := os.Symlink(cacheTarget, cacheLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writeRemoteCache(cacheLink, filepath.Join(cacheLink, "asset"), filepath.Join(cacheLink, "meta"), Image{Data: []byte("x"), MediaType: "image/png"}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("writeRemoteCache(symlink) error = %v, want path rejection", err)
	}
}

func TestResolveRejectsSymlinkAssets(t *testing.T) {
	assetDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(target, []byte("\x89PNG\r\n\x1a\nfixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(assetDir, "logo.png")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Resolve(context.Background(), "logo.png", assetDir); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("Resolve(symlink) error = %v, want unavailable", err)
	}
}
