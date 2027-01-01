package server

import (
	"bytes"
	"encoding/base64"
	"image"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/common/branding"
)

func TestBrandingImagesRenderAndServeConfiguredSources(t *testing.T) {
	assetDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "branding-cache")
	logoImage, err := embeddedBrandingImage("og")
	if err != nil {
		t.Fatal(err)
	}
	logo := logoImage.Data
	if err := os.WriteFile(filepath.Join(assetDir, "logo.png"), logo, 0o600); err != nil {
		t.Fatal(err)
	}
	favicon := logo
	app := testHandler(t)
	app.SetPageSettings(PageSettings{
		BrandingLogo: "logo.png", BrandingFavicon: "data:image/png;base64," + base64.StdEncoding.EncodeToString(favicon),
		BrandingAssetDir: assetDir, BrandingCacheDir: cacheDir, SEOImage: "logo.png", SEOOpenGraphEnabled: true, SEOTwitterEnabled: true,
	})
	handler := app.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("homepage status = %d: %s", page.Code, page.Body.String())
	}
	for _, want := range []string{
		`src="/static/branding/logo/200w" srcset="/static/branding/logo/50w 50w, /static/branding/logo/200w 200w"`,
		`/static/branding/favicon/16" sizes="16x16" type="image/png"`,
		`/static/branding/favicon/32" sizes="32x32" type="image/png"`,
		`/static/branding/favicon/48" sizes="48x48" type="image/png"`,
		`/static/branding/og/1200x630`,
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("homepage omitted %q", want)
		}
	}

	for _, test := range []struct {
		path string
		want []byte
	}{
		{path: "/static/branding/logo", want: logo},
		{path: "/static/branding/favicon", want: favicon},
		{path: "/favicon.ico", want: favicon},
		{path: "/static/branding/og", want: logo},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" || response.Body.String() != string(test.want) {
			t.Errorf("GET %s = %d %q %q", test.path, response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
		}
		if response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s omitted nosniff", test.path)
		}
	}
	for _, test := range []struct {
		path   string
		width  int
		height int
	}{
		{path: "/static/branding/logo/50w", width: 50, height: 50},
		{path: "/static/branding/logo/200w", width: 200, height: 200},
		{path: "/static/branding/favicon/16", width: 16, height: 16},
		{path: "/static/branding/favicon/32", width: 32, height: 32},
		{path: "/static/branding/favicon/48", width: 48, height: 48},
		{path: "/static/branding/favicon/180", width: 180, height: 180},
		{path: "/static/branding/favicon/192", width: 192, height: 192},
		{path: "/static/branding/favicon/512", width: 512, height: 512},
		{path: "/static/branding/og/1200x630", width: 1200, height: 630},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		config, _, decodeErr := image.DecodeConfig(response.Body)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" || decodeErr != nil || config.Width != test.width || config.Height != test.height {
			t.Errorf("GET %s = %d, %dx%d, err %v", test.path, response.Code, config.Width, config.Height, decodeErr)
		}
	}
}

func TestBrandingImageInvalidSourceUsesEmbeddedDefaultAndSupportsHEAD(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{BrandingFavicon: "http://127.0.0.1/private.png", BrandingCacheDir: filepath.Join(t.TempDir(), "cache")})
	handler := app.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/branding/favicon", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(response.Body.String(), "<svg") {
		t.Fatalf("invalid favicon fallback = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/static/branding/favicon", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD favicon = %d, body %d, length %q", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}
}

func TestEmbeddedBrandingImagesProduceRequiredSizeVariants(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "branding-cache")
	for _, test := range []struct {
		kind   string
		width  int
		height int
	}{
		{kind: "favicon", width: 16, height: 16},
		{kind: "favicon", width: 180, height: 180},
		{kind: "favicon", width: 192, height: 192},
		{kind: "favicon", width: 512, height: 512},
	} {
		sourceImage, err := embeddedBrandingImage(test.kind)
		if err != nil {
			t.Fatal(err)
		}
		variant, err := branding.CacheVariant(sourceImage, cacheDir, test.width, test.height, branding.FitContain)
		if err != nil {
			t.Fatalf("%s %dx%d variant: %v", test.kind, test.width, test.height, err)
		}
		config, _, err := image.DecodeConfig(bytes.NewReader(variant.Data))
		if err != nil || config.Width != test.width || config.Height != test.height {
			t.Errorf("%s %dx%d variant decoded as %dx%d: %v", test.kind, test.width, test.height, config.Width, config.Height, err)
		}
	}
}

func TestBrandingImageWithoutLogoKeepsTextBrand(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `class="site-brand-logo"`) || !strings.Contains(response.Body.String(), `class="site-brand" href="/?lang=en">dict</a>`) {
		t.Fatalf("default brand markup = %d: %s", response.Code, response.Body.String())
	}
}

func TestBrandingLogoAndFaviconAppearOnAPIReferencePages(t *testing.T) {
	logo, err := embeddedBrandingImage("og")
	if err != nil {
		t.Fatal(err)
	}
	app := testHandler(t)
	app.SetPageSettings(PageSettings{
		BrandingLogo:     "data:image/png;base64," + base64.StdEncoding.EncodeToString(logo.Data),
		BrandingFavicon:  "data:image/png;base64," + base64.StdEncoding.EncodeToString(logo.Data),
		BrandingCacheDir: t.TempDir(),
	})
	handler := app.Handler()
	for _, path := range []string{"/server/docs/swagger", "/server/docs/graphql"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, response.Code, response.Body.String())
		}
		for _, want := range []string{
			`src="/static/branding/logo/200w" srcset="/static/branding/logo/50w 50w, /static/branding/logo/200w 200w"`,
			`/static/branding/favicon/32" sizes="32x32" type="image/png"`,
		} {
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("GET %s omitted %q", path, want)
			}
		}
	}
}
