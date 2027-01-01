package server

import (
	"bytes"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/branding"
)

func (s *Server) staticAssetHandler(w http.ResponseWriter, r *http.Request, embedded http.Handler) {
	path := strings.TrimPrefix(r.URL.Path, s.resolveRequestURL(r).baseURL)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if strings.HasPrefix(path, "/static/branding/") {
		s.serveBrandingImage(w, r, strings.TrimPrefix(path, "/static/branding/"))
		return
	}
	if path == "/static/css/swagger-theme.css" {
		s.generatedDocumentationThemeCSS(w, r, "swagger-theme.css")
		return
	}
	if path == "/static/css/graphql-theme.css" {
		s.generatedDocumentationThemeCSS(w, r, "graphql-theme.css")
		return
	}
	embedded.ServeHTTP(w, r)
}

func (s *Server) serveBrandingImage(w http.ResponseWriter, r *http.Request, kind string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	baseKind, variantName, hasVariant := strings.Cut(kind, "/")
	settings := s.currentPageSettings()
	source, settingName := "", ""
	switch baseKind {
	case "logo":
		source, settingName = settings.BrandingLogo, "branding.logo"
	case "favicon":
		source, settingName = settings.BrandingFavicon, "branding.favicon"
	case "og":
		source, settingName = settings.SEOImage, "seo.og_image"
	default:
		http.NotFound(w, r)
		return
	}
	if baseKind == "og" && s.isOverlayRequest(r) {
		source, settingName = "", ""
	}
	var image branding.Image
	var err error
	if hasVariant {
		width, height, mode, valid := brandingVariant(baseKind, variantName)
		if !valid {
			http.NotFound(w, r)
			return
		}
		image, err = branding.VariantCached(r.Context(), source, settings.BrandingAssetDir, settings.BrandingCacheDir, width, height, mode)
	} else {
		image, err = branding.ResolveCached(r.Context(), source, settings.BrandingAssetDir, settings.BrandingCacheDir)
	}
	if err != nil {
		if source != "" {
			warningKey := settingName + ":" + source
			if _, warned := s.brandingWarned.LoadOrStore(warningKey, struct{}{}); !warned {
				log.Printf("WARN: invalid or unavailable %s image; using the embedded default", settingName)
			}
		}
		image, err = embeddedBrandingImage(baseKind)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if hasVariant {
			width, height, mode, _ := brandingVariant(baseKind, variantName)
			image, err = branding.CacheVariant(image, settings.BrandingCacheDir, width, height, mode)
			if err != nil {
				http.NotFound(w, r)
				return
			}
		}
	}
	writeBrandingImage(w, r, image)
}

func brandingVariant(kind, name string) (int, int, branding.FitMode, bool) {
	if kind == "logo" && strings.HasSuffix(name, "w") {
		width, err := strconv.Atoi(strings.TrimSuffix(name, "w"))
		return width, 0, branding.FitContain, err == nil && (width == 50 || width == 200)
	}
	if kind == "favicon" {
		size, err := strconv.Atoi(name)
		return size, size, branding.FitContain, err == nil && (size == 16 || size == 32 || size == 48 || size == 180 || size == 192 || size == 512)
	}
	if kind == "og" && name == "1200x630" {
		return 1200, 630, branding.FitCover, true
	}
	return 0, 0, branding.FitContain, false
}

func embeddedBrandingImage(kind string) (branding.Image, error) {
	path := "icons/icon.svg"
	mediaType := "image/svg+xml"
	if kind == "og" {
		path = "icons/icon-512.png"
		mediaType = "image/png"
	}
	data, err := fs.ReadFile(staticContent, path)
	if err != nil {
		return branding.Image{}, fmt.Errorf("open embedded branding image: %w", err)
	}
	return branding.Image{Data: data, MediaType: mediaType}, nil
}

func writeBrandingImage(w http.ResponseWriter, r *http.Request, image branding.Image) {
	w.Header().Set("Content-Type", image.MediaType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(image.Data)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if image.MediaType == "image/svg+xml" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	http.ServeContent(w, r, filepath.Base(r.URL.Path), time.Time{}, bytes.NewReader(image.Data))
}
