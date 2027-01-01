package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	graphqltheme "github.com/apimgr/dict/src/graphql"
	swaggertheme "github.com/apimgr/dict/src/swagger"
)

func serveGeneratedThemeCSS(w http.ResponseWriter, r *http.Request, body string) {
	digest := sha256.Sum256([]byte(body))
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body))
}

func (s *Server) generatedDocumentationThemeCSS(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body string
	switch name {
	case "swagger-theme.css":
		body = swaggertheme.ThemeCSS()
	case "graphql-theme.css":
		body = graphqltheme.ThemeCSS()
	default:
		http.NotFound(w, r)
		return
	}
	serveGeneratedThemeCSS(w, r, body)
}
