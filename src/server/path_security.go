package server

import (
	"net/http"
	"path"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
)

func localizedHTTPError(w http.ResponseWriter, r *http.Request, key string, status int) {
	if isAPIPath(r.URL.Path) || acceptsExplicit(r.Header.Get("Accept"), "application/json") {
		apiError(w, r, status, key)
		return
	}
	if server := serverFromRequest(r); server != nil && !isAPIPath(r.URL.Path) {
		server.renderFrontendError(w, r, key, status)
		return
	}
	message := i18n.Resolve(r).Messages[key]
	if message == "" {
		message = http.StatusText(status)
	}
	http.Error(w, message, status)
}

// pathSecurity rejects encoded and decoded traversal before routing.
func pathSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = original
		}
		if strings.ContainsRune(original, '\x00') || strings.ContainsRune(rawPath, '\x00') || strings.Contains(original, "..") || strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") {
			localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
			return
		}
		cleaned := path.Clean(original)
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		r.URL.Path = cleaned
		next.ServeHTTP(w, r)
	})
}
