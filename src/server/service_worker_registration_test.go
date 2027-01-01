package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAppScriptRegistersServiceWorkerOnlyWhenRequired(t *testing.T) {
	server := testHandler(t)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("app script status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, required := range []string{
		`const workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;`,
		`if (!isInstalledApp() && !workerRequired)`,
		`await removeServiceWorkers(baseURL);`,
		`return registration.scope === scopeURL;`,
		`updateViaCache: 'none'`,
		`document.visibilityState === 'visible'`,
		`window.addEventListener('online', checkForUpdate);`,
		`setInterval(checkForUpdate, 60 * 60 * 1000);`,
	} {
		if !strings.Contains(response.Body.String(), required) {
			t.Errorf("app script is missing service-worker contract %q", required)
		}
	}
}
