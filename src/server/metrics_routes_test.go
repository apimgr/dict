package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/database"
)

func TestMetricsRoutesFollowFeatureMountConditions(t *testing.T) {
	app := &Server{}
	app.Handler()
	assertRoute := func(method, path string, want bool) {
		t.Helper()
		_, found := app.currentRouteRegistry().Find(method, path)
		if found != want {
			t.Errorf("route %s %s present = %t, want %t", method, path, found, want)
		}
	}
	assertRoute(http.MethodGet, "/server/metrics", false)
	assertRoute(http.MethodGet, "/api/v1/server/metrics", false)
	assertRoute(http.MethodGet, "/metrics", false)

	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: false, AllowUnauthenticated: true})
	app.Handler()
	assertRoute(http.MethodGet, "/server/metrics", true)
	assertRoute(http.MethodGet, "/api/v1/server/metrics", true)
	assertRoute(http.MethodGet, "/api/metrics", true)
	assertRoute(http.MethodGet, "/metrics", false)
	assertRoute(http.MethodGet, "/metrics/prometheus", false)

	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	app.Handler()
	assertRoute(http.MethodGet, "/metrics", true)
	assertRoute(http.MethodGet, "/metrics/prometheus", true)
}

func TestTemplateInventoryRouteEnabledUsesOptionalMountConditions(t *testing.T) {
	app := &Server{}
	for _, path := range []string{"/server/metrics", "/api/v1/server/metrics", "/api/metrics", "/metrics", "/healthz"} {
		if templateInventoryRouteEnabled(app, path) {
			t.Errorf("disabled optional route %s was included", path)
		}
	}
	app.HealthzRootEnabled = true
	if !templateInventoryRouteEnabled(app, "/healthz") {
		t.Fatal("enabled root health alias was excluded")
	}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: false})
	if !templateInventoryRouteEnabled(app, "/server/metrics") || !templateInventoryRouteEnabled(app, "/api/metrics") {
		t.Fatal("enabled metrics routes were excluded")
	}
	if templateInventoryRouteEnabled(app, "/metrics") {
		t.Fatal("disabled metrics root alias was included")
	}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true})
	if !templateInventoryRouteEnabled(app, "/metrics") {
		t.Fatal("enabled metrics root alias was excluded")
	}
}

func TestMetricsRoutesRequirePerServiceBearerTokens(t *testing.T) {
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{
		Enabled: true, RootEnabled: true, PrometheusToken: "prom-token", GrafanaToken: "graf-token", LokiToken: "loki-token",
	})
	handler := app.Handler()
	for _, test := range []struct {
		path  string
		token string
		want  int
	}{
		{path: "/server/metrics", want: http.StatusUnauthorized},
		{path: "/server/metrics", token: "prom-token", want: http.StatusOK},
		{path: "/api/v1/server/metrics/prometheus", token: "prom-token", want: http.StatusOK},
		{path: "/api/metrics/grafana", token: "graf-token", want: http.StatusOK},
		{path: "/metrics/loki", token: "loki-token", want: http.StatusOK},
		{path: "/server/metrics/grafana", token: "prom-token", want: http.StatusUnauthorized},
		{path: "/server/metrics?token=prom-token", want: http.StatusUnauthorized},
		{path: "/server/metrics/unknown", token: "prom-token", want: http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		if test.token != "" {
			request.Header.Set("Authorization", "Bearer "+test.token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("GET %s status = %d, want %d", test.path, response.Code, test.want)
		}
		if test.want == http.StatusUnauthorized {
			if got := response.Header().Get("WWW-Authenticate"); got != `Bearer realm="dict", error="invalid_token"` {
				t.Errorf("GET %s challenge = %q", test.path, got)
			}
			if !strings.Contains(response.Body.String(), `"error":"UNAUTHORIZED"`) {
				t.Errorf("GET %s did not return the canonical error envelope: %s", test.path, response.Body.String())
			}
		}
	}
}

func TestMetricsServiceAuthenticationAttemptsAreMeasured(t *testing.T) {
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, PrometheusToken: "prom-token"})
	handler := app.Handler()
	for _, token := range []string{"", "prom-token"} {
		request := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if token != "" {
			want = http.StatusOK
		}
		if response.Code != want {
			t.Fatalf("metrics request with token %q returned %d, want %d", token, response.Code, want)
		}
	}
	response := httptest.NewRecorder()
	_, service := app.metricsSnapshot()
	service.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`dict_auth_attempts_total{method="api_token",status="success"} 1`,
		`dict_auth_attempts_total{method="api_token",status="failed"} 1`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("metrics omitted %q: %s", want, response.Body.String())
		}
	}
}

func TestDatabaseStoreQueriesReachPrometheusMetrics(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true, IncludeSystem: false})
	app.SetSecurityReportStore(store)
	if err := store.SetSecret(context.Background(), "metrics_probe", "value"); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`dict_db_queries_total{operation="insert",table="app_secrets"} 1`,
		`dict_db_query_duration_seconds_count{operation="insert",table="app_secrets"} 1`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("Prometheus response omitted %q: %s", want, response.Body.String())
		}
	}
}

func TestMetricsSettingsReloadRuntimeAndHistogramBuckets(t *testing.T) {
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{
		Enabled: true, RootEnabled: true, AllowUnauthenticated: true,
		IncludeRuntime: true, DurationBuckets: []float64{0.001, 0.1, 1}, SizeBuckets: []float64{10, 100},
	})
	app.SetMetricsSettings(MetricsSettings{
		Enabled: true, RootEnabled: true, AllowUnauthenticated: true,
		IncludeRuntime: false, DurationBuckets: []float64{0.5, 2}, SizeBuckets: []float64{20, 200},
	})
	_, service := app.metricsSnapshot()
	service.Observe(http.MethodGet, "/probe", http.StatusOK, 250*time.Millisecond, 50, 150)
	response := httptest.NewRecorder()
	service.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	output := response.Body.String()
	if strings.Contains(output, "dict_go_goroutines") {
		t.Fatal("disabled runtime metrics remain exposed after settings reload")
	}
	for _, want := range []string{
		`dict_http_request_duration_seconds_bucket{method="GET",path="/probe",le="0.5"} 1`,
		`dict_http_request_size_bytes_bucket{method="GET",path="/probe",le="20"} 0`,
		`dict_http_request_size_bytes_bucket{method="GET",path="/probe",le="200"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("reloaded metrics omitted %q", want)
		}
	}
}

func TestOperatorAuthenticationAttemptsAreMeasured(t *testing.T) {
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	app.SetOperatorToken("operator-secret", true)
	protected := app.requireOperatorToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for _, token := range []string{"", "operator-secret"} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, request)
	}
	metrics := httptest.NewRecorder()
	_, service := app.metricsSnapshot()
	service.Handler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`dict_auth_attempts_total{method="operator_token",status="success"} 1`,
		`dict_auth_attempts_total{method="operator_token",status="failed"} 1`,
	} {
		if !strings.Contains(metrics.Body.String(), want) {
			t.Errorf("metrics omitted %q: %s", want, metrics.Body.String())
		}
	}
}

func TestMetricsGrafanaAndLokiContracts(t *testing.T) {
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true, IncludeRuntime: true, LokiEnabled: false})
	handler := app.Handler()
	for _, test := range []struct {
		path  string
		check func(*testing.T, *httptest.ResponseRecorder)
	}{
		{path: "/server/metrics/grafana", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			var dashboard map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
				t.Fatal(err)
			}
			if dashboard["schemaVersion"] != float64(42) || len(dashboard["panels"].([]any)) < 20 {
				t.Fatalf("dashboard does not cover the required metrics categories: %#v", dashboard)
			}
			panels := dashboard["panels"].([]any)
			expressions := make([]string, 0, len(panels))
			for _, rawPanel := range panels {
				panel := rawPanel.(map[string]any)
				for _, rawTarget := range panel["targets"].([]any) {
					target := rawTarget.(map[string]any)
					expressions = append(expressions, target["expr"].(string))
				}
			}
			joined := strings.Join(expressions, "\n")
			for _, metric := range []string{
				"dict_http_requests_total", "dict_db_queries_total", "dict_db_errors_total",
				"dict_cache_hits_total", "dict_cache_misses_total", "dict_scheduler_tasks_total",
				"dict_system_memory_usage_percent", "dict_system_disk_usage_percent", "dict_contact_blocked_total",
			} {
				if !strings.Contains(joined, metric) {
					t.Errorf("Grafana dashboard omitted category metric %q", metric)
				}
			}
		}},
		{path: "/server/metrics/loki", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			var status map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			want := []string{"enabled", "state", "queue_depth", "last_success_at", "last_failure_code"}
			if len(status) != len(want) {
				t.Fatalf("Loki status has unexpected fields: %#v", status)
			}
			for _, key := range want {
				if _, ok := status[key]; !ok {
					t.Errorf("Loki status omitted %q", key)
				}
			}
		}},
		{path: "/server/metrics/prometheus", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			if got := response.Header().Get("Content-Type"); !strings.Contains(got, "text/plain") {
				t.Errorf("Prometheus content type = %q", got)
			}
			for _, name := range []string{"dict_app_info", "dict_http_requests_total", "dict_contact_blocked_total", "dict_go_goroutines"} {
				if !strings.Contains(response.Body.String(), name) {
					t.Errorf("Prometheus exposition omitted %s", name)
				}
			}
		}},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s status = %d", test.path, response.Code)
			continue
		}
		test.check(t, response)
	}
}
