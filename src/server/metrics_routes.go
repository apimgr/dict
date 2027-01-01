package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	servermetrics "github.com/apimgr/dict/src/server/metrics"
	"github.com/go-chi/chi/v5"
)

type metricServicePathParams struct {
	Service string `json:"service"`
}

func (s *Server) registerMetricsRoutes(addRoute func(Route)) {
	settings, _ := s.metricsSnapshot()
	if !settings.Enabled {
		return
	}
	add := func(path, id, service string, params any, root bool) {
		addRoute(Route{
			Method: http.MethodGet, Kind: "internal", Internal: true, Path: path, PathParams: params,
			OperationID: id, Summary: "Read an internal metrics service", Auth: "service", Listed: false,
			Handler: func(w http.ResponseWriter, r *http.Request) { s.serveMetrics(w, r, service, root) },
		})
	}
	prefixes := []struct {
		path string
		id   string
		root bool
	}{
		{path: "/server/metrics", id: "getMetrics"},
		{path: "/api/" + apiVersion + "/server/metrics", id: "getVersionedMetrics"},
		{path: "/api/metrics", id: "getMetricsAlias"},
		{path: "/metrics", id: "getRootMetrics", root: true},
	}
	services := []string{"prometheus", "grafana", "loki"}
	for _, prefix := range prefixes {
		if prefix.root && !settings.RootEnabled {
			continue
		}
		add(prefix.path, prefix.id, "prometheus", nil, prefix.root)
		add(prefix.path+"/{service}", prefix.id+"Service", "", metricServicePathParams{}, prefix.root)
		for _, service := range services {
			name := strings.ToUpper(service[:1]) + service[1:]
			add(prefix.path+"/"+service, prefix.id+name+"Service", service, nil, prefix.root)
		}
	}
}

func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request, serviceName string, root bool) {
	settings, service := s.metricsSnapshot()
	if !settings.Enabled || root && !settings.RootEnabled || service == nil {
		http.NotFound(w, r)
		return
	}
	if serviceName == "" {
		serviceName = chi.URLParam(r, "service")
	}
	if serviceName == "" {
		serviceName = "prometheus"
	}
	var token string
	switch serviceName {
	case "prometheus":
		token = settings.PrometheusToken
	case "grafana":
		token = settings.GrafanaToken
	case "loki":
		token = settings.LokiToken
	default:
		http.NotFound(w, r)
		return
	}
	if !settings.AllowUnauthenticated {
		if !validMetricsBearer(r, token) {
			s.recordAuthAttempt("api_token", "failed")
			w.Header().Set("WWW-Authenticate", `Bearer realm="dict", error="invalid_token"`)
			apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
			return
		}
		s.recordAuthAttempt("api_token", "success")
	}
	switch serviceName {
	case "prometheus":
		s.refreshOwnerTokenMetrics()
		s.updateMetricsDatabaseStats(service)
		service.Handler().ServeHTTP(w, r)
	case "grafana":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(grafanaDashboard())
	case "loki":
		if err := service.EncodeLokiStatus(w); err != nil {
			return
		}
	}
}

func (s *Server) updateMetricsDatabaseStats(service *servermetrics.Service) {
	s.databaseHealthMu.RLock()
	stats := s.databaseStats
	s.databaseHealthMu.RUnlock()
	if stats == nil {
		return
	}
	snapshot := stats()
	service.SetDatabaseConnections(
		snapshot.Writer.OpenConnections+snapshot.Reader.OpenConnections,
		snapshot.Writer.InUse+snapshot.Reader.InUse,
	)
}

func validMetricsBearer(r *http.Request, expected string) bool {
	if expected == "" || r.URL.Query().Get("token") != "" {
		return false
	}
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, credential, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || credential == "" || len(credential) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(credential), []byte(expected)) == 1
}

func grafanaDashboard() map[string]any {
	panels := []map[string]any{
		metricPanel(1, "HTTP request rate", "timeseries", "sum(rate(dict_http_requests_total[$__rate_interval])) by (status)", 0),
		metricPanel(2, "HTTP request duration", "timeseries", "histogram_quantile(0.95, sum(rate(dict_http_request_duration_seconds_bucket[$__rate_interval])) by (le))", 8),
		metricPanel(3, "Active HTTP requests", "stat", "dict_http_active_requests", 16),
		metricPanel(4, "Database connections", "timeseries", "dict_db_connections_open", 24),
		metricPanel(5, "Cache hits", "timeseries", "sum by (cache) (rate(dict_cache_hits_total[$__rate_interval]))", 32),
		metricPanel(6, "Scheduler task activity", "timeseries", "sum(rate(dict_scheduler_tasks_total[$__rate_interval])) by (status)", 40),
		metricPanel(7, "System memory", "gauge", "dict_system_memory_usage_percent", 48),
		metricPanel(8, "Contact submissions blocked", "timeseries", "sum(rate(dict_contact_blocked_total[$__rate_interval])) by (reason)", 56),
		metricPanel(9, "Database query rate", "timeseries", "sum by (operation, table) (rate(dict_db_queries_total[$__rate_interval]))", 64),
		metricPanel(10, "Database query latency p95", "timeseries", "histogram_quantile(0.95, sum by (operation, table, le) (rate(dict_db_query_duration_seconds_bucket[$__rate_interval])))", 72),
		metricPanel(11, "Database errors", "timeseries", "sum by (operation, error_type) (rate(dict_db_errors_total[$__rate_interval]))", 80),
		metricPanel(12, "SQLite write contention", "timeseries", "histogram_quantile(0.95, rate(dict_db_write_wait_seconds_bucket[$__rate_interval]))", 88),
		metricPanel(13, "Cache misses and evictions", "timeseries", "sum by (cache) (rate(dict_cache_misses_total[$__rate_interval]))", 96),
		metricPanel(14, "Cache size", "timeseries", "sum by (cache) (dict_cache_size)", 104),
		metricPanel(15, "Cache payload bytes", "timeseries", "sum by (cache) (dict_cache_bytes)", 112),
		metricPanel(16, "Scheduler duration p95", "timeseries", "histogram_quantile(0.95, sum by (task, le) (rate(dict_scheduler_task_duration_seconds_bucket[$__rate_interval])))", 120),
		metricPanel(17, "Scheduler tasks running", "stat", "sum(dict_scheduler_tasks_running)", 128),
		metricPanel(18, "System CPU", "gauge", "dict_system_cpu_usage_percent", 136),
		metricPanel(19, "System disk usage", "timeseries", "dict_system_disk_usage_percent", 144),
		metricPanel(20, "Application runtime", "timeseries", "dict_go_goroutines", 152),
		metricPanel(21, "Owner tokens and authentication", "timeseries", "sum by (kind) (dict_owner_tokens_active)", 160),
		metricPanel(22, "SQLite busy retries", "timeseries", "rate(dict_db_busy_total[$__rate_interval])", 168),
		metricPanel(23, "Cache evictions", "timeseries", "sum by (cache) (rate(dict_cache_evictions_total[$__rate_interval]))", 176),
		metricPanel(24, "Authentication attempts", "timeseries", "sum by (method, status) (rate(dict_auth_attempts_total[$__rate_interval]))", 184),
		metricPanel(25, "Application uptime", "stat", "dict_app_uptime_seconds", 192),
		metricPanel(26, "Seconds since scheduler run", "timeseries", "time() - dict_scheduler_last_run_timestamp", 200),
	}
	return map[string]any{
		"uid": "dict-operations", "title": "dict operations", "schemaVersion": 42, "version": 1,
		"timezone": "browser", "refresh": "30s", "panels": panels,
		"templating": map[string]any{"list": []map[string]any{{
			"name": "datasource", "label": "Prometheus datasource", "type": "datasource", "query": "prometheus",
			"current": map[string]any{"text": "Prometheus", "value": ""}, "hide": 0,
		}}},
	}
}

func metricPanel(id int, title, visualization, expression string, y int) map[string]any {
	return map[string]any{
		"id": id, "title": title, "type": visualization,
		"datasource": map[string]any{"type": "prometheus", "uid": "${datasource}"},
		"gridPos":    map[string]int{"h": 8, "w": 12, "x": (id - 1) % 2 * 12, "y": y},
		"targets":    []map[string]any{{"refId": "A", "expr": expression, "datasource": map[string]any{"type": "prometheus", "uid": "${datasource}"}}},
	}
}
