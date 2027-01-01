package metrics

import (
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var dynamicPathPart = regexp.MustCompile(`(?i)^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27,})$`)

var contactReasons = map[string]struct{}{
	"shape": {}, "honeypot": {}, "fill_time": {}, "captcha": {}, "rate_ip": {}, "rate_email": {},
	"rate_global": {}, "content": {}, "markup": {}, "duplicate": {}, "banned": {}, "origin": {},
	"replay": {}, "review": {},
}

// Service owns an isolated Prometheus registry and its local delivery state.
type Service struct {
	lokiMu              sync.RWMutex
	registry            *prometheus.Registry
	started             time.Time
	version             string
	commit              string
	buildDate           string
	systemCollector     *systemCollector
	runtimeCollector    *runtimeCollector
	histogramMu         sync.RWMutex
	durationBuckets     []float64
	sizeBuckets         []float64
	requests            *prometheus.CounterVec
	duration            *prometheus.HistogramVec
	requestSize         *prometheus.HistogramVec
	responseSize        *prometheus.HistogramVec
	active              prometheus.Gauge
	dbOpen              prometheus.Gauge
	dbInUse             prometheus.Gauge
	contactBlocked      *prometheus.CounterVec
	cacheHits           *prometheus.CounterVec
	cacheMisses         *prometheus.CounterVec
	cacheEvictions      *prometheus.CounterVec
	cacheSize           *prometheus.GaugeVec
	cacheBytes          *prometheus.GaugeVec
	ownerTokensActive   *prometheus.GaugeVec
	authAttempts        *prometheus.CounterVec
	schedulerTasks      *prometheus.CounterVec
	schedulerDuration   *prometheus.HistogramVec
	schedulerRunning    *prometheus.GaugeVec
	schedulerLastRun    *prometheus.GaugeVec
	dbBusyRetries       prometheus.Counter
	dbWriteWait         prometheus.Histogram
	dbQueries           *prometheus.CounterVec
	dbQueryDuration     *prometheus.HistogramVec
	dbErrors            *prometheus.CounterVec
	remoteLogDropped    *prometheus.CounterVec
	lokiEnabled         bool
	lokiState           string
	lokiQueueDepth      int
	lokiLastSuccess     *time.Time
	lokiLastFailureCode *string
}

// Settings controls the metrics exposed by one server instance.
type Settings struct {
	Version         string
	Commit          string
	BuildDate       string
	IncludeRuntime  bool
	IncludeSystem   bool
	DataDir         string
	DurationBuckets []float64
	SizeBuckets     []float64
	LokiEnabled     bool
}

// New creates metrics collectors without registering global process state.
func New(settings Settings) *Service {
	settings.DurationBuckets = validBuckets(settings.DurationBuckets, []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10})
	settings.SizeBuckets = validBuckets(settings.SizeBuckets, []float64{100, 1000, 10000, 100000, 1000000, 10000000})
	registry := prometheus.NewRegistry()
	service := &Service{
		registry: registry, started: time.Now(), version: settings.Version, commit: settings.Commit,
		buildDate: settings.BuildDate, lokiEnabled: settings.LokiEnabled,
		durationBuckets: append([]float64(nil), settings.DurationBuckets...), sizeBuckets: append([]float64(nil), settings.SizeBuckets...),
		requests:          prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_http_requests_total", Help: "Total number of HTTP requests."}, []string{"method", "path", "status"}),
		duration:          prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: settings.DurationBuckets}, []string{"method", "path"}),
		requestSize:       prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_request_size_bytes", Help: "HTTP request body size in bytes.", Buckets: settings.SizeBuckets}, []string{"method", "path"}),
		responseSize:      prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_response_size_bytes", Help: "HTTP response body size in bytes.", Buckets: settings.SizeBuckets}, []string{"method", "path"}),
		active:            prometheus.NewGauge(prometheus.GaugeOpts{Name: "dict_http_active_requests", Help: "Number of active HTTP requests."}),
		dbOpen:            prometheus.NewGauge(prometheus.GaugeOpts{Name: "dict_db_connections_open", Help: "Number of open database connections."}),
		dbInUse:           prometheus.NewGauge(prometheus.GaugeOpts{Name: "dict_db_connections_in_use", Help: "Number of database connections in use."}),
		contactBlocked:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_contact_blocked_total", Help: "Contact submissions rejected by spam and validation controls."}, []string{"reason"}),
		cacheHits:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_cache_hits_total", Help: "Total cache hits by cache purpose."}, []string{"cache"}),
		cacheMisses:       prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_cache_misses_total", Help: "Total cache misses by cache purpose."}, []string{"cache"}),
		cacheEvictions:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_cache_evictions_total", Help: "Cache entries removed by application eviction."}, []string{"cache"}),
		cacheSize:         prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_cache_size", Help: "Current cache item count by cache purpose."}, []string{"cache"}),
		cacheBytes:        prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_cache_bytes", Help: "Current cache payload bytes by cache purpose."}, []string{"cache"}),
		ownerTokensActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_owner_tokens_active", Help: "Active owner tokens by kind."}, []string{"kind"}),
		authAttempts:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_auth_attempts_total", Help: "Authentication attempts by method and outcome."}, []string{"method", "status"}),
		schedulerTasks:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_scheduler_tasks_total", Help: "Total scheduled task executions by task and status."}, []string{"task", "status"}),
		schedulerDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_scheduler_task_duration_seconds", Help: "Scheduled task execution duration in seconds.", Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}}, []string{"task"}),
		schedulerRunning:  prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_scheduler_tasks_running", Help: "Currently running scheduled task instances."}, []string{"task"}),
		schedulerLastRun:  prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_scheduler_last_run_timestamp", Help: "Unix timestamp of the last scheduled task execution."}, []string{"task"}),
		dbBusyRetries:     prometheus.NewCounter(prometheus.CounterOpts{Name: "dict_db_busy_total", Help: "SQLite writes retried after a busy or locked error."}),
		dbWriteWait:       prometheus.NewHistogram(prometheus.HistogramOpts{Name: "dict_db_write_wait_seconds", Help: "Time spent acquiring the SQLite write handle and file lock.", Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}}),
		dbQueries:         prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_db_queries_total", Help: "Total database queries by operation and table."}, []string{"operation", "table"}),
		dbQueryDuration:   prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_db_query_duration_seconds", Help: "Database query latency by operation and table.", Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}}, []string{"operation", "table"}),
		dbErrors:          prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_db_errors_total", Help: "Database errors by operation and error type."}, []string{"operation", "error_type"}),
		remoteLogDropped:  prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dict_remote_log_dropped_total", Help: "Remote log events dropped because a sink queue was full."}, []string{"sink"}),
	}
	if settings.LokiEnabled {
		service.lokiState = "idle"
	} else {
		service.lokiState = "disabled"
	}
	service.systemCollector = newSystemCollector(settings.IncludeSystem, settings.DataDir)
	service.runtimeCollector = newRuntimeCollector(settings.IncludeRuntime)
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "dict_app_info", Help: "Application build information."}, []string{"version", "commit", "build_date", "go_version"})
	info.WithLabelValues(service.version, service.commit, service.buildDate, runtime.Version()).Set(1)
	collectors := []prometheus.Collector{
		info, service.requests, service.duration, service.requestSize, service.responseSize, service.active, service.dbOpen, service.dbInUse,
		service.contactBlocked, service.cacheHits, service.cacheMisses, service.cacheEvictions, service.cacheSize, service.cacheBytes,
		service.ownerTokensActive, service.authAttempts,
		service.schedulerTasks, service.schedulerDuration, service.schedulerRunning, service.schedulerLastRun,
		service.dbBusyRetries, service.dbWriteWait,
		service.dbQueries, service.dbQueryDuration, service.dbErrors, service.remoteLogDropped,
		service.systemCollector,
		service.runtimeCollector,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "dict_app_uptime_seconds", Help: "Application uptime in seconds."}, func() float64 { return time.Since(service.started).Seconds() }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "dict_app_start_timestamp", Help: "Unix timestamp when the application started."}, func() float64 { return float64(service.started.Unix()) }),
	}
	for _, collector := range collectors {
		registry.MustRegister(collector)
	}
	for reason := range contactReasons {
		service.contactBlocked.WithLabelValues(reason)
	}
	service.ownerTokensActive.WithLabelValues("primary").Set(0)
	service.ownerTokensActive.WithLabelValues("linked").Set(0)
	if service.lokiEnabled {
		service.lokiState = "error"
		failure := "delivery_unavailable"
		service.lokiLastFailureCode = &failure
	} else {
		service.lokiState = "disabled"
	}
	return service
}

// RecordRemoteLogDropped counts events discarded by a bounded remote sink queue.
func (service *Service) RecordRemoteLogDropped(sink string) {
	if sink != "loki" && sink != "syslog" {
		sink = "other"
	}
	service.remoteLogDropped.WithLabelValues(sink).Inc()
}

// ConfigureRuntime updates whether Go runtime metrics are exposed.
func (service *Service) ConfigureRuntime(enabled bool) {
	service.runtimeCollector.configure(enabled)
}

// ConfigureBuckets replaces HTTP histogram collectors with the configured buckets.
func (service *Service) ConfigureBuckets(durationBuckets, sizeBuckets []float64) {
	durationBuckets = validBuckets(durationBuckets, []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10})
	sizeBuckets = validBuckets(sizeBuckets, []float64{100, 1000, 10000, 100000, 1000000, 10000000})
	service.histogramMu.Lock()
	defer service.histogramMu.Unlock()
	if equalBuckets(service.durationBuckets, durationBuckets) && equalBuckets(service.sizeBuckets, sizeBuckets) {
		return
	}
	oldDuration, oldRequestSize, oldResponseSize := service.duration, service.requestSize, service.responseSize
	service.duration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: durationBuckets}, []string{"method", "path"})
	service.requestSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_request_size_bytes", Help: "HTTP request body size in bytes.", Buckets: sizeBuckets}, []string{"method", "path"})
	service.responseSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "dict_http_response_size_bytes", Help: "HTTP response body size in bytes.", Buckets: sizeBuckets}, []string{"method", "path"})
	service.registry.Unregister(oldDuration)
	service.registry.Unregister(oldRequestSize)
	service.registry.Unregister(oldResponseSize)
	service.registry.MustRegister(service.duration, service.requestSize, service.responseSize)
	service.durationBuckets = append([]float64(nil), durationBuckets...)
	service.sizeBuckets = append([]float64(nil), sizeBuckets...)
}

func validBuckets(buckets, fallback []float64) []float64 {
	if len(buckets) == 0 {
		return append([]float64(nil), fallback...)
	}
	previous := 0.0
	for _, bucket := range buckets {
		if bucket <= previous || math.IsNaN(bucket) || math.IsInf(bucket, 0) {
			return append([]float64(nil), fallback...)
		}
		previous = bucket
	}
	return append([]float64(nil), buckets...)
}

func equalBuckets(left, right []float64) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// DatabaseQuery records query count, latency, and a classified error when present.
func (service *Service) DatabaseQuery(operation, table string, elapsed time.Duration, errorType string) {
	if !validDatabaseOperation(operation) {
		operation = "select"
	}
	table = metricTable(table)
	service.dbQueries.WithLabelValues(operation, table).Inc()
	service.dbQueryDuration.WithLabelValues(operation, table).Observe(elapsed.Seconds())
	if errorType != "" {
		service.dbErrors.WithLabelValues(operation, databaseErrorType(errorType)).Inc()
	}
}

// DatabaseQueryError records a database error raised while reading result rows.
func (service *Service) DatabaseQueryError(operation, errorType string) {
	if !validDatabaseOperation(operation) {
		operation = "select"
	}
	service.dbErrors.WithLabelValues(operation, databaseErrorType(errorType)).Inc()
}

func validDatabaseOperation(operation string) bool {
	switch operation {
	case "select", "insert", "update", "delete":
		return true
	default:
		return false
	}
}

func metricTable(table string) string {
	if table == "" || len(table) > 64 {
		return "other"
	}
	for _, char := range table {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' {
			continue
		}
		return "other"
	}
	return table
}

func databaseErrorType(errorType string) string {
	switch errorType {
	case "connection", "timeout", "constraint", "duplicate":
		return errorType
	default:
		return "other"
	}
}

// DatabaseWriteWait records the time needed to acquire the SQLite write handle.
func (service *Service) DatabaseWriteWait(wait time.Duration) {
	service.dbWriteWait.Observe(wait.Seconds())
}

// DatabaseBusyRetry records a SQLite write retried after a busy or locked error.
func (service *Service) DatabaseBusyRetry() {
	service.dbBusyRetries.Inc()
}

// ConfigureSystem updates whether system metrics are exposed and the data path
// whose containing filesystem is measured.
func (service *Service) ConfigureSystem(enabled bool, dataDir string) {
	service.systemCollector.configure(enabled, dataDir)
}

// Handler serves the complete Prometheus text exposition.
func (service *Service) Handler() http.Handler {
	return promhttp.HandlerFor(service.registry, promhttp.HandlerOpts{EnableOpenMetrics: false})
}

// Observe records one completed HTTP request with bounded label values.
func (service *Service) Observe(method, path string, status int, elapsed time.Duration, requestBytes, responseBytes int64) {
	method = strings.ToUpper(method)
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions, http.MethodHead:
	default:
		method = "OTHER"
	}
	path = NormalizePath(path)
	statusText := strconv.Itoa(status)
	service.requests.WithLabelValues(method, path, statusText).Inc()
	service.histogramMu.RLock()
	service.duration.WithLabelValues(method, path).Observe(elapsed.Seconds())
	if requestBytes > 0 {
		service.requestSize.WithLabelValues(method, path).Observe(float64(requestBytes))
	}
	service.responseSize.WithLabelValues(method, path).Observe(float64(responseBytes))
	service.histogramMu.RUnlock()
}

// BeginRequest and EndRequest track the in-flight request gauge.
func (service *Service) BeginRequest() { service.active.Inc() }
func (service *Service) EndRequest()   { service.active.Dec() }

// SetDatabaseConnections updates the pool gauges from the database pool snapshot.
func (service *Service) SetDatabaseConnections(open, inUse int) {
	service.dbOpen.Set(float64(open))
	service.dbInUse.Set(float64(inUse))
}

// ContactBlocked increments the finite reason counter; unknown reasons are grouped.
func (service *Service) ContactBlocked(reason string) {
	if _, ok := contactReasons[reason]; !ok {
		reason = "other"
	}
	service.contactBlocked.WithLabelValues(reason).Inc()
}

// CacheHit increments the finite cache-purpose hit counter.
func (service *Service) CacheHit(cache string) {
	service.cacheHits.WithLabelValues(cachePurpose(cache)).Inc()
}

// CacheMiss increments the finite cache-purpose miss counter.
func (service *Service) CacheMiss(cache string) {
	service.cacheMisses.WithLabelValues(cachePurpose(cache)).Inc()
}

func (service *Service) CacheEviction(cache string) {
	service.cacheEvictions.WithLabelValues(cachePurpose(cache)).Inc()
}

// CacheEvictions records a batch of entries removed by a backend eviction policy.
func (service *Service) CacheEvictions(cache string, count int64) {
	if count > 0 {
		service.cacheEvictions.WithLabelValues(cachePurpose(cache)).Add(float64(count))
	}
}

func (service *Service) CacheSize(cache string, items, bytes int64) {
	name := cachePurpose(cache)
	service.cacheSize.WithLabelValues(name).Set(float64(max(items, 0)))
	service.cacheBytes.WithLabelValues(name).Set(float64(max(bytes, 0)))
}

func (service *Service) SetActiveOwnerTokens(primary, linked int64) {
	service.ownerTokensActive.WithLabelValues("primary").Set(float64(max(primary, 0)))
	service.ownerTokensActive.WithLabelValues("linked").Set(float64(max(linked, 0)))
}

func (service *Service) AuthAttempt(method, status string) {
	switch method {
	case "owner_token", "api_token", "operator_token":
	default:
		method = "other"
	}
	if status != "success" {
		status = "failed"
	}
	service.authAttempts.WithLabelValues(method, status).Inc()
}

func cachePurpose(cache string) string {
	switch cache {
	case "items", "config", "rate_limit", "redis":
		return cache
	default:
		return "other"
	}
}

// SchedulerTaskStarted records one in-flight scheduled task instance.
func (service *Service) SchedulerTaskStarted(task string) {
	service.schedulerRunning.WithLabelValues(task).Inc()
}

// SchedulerTaskFinished records a completed scheduler execution using bounded status labels.
func (service *Service) SchedulerTaskFinished(task, status string, elapsed time.Duration, finished time.Time) {
	if status != "success" {
		status = "error"
	}
	service.schedulerRunning.WithLabelValues(task).Dec()
	service.schedulerTasks.WithLabelValues(task, status).Inc()
	service.schedulerDuration.WithLabelValues(task).Observe(elapsed.Seconds())
	service.schedulerLastRun.WithLabelValues(task).Set(float64(finished.Unix()))
}

// NormalizePath removes unbounded numeric and UUID path segments.
func NormalizePath(path string) string {
	parts := strings.Split(path, "/")
	for index := range parts {
		if dynamicPathPart.MatchString(parts[index]) {
			parts[index] = ":id"
		}
	}
	if strings.HasPrefix(path, "/api/v1/") {
		parts = strings.Split(strings.Join(parts, "/"), "/")
		parts[2] = "{api_version}"
	}
	return strings.Join(parts, "/")
}

// LokiStatus is the exact safe response object for the read-only Loki endpoint.
type LokiStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

// LokiDeliveryStatus returns a detached snapshot without probing the network.
func (service *Service) LokiDeliveryStatus() LokiStatus {
	service.lokiMu.RLock()
	defer service.lokiMu.RUnlock()
	status := LokiStatus{Enabled: service.lokiEnabled, State: service.lokiState, QueueDepth: service.lokiQueueDepth}
	if service.lokiLastSuccess != nil {
		lastSuccess := service.lokiLastSuccess.UTC()
		status.LastSuccessAt = &lastSuccess
	}
	if service.lokiLastFailureCode != nil {
		failureCode := *service.lokiLastFailureCode
		status.LastFailureCode = &failureCode
	}
	return status
}

// SetLokiDeliveryStatus records local delivery state without exposing error text.
func (service *Service) SetLokiDeliveryStatus(state string, queueDepth int, lastSuccess *time.Time, failureCode *string) {
	switch state {
	case "disabled", "idle", "sending", "error":
	default:
		state = "error"
	}
	if !service.lokiEnabled {
		state = "disabled"
	}
	if queueDepth < 0 {
		queueDepth = 0
	}
	service.lokiMu.Lock()
	defer service.lokiMu.Unlock()
	service.lokiState = state
	service.lokiQueueDepth = queueDepth
	if lastSuccess != nil {
		lastSuccessUTC := lastSuccess.UTC()
		lastSuccess = &lastSuccessUTC
	}
	if failureCode != nil {
		code := strings.Map(func(character rune) rune {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_' {
				return character
			}
			return -1
		}, strings.ToLower(*failureCode))
		if code == "" || len(code) > 64 {
			code = "delivery_error"
		}
		failureCode = &code
	}
	service.lokiLastSuccess = lastSuccess
	service.lokiLastFailureCode = failureCode
}

// ConfigureLokiEnabled updates the configured sink state during config reload.
func (service *Service) ConfigureLokiEnabled(enabled bool) {
	service.lokiMu.Lock()
	service.lokiEnabled = enabled
	if !enabled {
		service.lokiState = "disabled"
	} else if service.lokiState == "disabled" {
		service.lokiState = "error"
		failure := "delivery_unavailable"
		service.lokiLastFailureCode = &failure
	}
	service.lokiMu.Unlock()
}

// EncodeLokiStatus writes the safe status object as JSON.
func (service *Service) EncodeLokiStatus(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(service.LokiDeliveryStatus())
}
