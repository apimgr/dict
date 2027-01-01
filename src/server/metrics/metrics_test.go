package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSchedulerMetricsExposeExecutionLifecycle(t *testing.T) {
	service := New(Settings{})
	finished := time.Unix(1_700_000_000, 0).UTC()
	service.SchedulerTaskStarted("backup")
	if got := metricsText(t, service); !strings.Contains(got, `dict_scheduler_tasks_running{task="backup"} 1`) {
		t.Fatalf("running task gauge missing active execution: %s", got)
	}
	service.SchedulerTaskFinished("backup", "success", 150*time.Millisecond, finished)
	service.SchedulerTaskStarted("backup")
	service.SchedulerTaskFinished("backup", "failed", 2*time.Second, finished.Add(time.Second))
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_scheduler_tasks_total{status="success",task="backup"} 1`,
		`dict_scheduler_tasks_total{status="error",task="backup"} 1`,
		`dict_scheduler_tasks_running{task="backup"} 0`,
		`dict_scheduler_task_duration_seconds_count{task="backup"} 2`,
		`dict_scheduler_last_run_timestamp{task="backup"} 1.700000001e+09`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("scheduler metrics omitted %q", want)
		}
	}
}

func TestSystemMetricsRespectConfiguration(t *testing.T) {
	disabled := New(Settings{IncludeSystem: false, DataDir: "."})
	if output := metricsText(t, disabled); strings.Contains(output, "dict_system_") {
		t.Fatalf("system metrics exposed while disabled: %s", output)
	}

	enabled := New(Settings{IncludeSystem: true, DataDir: "."})
	output := metricsText(t, enabled)
	for _, name := range []string{
		"dict_system_cpu_usage_percent",
		"dict_system_memory_usage_percent",
		"dict_system_memory_used_bytes",
		"dict_system_memory_total_bytes",
		`dict_system_disk_usage_percent{path="."}`,
		`dict_system_disk_used_bytes{path="."}`,
		`dict_system_disk_total_bytes{path="."}`,
	} {
		if !strings.Contains(output, name) {
			t.Errorf("system metrics omitted %q", name)
		}
	}

	enabled.ConfigureSystem(false, ".")
	if output := metricsText(t, enabled); strings.Contains(output, "dict_system_") {
		t.Fatalf("system metrics exposed after runtime disable: %s", output)
	}
}

func TestRuntimeMetricsCanBeReloaded(t *testing.T) {
	service := New(Settings{IncludeRuntime: true})
	if output := metricsText(t, service); !strings.Contains(output, "dict_go_goroutines") {
		t.Fatal("runtime metrics missing while enabled")
	}
	service.ConfigureRuntime(false)
	if output := metricsText(t, service); strings.Contains(output, "dict_go_goroutines") {
		t.Fatal("runtime metrics exposed while disabled")
	}
	service.ConfigureRuntime(true)
	if output := metricsText(t, service); !strings.Contains(output, "dict_go_goroutines") {
		t.Fatal("runtime metrics missing after re-enable")
	}
}

func TestHistogramBucketsCanBeReloadedAndInvalidValuesFallBack(t *testing.T) {
	service := New(Settings{})
	service.ConfigureBuckets([]float64{0.2, 1}, []float64{10, 100})
	service.Observe("GET", "/", http.StatusOK, 100*time.Millisecond, 20, 50)
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_http_request_duration_seconds_bucket{method="GET",path="/",le="0.2"} 1`,
		`dict_http_request_size_bytes_bucket{method="GET",path="/",le="10"} 0`,
		`dict_http_request_size_bytes_bucket{method="GET",path="/",le="100"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("configured histogram omitted %q", want)
		}
	}
	service.ConfigureBuckets([]float64{1, 0.1}, []float64{-1})
	service.Observe("GET", "/", http.StatusOK, 250*time.Millisecond, 20, 50)
	if output := metricsText(t, service); !strings.Contains(output, `dict_http_request_duration_seconds_bucket{method="GET",path="/",le="0.001"}`) {
		t.Fatal("invalid histogram buckets did not fall back to the defaults")
	}
}

func TestSQLiteWriteMetricsExposeRetriesAndAcquisitionWait(t *testing.T) {
	service := New(Settings{})
	service.DatabaseBusyRetry()
	service.DatabaseWriteWait(25 * time.Millisecond)
	output := metricsText(t, service)
	for _, want := range []string{
		"dict_db_busy_total 1",
		"dict_db_write_wait_seconds_count 1",
		"dict_db_write_wait_seconds_sum 0.025",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("database metrics omitted %q: %s", want, output)
		}
	}
}

func TestDatabaseQueryMetricsBoundLabelsAndClassifyErrors(t *testing.T) {
	service := New(Settings{})
	service.DatabaseQuery("insert", "app_secrets", 3*time.Millisecond, "")
	service.DatabaseQuery("select", "missing_table", time.Millisecond, "other")
	service.DatabaseQuery("unexpected", "bad;label", time.Millisecond, "timeout")
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_db_queries_total{operation="insert",table="app_secrets"} 1`,
		`dict_db_query_duration_seconds_count{operation="insert",table="app_secrets"} 1`,
		`dict_db_errors_total{error_type="other",operation="select"} 1`,
		`dict_db_queries_total{operation="select",table="other"} 1`,
		`dict_db_errors_total{error_type="timeout",operation="select"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("database metrics omitted %q: %s", want, output)
		}
	}
}

func TestCacheHitAndMissMetricsUseCachePurposeLabel(t *testing.T) {
	service := New(Settings{})
	service.CacheHit("items")
	service.CacheMiss("items")
	service.CacheEviction("items")
	service.CacheSize("items", 3, 17)
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_cache_hits_total{cache="items"} 1`,
		`dict_cache_misses_total{cache="items"} 1`,
		`dict_cache_evictions_total{cache="items"} 1`,
		`dict_cache_size{cache="items"} 3`,
		`dict_cache_bytes{cache="items"} 17`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("cache metrics omitted %q", want)
		}
	}
}

func TestActiveOwnerTokenGaugeAlwaysEmitsBothKinds(t *testing.T) {
	service := New(Settings{})
	initial := metricsText(t, service)
	for _, want := range []string{
		`dict_owner_tokens_active{kind="primary"} 0`,
		`dict_owner_tokens_active{kind="linked"} 0`,
	} {
		if !strings.Contains(initial, want) {
			t.Errorf("initial owner token metrics omitted %q", want)
		}
	}
	service.SetActiveOwnerTokens(2, 3)
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_owner_tokens_active{kind="primary"} 2`,
		`dict_owner_tokens_active{kind="linked"} 3`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("active owner token metrics omitted %q", want)
		}
	}
}

func TestAuthenticationAttemptMetricsUseBoundedLabels(t *testing.T) {
	service := New(Settings{})
	service.AuthAttempt("owner_token", "success")
	service.AuthAttempt("owner_token", "failed")
	service.AuthAttempt("untrusted-method", "unexpected")
	output := metricsText(t, service)
	for _, want := range []string{
		`dict_auth_attempts_total{method="owner_token",status="success"} 1`,
		`dict_auth_attempts_total{method="owner_token",status="failed"} 1`,
		`dict_auth_attempts_total{method="other",status="failed"} 1`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("authentication metrics omitted %q", want)
		}
	}
}

func metricsText(t *testing.T, service *Service) string {
	t.Helper()
	response := httptest.NewRecorder()
	service.Handler().ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
	if response.Code != 200 {
		t.Fatalf("metrics handler status = %d", response.Code)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
