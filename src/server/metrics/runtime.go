package metrics

import (
	"runtime"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type runtimeCollector struct {
	mu      sync.RWMutex
	enabled bool
	desc    []*prometheus.Desc
}

func newRuntimeCollector(enabled bool) *runtimeCollector {
	return &runtimeCollector{
		enabled: enabled,
		desc: []*prometheus.Desc{
			prometheus.NewDesc("dict_go_goroutines", "Current number of goroutines.", nil, nil),
			prometheus.NewDesc("dict_go_mem_alloc_bytes", "Bytes allocated and in use on the heap.", nil, nil),
			prometheus.NewDesc("dict_go_mem_sys_bytes", "Total bytes obtained from the system.", nil, nil),
			prometheus.NewDesc("dict_go_gc_runs_total", "Total garbage collection runs.", nil, nil),
			prometheus.NewDesc("dict_go_gc_pause_total_seconds", "Total time spent in garbage collection pauses.", nil, nil),
		},
	}
}

func (collector *runtimeCollector) configure(enabled bool) {
	collector.mu.Lock()
	collector.enabled = enabled
	collector.mu.Unlock()
}

func (collector *runtimeCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, descriptor := range collector.desc {
		ch <- descriptor
	}
}

func (collector *runtimeCollector) Collect(ch chan<- prometheus.Metric) {
	collector.mu.RLock()
	enabled := collector.enabled
	collector.mu.RUnlock()
	if !enabled {
		return
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	values := []float64{
		float64(runtime.NumGoroutine()),
		float64(stats.Alloc),
		float64(stats.Sys),
		float64(stats.NumGC),
		float64(stats.PauseTotalNs) / float64(time.Second),
	}
	for index, value := range values {
		kind := prometheus.GaugeValue
		if index >= 3 {
			kind = prometheus.CounterValue
		}
		ch <- prometheus.MustNewConstMetric(collector.desc[index], kind, value)
	}
}
