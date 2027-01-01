package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
)

type systemCollector struct {
	mu      sync.RWMutex
	enabled bool
	dataDir string
	desc    []*prometheus.Desc
}

func newSystemCollector(enabled bool, dataDir string) *systemCollector {
	return &systemCollector{
		enabled: enabled,
		dataDir: dataDir,
		desc: []*prometheus.Desc{
			prometheus.NewDesc("dict_system_cpu_usage_percent", "Current CPU usage percentage.", nil, nil),
			prometheus.NewDesc("dict_system_memory_usage_percent", "Current memory usage percentage.", nil, nil),
			prometheus.NewDesc("dict_system_memory_used_bytes", "Memory currently in use.", nil, nil),
			prometheus.NewDesc("dict_system_memory_total_bytes", "Total system memory.", nil, nil),
			prometheus.NewDesc("dict_system_disk_usage_percent", "Disk usage percentage.", []string{"path"}, nil),
			prometheus.NewDesc("dict_system_disk_used_bytes", "Disk space used.", []string{"path"}, nil),
			prometheus.NewDesc("dict_system_disk_total_bytes", "Total disk space.", []string{"path"}, nil),
		},
	}
}

func (collector *systemCollector) configure(enabled bool, dataDir string) {
	collector.mu.Lock()
	collector.enabled = enabled
	collector.dataDir = dataDir
	collector.mu.Unlock()
}

func (collector *systemCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, descriptor := range collector.desc {
		ch <- descriptor
	}
}

func (collector *systemCollector) Collect(ch chan<- prometheus.Metric) {
	collector.mu.RLock()
	enabled, dataDir := collector.enabled, collector.dataDir
	collector.mu.RUnlock()
	if !enabled {
		return
	}
	if values, err := cpu.Percent(0, false); err == nil && len(values) > 0 {
		ch <- prometheus.MustNewConstMetric(collector.desc[0], prometheus.GaugeValue, values[0])
	}
	if memory, err := mem.VirtualMemory(); err == nil {
		ch <- prometheus.MustNewConstMetric(collector.desc[1], prometheus.GaugeValue, memory.UsedPercent)
		ch <- prometheus.MustNewConstMetric(collector.desc[2], prometheus.GaugeValue, float64(memory.Used))
		ch <- prometheus.MustNewConstMetric(collector.desc[3], prometheus.GaugeValue, float64(memory.Total))
	}
	if dataDir == "" {
		return
	}
	if usage, err := disk.Usage(dataDir); err == nil {
		ch <- prometheus.MustNewConstMetric(collector.desc[4], prometheus.GaugeValue, usage.UsedPercent, dataDir)
		ch <- prometheus.MustNewConstMetric(collector.desc[5], prometheus.GaugeValue, float64(usage.Used), dataDir)
		ch <- prometheus.MustNewConstMetric(collector.desc[6], prometheus.GaugeValue, float64(usage.Total), dataDir)
	}
}
