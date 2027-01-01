package app

import (
	"testing"

	"github.com/apimgr/dict/src/config"
)

func TestBlocklistUpdateSchedulerHonorsFeatureSetting(t *testing.T) {
	settings := config.Defaults()
	find := func(values config.Values) bool {
		for _, task := range schedulerTaskDefinitions(nil, values, nil, t.TempDir()) {
			if task.ID == "blocklist_update" {
				return task.Enabled && task.Handler != nil && task.Expression != ""
			}
		}
		return false
	}
	if !find(settings) {
		t.Fatal("enabled blocklist_update task with a complete handler is required")
	}
	settings["security"].(map[string]any)["blocklists"].(map[string]any)["enabled"] = false
	if find(settings) {
		t.Fatal("disabled blocklists left recurring refresh enabled")
	}
}
