//go:build !windows

package pid

import "testing"

func TestApplicationContainerDetection(t *testing.T) {
	for _, test := range []struct {
		name, environment, cgroup string
		marker, want              bool
	}{
		{name: "docker env", environment: "docker", want: true},
		{name: "podman marker", marker: true, want: true},
		{name: "kubernetes cgroup", cgroup: "kubepods.slice", want: true},
		{name: "system container", environment: "lxc", cgroup: "lxc", want: false},
		{name: "bare host", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := applicationContainerFromHints(test.environment, test.marker, test.cgroup); got != test.want {
				t.Fatalf("applicationContainerFromHints() = %t, want %t", got, test.want)
			}
		})
	}
}
