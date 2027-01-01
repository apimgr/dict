package app

import "fmt"

var requiredStartupOrder = []string{
	"private-config",
	"instance-lock",
	"early-peek",
	"resolve-paths",
	"reset",
	"step-7b-update-recovery",
	"prepare-paths",
	"audit-and-prebind",
	"privilege-drop",
	"logging",
	"pid",
	"full-config",
}

type startupOrder struct {
	next int
}

func (order *startupOrder) advance(name string) error {
	if order.next >= len(requiredStartupOrder) || requiredStartupOrder[order.next] != name {
		return fmt.Errorf("startup order violation at %q", name)
	}
	order.next++
	return nil
}

func (order *startupOrder) complete() error {
	if order.next != len(requiredStartupOrder) {
		return fmt.Errorf("startup stopped after %q", requiredStartupOrder[order.next])
	}
	return nil
}
