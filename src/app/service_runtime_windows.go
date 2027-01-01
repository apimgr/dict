//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"log"

	"golang.org/x/sys/windows/svc"

	"github.com/apimgr/dict/src/config"
)

type windowsServiceRuntime struct {
	run func(context.Context) error
	cfg config.ServerConfig
}

func runPlatformService(ctx context.Context, cfg config.ServerConfig) error {
	if err := configureServiceIdentity(cfg.Metadata); err != nil {
		return err
	}
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isService {
		return runWithContext(ctx, cfg)
	}
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	return svc.Run(identity.name, windowsServiceRuntime{cfg: cfg})
}

func (service windowsServiceRuntime) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := service.run
	if run == nil {
		run = func(ctx context.Context) error { return runWithContext(ctx, service.cfg) }
	}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx)
	}()
	status := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	statuses <- status
	for {
		select {
		case err := <-done:
			return windowsServiceExit(err)
		case request, ok := <-requests:
			if !ok {
				cancel()
				return windowsServiceExit(<-done)
			}
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- status
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending, WaitHint: 30_000}
				cancel()
				return windowsServiceExit(<-done)
			default:
				log.Printf("WARN: unsupported Windows service control %d", request.Cmd)
			}
		}
	}
}

func windowsServiceExit(err error) (bool, uint32) {
	if err == nil {
		return false, 0
	}
	if errors.Is(err, errServerUpdateRestarted) {
		return false, 75
	}
	log.Printf("ERROR: Windows service stopped: %v", err)
	return false, uint32(exitCode(err))
}
