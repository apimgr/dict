package i2p

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Runtime struct {
	config     Config
	desired    Config
	updates    chan Config
	mu         sync.RWMutex
	service    *Service
	starting   bool
	recover    chan struct{}
	regenerate chan struct{}
}

func NewRuntime(config Config) *Runtime {
	return &Runtime{
		config: config, desired: config, updates: make(chan Config, 1), recover: make(chan struct{}, 1),
		regenerate: make(chan struct{}, 1),
	}
}

func (r *Runtime) UpdateConfig(config Config) {
	r.mu.Lock()
	if sameConfig(r.desired, config) {
		r.mu.Unlock()
		return
	}
	r.desired = config
	select {
	case r.updates <- config:
	default:
		select {
		case <-r.updates:
		default:
		}
		r.updates <- config
	}
	r.mu.Unlock()
}

func sameConfig(left, right Config) bool {
	return left.Enabled == right.Enabled && left.Expose == right.Expose && left.Binary == right.Binary &&
		left.SAMAddress == right.SAMAddress && left.ConfigDir == right.ConfigDir && left.DataDir == right.DataDir && left.LogDir == right.LogDir
}

func (r *Runtime) Address() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.service == nil {
		return ""
	}
	return r.service.Address()
}

func (r *Runtime) HealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.RLock()
	config := r.desired
	service := r.service
	starting := r.starting
	r.mu.RUnlock()
	if !config.Enabled || starting {
		return nil
	}
	unhealthy := service == nil
	if service != nil {
		select {
		case <-service.commandDone:
			unhealthy = true
		case <-service.connectionDone:
			unhealthy = true
		default:
		}
		if !unhealthy && service.provider == ProviderSAM {
			probeContext, cancel := context.WithTimeout(ctx, 5*time.Second)
			unhealthy = probeSAM(probeContext, service.samAddress) != nil
			cancel()
		}
	}
	if unhealthy {
		select {
		case r.recover <- struct{}{}:
		default:
		}
	}
	return nil
}

func (r *Runtime) RegenerateAddress(ctx context.Context) error {
	if ctx == nil {
		return errors.New("I2P regeneration context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.RLock()
	enabled := r.desired.Enabled
	r.mu.RUnlock()
	if !enabled {
		return errors.New("I2P is disabled")
	}
	select {
	case r.regenerate <- struct{}{}:
	default:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func removeSiteData(dataDir string) error {
	if !filepath.IsAbs(dataDir) {
		return errors.New("I2P data directory must be an absolute path")
	}
	root := filepath.Clean(dataDir)
	siteDir := filepath.Join(root, "i2p", "site")
	relative, err := filepath.Rel(root, siteDir)
	if err != nil || relative != filepath.Join("i2p", "site") {
		return errors.New("I2P site directory is outside the data directory")
	}
	for _, directory := range []string{root, filepath.Join(root, "i2p"), siteDir} {
		info, err := os.Lstat(directory)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect I2P site directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("I2P site path is not a regular directory: %s", directory)
		}
	}
	if err := os.RemoveAll(siteDir); err != nil {
		return fmt.Errorf("remove I2P site directory: %w", err)
	}
	return nil
}

func (r *Runtime) Run(ctx context.Context, handler http.Handler) {
	delays := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second, 120 * time.Second, 300 * time.Second}
	for attempt := 0; ctx.Err() == nil; {
		if !r.config.Enabled {
			r.notify("disabled", nil, nil)
			select {
			case <-ctx.Done():
				return
			case <-r.regenerate:
			case r.config = <-r.updates:
				attempt = 0
				continue
			}
		}

		startContext, cancelStart := context.WithCancel(ctx)
		r.setStarting(true)
		type startResult struct {
			service *Service
			err     error
		}
		result := make(chan startResult, 1)
		go func(current Config) {
			service, err := Start(startContext, current, handler)
			result <- startResult{service: service, err: err}
		}(r.config)
		var service *Service
		var startErr error
		select {
		case <-ctx.Done():
			cancelStart()
			r.setStarting(false)
			started := <-result
			if started.service != nil {
				_ = started.service.Close()
			}
			return
		case updated := <-r.updates:
			cancelStart()
			r.setStarting(false)
			started := <-result
			if started.service != nil {
				_ = started.service.Close()
			}
			r.config = updated
			r.setService(nil)
			attempt = 0
			continue
		case started := <-result:
			r.setStarting(false)
			service, startErr = started.service, started.err
			if startErr != nil {
				cancelStart()
			}
		}

		noProvider := false
		managedSAMTimeout := false
		if startErr != nil {
			noProvider = strings.Contains(startErr.Error(), "no I2P provider") || strings.Contains(startErr.Error(), "external SAM bridge is unavailable")
			managedSAMTimeout = strings.Contains(startErr.Error(), "managed i2pd SAM port did not become ready")
			if noProvider {
				attempt = 0
			}
		} else {
			r.setService(service)
			attempt = 0
			probeTicker := time.NewTicker(30 * time.Second)
			probeFailures := 0
			stopReason := errors.New("I2P provider or backend stopped")
			reconfigured := false
			regenerated := false
		serviceLoop:
			for {
				select {
				case <-ctx.Done():
					probeTicker.Stop()
					cancelStart()
					_ = service.Close()
					r.setService(nil)
					return
				case serveErr := <-service.serveDone:
					if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
						stopReason = serveErr
					}
					cancelStart()
					_ = service.Close()
					goto stopped
				case <-service.commandDone:
					stopReason = service.ProcessExitError()
					cancelStart()
					_ = service.Close()
					goto stopped
				case <-service.connectionDone:
					cancelStart()
					_ = service.Close()
					goto stopped
				case <-r.recover:
					stopReason = errors.New("scheduled I2P health check requested provider recovery")
					cancelStart()
					_ = service.Close()
					goto stopped
				case <-r.regenerate:
					r.notify("starting", service, nil)
					cancelStart()
					_ = service.Close()
					r.setService(nil)
					if err := removeSiteData(r.config.DataDir); err != nil {
						r.notify("error", service, err)
					}
					regenerated = true
					break serviceLoop
				case updated := <-r.updates:
					cancelStart()
					_ = service.Close()
					r.setService(nil)
					r.config = updated
					attempt = 0
					reconfigured = true
					break serviceLoop
				case <-probeTicker.C:
					if service.provider == ProviderSAM {
						probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
						probeErr := probeSAM(probeCtx, service.samAddress)
						cancel()
						if probeErr != nil {
							probeFailures++
						} else {
							probeFailures = 0
						}
						if probeFailures >= 3 {
							cancelStart()
							_ = service.Close()
							goto stopped
						}
					}
				}
			}
		stopped:
			probeTicker.Stop()
			cancelStart()
			if reconfigured {
				continue
			}
			if regenerated {
				continue
			}
			r.setService(nil)
			r.notify("error", service, stopReason)
		}

		if ctx.Err() != nil {
			cancelStart()
			return
		}
		cancelStart()
		delay := delays[len(delays)-1]
		if noProvider {
			delay = 10 * time.Minute
		} else if managedSAMTimeout {
			restarts := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
			if attempt < len(restarts) {
				delay = restarts[attempt]
			} else {
				delay = 10 * time.Minute
			}
		} else if attempt < len(delays) {
			delay = delays[attempt]
		}
		attempt++
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case updated := <-r.updates:
			timer.Stop()
			r.config = updated
			attempt = 0
			continue
		case <-r.recover:
			timer.Stop()
			attempt = 0
			continue
		case <-r.regenerate:
			timer.Stop()
			if err := removeSiteData(r.config.DataDir); err != nil && r.config.OnState != nil {
				r.config.OnState("error", nil, err)
			}
			attempt = 0
			continue
		case <-timer.C:
		}
		continue

	}
}

func (r *Runtime) setService(service *Service) {
	r.mu.Lock()
	r.service = service
	r.starting = false
	r.mu.Unlock()
}

func (r *Runtime) setStarting(starting bool) {
	r.mu.Lock()
	r.starting = starting
	r.mu.Unlock()
}

func (r *Runtime) notify(state string, service *Service, err error) {
	if r.config.OnState != nil {
		r.config.OnState(state, service, err)
	}
}
