package tor

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"golang.org/x/net/proxy"
)

const (
	startupTimeout   = 60 * time.Second
	bootstrapTimeout = 180 * time.Second
	virtualPort      = 80
	maxCircuits      = 32
	circuitTimeout   = 60
	numIntroPoints   = 3
	maxStreams       = 100
	bandwidthRate    = "1 MB"
	bandwidthBurst   = "2 MB"
	monthlyBandwidth = "100 GB"
)

var (
	controlPortPattern   = regexp.MustCompile(`^PORT=127\.0\.0\.1:([0-9]{1,5})\n$`)
	onionHostnamePattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	ErrBinaryNotFound    = errors.New("tor binary not found")
)

type Config struct {
	Enabled    bool
	Binary     string
	UseNetwork bool
	ConfigDir  string
	DataDir    string
	Debug      bool
	OnStart    func(*Service)
	OnState    func(string, *Service, error)
}

type Service struct {
	cmd          *exec.Cmd
	control      *control.Conn
	events       chan control.Event
	done         chan struct{}
	waitErr      error
	stderr       *limitedBuffer
	mu           sync.RWMutex
	onionAddress string
	version      string
	bootstrap    int
	circuitReady bool
	backend      net.Listener
	dialer       proxy.ContextDialer
	config       Config
}

type limitedBuffer struct {
	mu   sync.Mutex
	data []byte
}

func (b *limitedBuffer) Write(value []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const limit = 64 << 10
	if len(value) >= limit {
		b.data = append(b.data[:0], value[len(value)-limit:]...)
		return len(value), nil
	}
	if len(b.data)+len(value) > limit {
		b.data = append(b.data[:0], b.data[len(b.data)+len(value)-limit:]...)
	}
	b.data = append(b.data, value...)
	return len(value), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.data))
}

func Start(ctx context.Context, config Config) (*Service, error) {
	if !config.Enabled {
		return nil, nil
	}
	binary, err := resolveBinary(config.Binary)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(config.ConfigDir) || !filepath.IsAbs(config.DataDir) {
		return nil, errors.New("tor config and data directories must be absolute")
	}
	if err := ensureDirectories(config); err != nil {
		return nil, err
	}
	backend, err := reserveBackendPort()
	if err != nil {
		return nil, err
	}
	backendPort := backend.Addr().(*net.TCPAddr).Port
	configPath := filepath.Join(config.ConfigDir, "tor", "torrc")
	dataDir := filepath.Join(config.DataDir, "tor")
	controlFile := filepath.Join(dataDir, "control_port")
	if err := writePrivateFile(configPath, []byte(renderTorrc(config, dataDir, controlFile, backendPort))); err != nil {
		_ = backend.Close()
		return nil, err
	}
	if err := os.Remove(controlFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = backend.Close()
		return nil, fmt.Errorf("remove stale Tor control-port file: %w", err)
	}
	service, err := spawn(ctx, binary, config, configPath, backend)
	if err != nil {
		return nil, err
	}
	if config.OnStart != nil {
		config.OnStart(service)
	}
	address, err := waitControlPort(ctx, service, controlFile, startupTimeout)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	service.control, err = dialControl(ctx, address)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	if err := service.control.Authenticate(""); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("authenticate to Tor control port: %w", err)
	}
	if err := backend.Close(); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("release reserved Tor backend port: %w", err)
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", backendPort))
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("bind Tor backend listener: %w", err)
	}
	service.backend = newProxyListener(listener)
	service.events = make(chan control.Event, 128)
	if err := service.control.AddEventListener(service.events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("subscribe to Tor events: %w", err)
	}
	go func() {
		_ = service.control.HandleEvents(ctx)
	}()
	if err := service.control.SetConf(control.NewKeyVal("DisableNetwork", "0")); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("enable Tor network: %w", err)
	}
	bootstrapCtx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer cancel()
	if err := service.waitForBootstrap(bootstrapCtx); err != nil {
		_ = service.Close()
		return nil, err
	}
	onionAddress, hostnameErr := waitHostname(bootstrapCtx, filepath.Join(config.DataDir, "tor", "site", "hostname"))
	err = hostnameErr
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	version, err := service.control.GetInfo("version")
	versionValue := ""
	if err == nil && len(version) > 0 {
		versionValue = version[0].Val
	}
	service.mu.Lock()
	service.onionAddress = onionAddress
	service.bootstrap = 100
	service.circuitReady = true
	service.version = versionValue
	service.mu.Unlock()
	if config.UseNetwork {
		service.dialer, err = service.socksDialer()
		if err != nil {
			_ = service.Close()
			return nil, fmt.Errorf("initialize Tor outbound SOCKS dialer: %w", err)
		}
	}
	return service, nil
}

func newProxyListener(listener net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener: listener,
		ConnPolicy: func(options proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if options.Upstream == nil {
				return proxyproto.REJECT, nil
			}
			address, _, err := net.SplitHostPort(options.Upstream.String())
			if err != nil {
				return proxyproto.REJECT, nil
			}
			peer, err := netip.ParseAddr(strings.Trim(address, "[]"))
			if err != nil || !peer.IsLoopback() {
				return proxyproto.REJECT, nil
			}
			return proxyproto.REQUIRE, nil
		},
	}
}

func resolveBinary(configured string) (string, error) {
	configured = strings.TrimSpace(configured)
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
			return "", fmt.Errorf("configured Tor binary is unavailable")
		}
		return configured, nil
	}
	for _, path := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor", `C:\Program Files\Tor\tor.exe`} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	if path, err := exec.LookPath("tor"); err == nil {
		return path, nil
	}
	return "", ErrBinaryNotFound
}

func ResolveBinary(configured string) (string, error) {
	return resolveBinary(configured)
}

type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	return e.Message
}

func ValidateConfig(ctx context.Context, config Config) []ValidationError {
	errorsFound := make([]ValidationError, 0)
	binary, err := resolveBinary(config.Binary)
	if err != nil {
		return append(errorsFound, ValidationError{Field: "binary", Message: err.Error()})
	}
	if !filepath.IsAbs(config.ConfigDir) {
		errorsFound = append(errorsFound, ValidationError{Field: "config_dir", Message: "tor config directory must be absolute"})
		return errorsFound
	}
	configPath := filepath.Join(config.ConfigDir, "tor", "torrc")
	info, err := os.Lstat(configPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return append(errorsFound, ValidationError{Field: "torrc", Message: "tor configuration file is unavailable"})
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output := &limitedBuffer{}
	command := exec.CommandContext(verifyCtx, binary, "--verify-config", "-f", configPath)
	command.Stdout = output
	command.Stderr = output
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(output.String())
		if message == "" {
			message = "tor rejected the generated configuration"
		}
		return append(errorsFound, ValidationError{Field: "torrc", Message: message})
	}
	return errorsFound
}

func ensureDirectories(config Config) error {
	for _, path := range []string{filepath.Join(config.ConfigDir, "tor"), filepath.Join(config.DataDir, "tor"), filepath.Join(config.DataDir, "tor", "site"), filepath.Join(config.DataDir, "tor", "vanity")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create private Tor directory: %w", err)
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tor directory is not a regular directory")
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0700); err != nil {
				return fmt.Errorf("secure private Tor directory: %w", err)
			}
		}
	}
	return nil
}

func reserveBackendPort() (net.Listener, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		selection, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return nil, fmt.Errorf("select Tor backend port: %w", err)
		}
		port := 64000 + selection.Int64()
		listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return listener, nil
		}
	}
	return nil, errors.New("no available Tor backend port in 64000-64999")
}

func renderTorrc(config Config, dataDir, controlFile string, backendPort int) string {
	socks := "SocksPort 0"
	if config.UseNetwork {
		socks = "SocksPort 127.0.0.1:auto"
	}
	return fmt.Sprintf("DataDirectory %s\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %s\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\n%s\nSafeLogging 1\nMaxCircuitDirtiness 600\nMaxClientCircuitsPending %d\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nBandwidthRate %s\nBandwidthBurst %s\nAccountingStart month 1 00:00\nAccountingMax %s\nExitRelay 0\nExitPolicy reject *:*\nORPort 0\nDirPort 0\nVanguardsLiteEnabled 1\nHiddenServiceSingleHopMode 0\nFetchDirInfoEarly 1\nFetchDirInfoExtraEarly 1\nDisableDebuggerAttachment 1\nHiddenServiceDir %s\nHiddenServiceVersion 3\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit 1\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\n", quoteTorPath(dataDir), quoteTorPath(controlFile), os.Getpid(), socks, maxCircuits, circuitTimeout, bandwidthRate, bandwidthBurst, monthlyBandwidth, quoteTorPath(filepath.Join(config.DataDir, "tor", "site")), numIntroPoints, maxStreams, virtualPort, backendPort)
}

func quoteTorPath(path string) string {
	path = strings.ReplaceAll(path, `\`, `\\`)
	path = strings.ReplaceAll(path, `"`, `\"`)
	return `"` + path + `"`
}

func writePrivateFile(path string, contents []byte) error {
	info, err := os.Lstat(path)
	if err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("tor file path is not a regular file")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect private Tor file: %w", err)
	}
	if err := os.WriteFile(path, contents, 0600); err != nil {
		return fmt.Errorf("write private Tor file: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("secure private Tor file: %w", err)
		}
	}
	return nil
}

func spawn(ctx context.Context, binary string, config Config, configPath string, reserved net.Listener) (*Service, error) {
	cmd := exec.CommandContext(ctx, binary, "-f", configPath)
	stderr := &limitedBuffer{}
	cmd.Stderr = stderr
	if config.Debug {
		cmd.Stdout = stderr
	} else {
		cmd.Stdout = io.Discard
	}
	if err := cmd.Start(); err != nil {
		_ = reserved.Close()
		return nil, fmt.Errorf("start dedicated Tor process: %w", err)
	}
	service := &Service{cmd: cmd, done: make(chan struct{}), stderr: stderr, backend: reserved, config: config}
	go func() {
		service.waitErr = cmd.Wait()
		close(service.done)
	}()
	return service, nil
}

func waitControlPort(ctx context.Context, service *Service, path string, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-service.done:
			return "", fmt.Errorf("tor exited before opening its control port: %s", service.failureText())
		default:
		}
		contents, err := os.ReadFile(path)
		if err == nil {
			if match := controlPortPattern.FindSubmatch(contents); match != nil {
				port, parseErr := strconv.Atoi(string(match[1]))
				if parseErr == nil && port > 0 && port <= 65535 {
					return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("tor control-port file was not ready: %s", service.failureText())
		case <-ticker.C:
		}
	}
}

func dialControl(ctx context.Context, address string) (*control.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to Tor control port: %w", err)
	}
	return control.NewConn(textproto.NewConn(connection)), nil
}

func waitHostname(ctx context.Context, path string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		contents, err := os.ReadFile(path)
		address := strings.TrimSpace(string(contents))
		if err == nil && onionHostnamePattern.MatchString(address) {
			return address, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("wait for Tor hidden-service hostname: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (s *Service) waitForBootstrap(ctx context.Context) error {
	phase, err := s.control.GetInfo("status/bootstrap-phase")
	if err == nil && len(phase) > 0 && strings.Contains(phase[0].Val, "PROGRESS=100") {
		s.bootstrap = 100
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Tor bootstrap: %w", ctx.Err())
		case event := <-s.events:
			status, ok := event.(*control.StatusEvent)
			if !ok || status.Action != "BOOTSTRAP" {
				continue
			}
			progress, parseErr := strconv.Atoi(status.Arguments["PROGRESS"])
			if parseErr != nil {
				continue
			}
			s.mu.Lock()
			s.bootstrap = progress
			s.mu.Unlock()
			if progress >= 100 {
				return nil
			}
		case <-s.done:
			return fmt.Errorf("tor exited while bootstrapping: %s", s.failureText())
		}
	}
}

func (s *Service) socksDialer() (proxy.ContextDialer, error) {
	listeners, err := s.control.GetInfo("net/listeners/socks")
	if err != nil || len(listeners) == 0 {
		return nil, fmt.Errorf("read Tor SOCKS listener: %w", err)
	}
	address := strings.TrimSpace(listeners[0].Val)
	if !strings.HasPrefix(address, "127.0.0.1:") {
		return nil, errors.New("tor SOCKS listener is not loopback")
	}
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("tor SOCKS dialer does not support contexts")
	}
	return contextDialer, nil
}

func (s *Service) BackendListener() net.Listener {
	return s.backend
}

func (s *Service) Running() bool {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *Service) PID() int {
	if !s.Running() {
		return 0
	}
	return s.cmd.Process.Pid
}

func (s *Service) OnionAddress() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.onionAddress
}

func (s *Service) BootstrapPercent() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bootstrap
}

func (s *Service) Version() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.version
}

func (s *Service) CircuitEstablished() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.circuitReady
}

func (s *Service) failureText() string {
	if message := s.stderr.String(); message != "" {
		return message
	}
	return "process exited"
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	if s.backend != nil {
		_ = s.backend.Close()
	}
	if s.control != nil {
		_ = s.control.Signal("SHUTDOWN")
		_ = s.control.Close()
	}
	if s.cmd == nil || s.cmd.Process == nil {
		return nil
	}
	select {
	case <-s.done:
		return nil
	case <-time.After(10 * time.Second):
	}
	if err := s.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	<-s.done
	return nil
}

func parseControlPort(contents []byte) (string, bool) {
	match := controlPortPattern.FindSubmatch(contents)
	if match == nil {
		return "", false
	}
	port, err := strconv.Atoi(string(match[1]))
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), true
}
