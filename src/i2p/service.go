package i2p

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	bootstrapTimeout = 300 * time.Second
	startupTimeout   = 60 * time.Second
	signatureType    = 7
)

type Provider string

const (
	ProviderNone Provider = "none"
	ProviderI2PD Provider = "i2pd"
	ProviderSAM  Provider = "sam"
)

type Config struct {
	Enabled    bool
	Expose     bool
	Binary     string
	SAMAddress string
	ConfigDir  string
	DataDir    string
	LogDir     string
	OnState    func(state string, service *Service, err error)
}

type Service struct {
	provider       Provider
	address        string
	samAddress     string
	backend        net.Listener
	backendHTTP    *http.Server
	control        net.Conn
	forward        net.Conn
	command        *exec.Cmd
	commandDone    chan struct{}
	processErr     error
	serveDone      chan error
	connectionDone chan struct{}
	contextStops   []func() bool
	closeOnce      sync.Once
}

func (s *Service) Provider() Provider { return s.provider }

func (s *Service) Address() string { return s.address }

func (s *Service) ProcessExitError() error {
	if s.command == nil {
		return errors.New("managed i2pd process exited")
	}
	if s.processErr != nil {
		return fmt.Errorf("managed i2pd exited: %w", s.processErr)
	}
	return errors.New("managed i2pd exited with status 0")
}

func ResolveBinary(configured string) (string, error) {
	if configured != "" {
		path, err := exec.LookPath(configured)
		if err != nil {
			return "", fmt.Errorf("configured i2pd binary is unavailable")
		}
		return path, nil
	}
	locations := []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd"}
	if runtime.GOOS == "darwin" {
		locations = append(locations, "/opt/homebrew/bin/i2pd")
	}
	for _, candidate := range locations {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	path, err := exec.LookPath("i2pd")
	if err != nil {
		return "", errors.New("i2pd binary not found")
	}
	return path, nil
}

func Start(ctx context.Context, config Config, handler http.Handler) (*Service, error) {
	if !config.Enabled {
		return nil, errors.New("I2P is disabled")
	}
	if handler == nil {
		return nil, errors.New("I2P backend handler is required")
	}
	if !filepath.IsAbs(config.ConfigDir) || !filepath.IsAbs(config.DataDir) || !filepath.IsAbs(config.LogDir) {
		return nil, errors.New("I2P directories must be absolute paths")
	}
	service := &Service{serveDone: make(chan error, 1), connectionDone: make(chan struct{}, 1)}
	binary, binaryErr := ResolveBinary(config.Binary)
	var samAddress string
	if binaryErr == nil {
		service.provider = ProviderI2PD
		if config.OnState != nil {
			config.OnState("starting", service, nil)
		}
		var err error
		samAddress, err = startI2PD(ctx, config, binary, service)
		if err != nil {
			service.stopProcess()
			if config.OnState != nil {
				config.OnState("error", service, err)
			}
			return nil, err
		}
	} else {
		if strings.TrimSpace(config.SAMAddress) == "" {
			err := fmt.Errorf("no I2P provider: %w", binaryErr)
			if config.OnState != nil {
				config.OnState("no_provider", nil, err)
			}
			return nil, err
		}
		conn, reader, err := dialSAM(ctx, config.SAMAddress)
		if err != nil {
			err = fmt.Errorf("external SAM bridge is unavailable: %w", err)
			if config.OnState != nil {
				config.OnState("no_provider", nil, err)
			}
			return nil, err
		}
		_ = conn.Close()
		_ = reader
		service.provider = ProviderSAM
		samAddress = config.SAMAddress
		if config.OnState != nil {
			config.OnState("starting", service, nil)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		service.stopProcess()
		err = fmt.Errorf("bind I2P backend listener: %w", err)
		if config.OnState != nil {
			config.OnState("error", service, err)
		}
		return nil, err
	}
	service.backend = listener
	service.backendHTTP = &http.Server{Handler: stripI2PHeaders(handler), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	go func() { service.serveDone <- service.backendHTTP.Serve(listener) }()
	if config.OnState != nil {
		config.OnState("building", service, nil)
	}
	keysPath := filepath.Join(config.DataDir, "i2p", "site", "site-keys.dat")
	address, err := createSAMForward(ctx, samAddress, keysPath, listener.Addr().(*net.TCPAddr).Port, service)
	if err != nil {
		_ = service.Close()
		if config.OnState != nil {
			config.OnState("error", service, err)
		}
		return nil, err
	}
	service.address = address
	if err := writePublicAddress(filepath.Join(config.DataDir, "i2p", "site", "hostname"), []byte(address)); err != nil {
		_ = service.Close()
		if config.OnState != nil {
			config.OnState("error", service, err)
		}
		return nil, fmt.Errorf("persist I2P address: %w", err)
	}
	if config.OnState != nil {
		config.OnState("running", service, nil)
	}
	return service, nil
}

func startI2PD(ctx context.Context, config Config, binary string, service *Service) (string, error) {
	configDir := filepath.Join(config.ConfigDir, "i2p")
	dataDir := filepath.Join(config.DataDir, "i2p")
	if err := ensurePrivateDir(configDir); err != nil {
		return "", fmt.Errorf("create I2P configuration directory: %w", err)
	}
	if err := ensurePrivateDir(dataDir); err != nil {
		return "", fmt.Errorf("create I2P data directory: %w", err)
	}
	siteDir := filepath.Join(dataDir, "site")
	if err := ensurePrivateDir(siteDir); err != nil {
		return "", fmt.Errorf("create I2P site directory: %w", err)
	}
	if err := os.MkdirAll(config.LogDir, 0700); err != nil {
		return "", fmt.Errorf("create I2P log directory: %w", err)
	}
	certificatesDir := findCertificatesDir()
	if certificatesDir == "" {
		return "", errors.New("I2P reseed certificates are unavailable")
	}
	samListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("allocate I2P SAM port: %w", err)
	}
	samPort := samListener.Addr().(*net.TCPAddr).Port
	if err := samListener.Close(); err != nil {
		return "", err
	}
	confPath := filepath.Join(configDir, "i2pd.conf")
	logPath := filepath.Join(config.LogDir, "i2pd.log")
	tunConf := filepath.Join(configDir, "tunnels.conf")
	tunDir := filepath.Join(configDir, "tunnels.d")
	if err := writePrivateFile(confPath, []byte(renderI2PDConfig(samPort, logPath, certificatesDir))); err != nil {
		return "", err
	}
	if err := writePrivateFile(tunConf, nil); err != nil {
		return "", err
	}
	if err := ensurePrivateDir(tunDir); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(tunDir)
	if err != nil {
		return "", err
	}
	if len(entries) != 0 {
		return "", errors.New("I2P tunnels.d must remain empty for the managed eepsite")
	}
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	command := exec.Command(binary, "--conf", confPath, "--tunconf", tunConf, "--tunnelsdir", tunDir, "--datadir", dataDir, "--pidfile", pidPath)
	configureProcess(command)
	if err := command.Start(); err != nil {
		return "", fmt.Errorf("start managed i2pd: %w", err)
	}
	service.command = command
	service.commandDone = make(chan struct{})
	go func() {
		service.processErr = command.Wait()
		close(service.commandDone)
	}()
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(samPort))
	deadline := time.NewTimer(startupTimeout)
	defer deadline.Stop()
	for {
		conn, _, err := dialSAM(ctx, address)
		if err == nil {
			_ = conn.Close()
			return address, nil
		}
		select {
		case <-service.commandDone:
			return "", service.ProcessExitError()
		case <-ctx.Done():
			service.stopProcess()
			return "", ctx.Err()
		case <-deadline.C:
			service.stopProcess()
			return "", fmt.Errorf("managed i2pd SAM port did not become ready within 60 seconds; check %s", logPath)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func findCertificatesDir() string {
	for _, candidate := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"} {
		info, err := os.Stat(candidate)
		if err == nil && info.IsDir() {
			return candidate
		}
	}
	return ""
}

func renderI2PDConfig(samPort int, logPath, certificatesDir string) string {
	return fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\ncertsdir = %s\nlog = file\nlogfile = %s\nloglevel = warn\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", certificatesDir, logPath, samPort)
}

func writePrivateFile(path string, content []byte) error {
	return writeAtomicFile(path, content, 0600)
}

func writePublicAddress(path string, content []byte) error {
	return writeAtomicFile(path, content, 0644)
}

func writeAtomicFile(path string, content []byte, mode os.FileMode) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".i2p-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return nil
}

func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("I2P private path is not a regular directory: %s", path)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(path, 0700)
}

func createSAMForward(ctx context.Context, address, keysPath string, backendPort int, service *Service) (string, error) {
	control, reader, err := dialSAM(ctx, address)
	if err != nil {
		return "", fmt.Errorf("open I2P SAM control socket: %w", err)
	}
	service.control = control
	service.contextStops = append(service.contextStops, context.AfterFunc(ctx, func() { _ = control.Close() }))
	priv, err := loadOrCreateKey(control, reader, keysPath)
	if err != nil {
		return "", err
	}
	destination, err := decodeDestination(priv)
	if err != nil {
		return "", err
	}
	identifier := fmt.Sprintf("site-%d", os.Getpid())
	command := "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=3 outbound.length=3 inbound.quantity=5 outbound.quantity=5"
	var reply *samReply
	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 1 {
			identifier += "-retry"
		}
		reply, err = samCommand(control, reader, bootstrapTimeout, command, identifier, priv)
		if err != nil {
			return "", fmt.Errorf("SESSION CREATE failed: %w", err)
		}
		if reply.values["RESULT"] == "OK" {
			break
		}
		if reply.values["RESULT"] != "DUPLICATED_ID" || attempt == 1 {
			return "", fmt.Errorf("SESSION CREATE rejected: %s", reply.values["RESULT"])
		}
	}
	forward, forwardReader, err := dialSAM(ctx, address)
	if err != nil {
		return "", fmt.Errorf("open I2P SAM forward socket: %w", err)
	}
	service.contextStops = append(service.contextStops, context.AfterFunc(ctx, func() { _ = forward.Close() }))
	reply, err = samCommand(forward, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", identifier, backendPort)
	if err != nil || reply.values["RESULT"] != "OK" {
		_ = forward.Close()
		if err != nil {
			return "", fmt.Errorf("STREAM FORWARD failed: %w", err)
		}
		return "", fmt.Errorf("STREAM FORWARD rejected: %s", reply.values["RESULT"])
	}
	service.forward = forward
	service.samAddress = address
	go monitorSAMConnection(control, service.connectionDone)
	go monitorSAMConnection(forward, service.connectionDone)
	return b32Address(destination), nil
}

func probeSAM(ctx context.Context, address string) error {
	connection, reader, err := dialSAM(ctx, address)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	reply, err := samCommand(connection, reader, 5*time.Second, "QUIT")
	if err != nil {
		return err
	}
	if reply.topic != "QUIT" || reply.action != "REPLY" || reply.values["RESULT"] != "OK" {
		return errors.New("SAM liveness probe was rejected")
	}
	return nil
}

func monitorSAMConnection(connection net.Conn, done chan<- struct{}) {
	var buffer [1]byte
	_, _ = connection.Read(buffer[:])
	select {
	case done <- struct{}{}:
	default:
	}
}

func loadOrCreateKey(control net.Conn, reader *bufio.Reader, path string) (string, error) {
	if err := ensurePrivateDir(filepath.Dir(filepath.Dir(path))); err != nil {
		return "", err
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("invalid I2P destination key file %s", path)
		}
		value, readErr := os.ReadFile(path)
		if readErr != nil {
			return "", readErr
		}
		priv := string(value)
		if _, decodeErr := decodeDestination(priv); decodeErr != nil {
			return "", fmt.Errorf("invalid I2P destination key file %s: %w", path, decodeErr)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0600); err != nil {
				return "", err
			}
		}
		return priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	reply, err := samCommand(control, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", signatureType)
	if err != nil {
		return "", fmt.Errorf("DEST GENERATE failed: %w", err)
	}
	priv := reply.values["PRIV"]
	if _, err := decodeDestination(priv); err != nil {
		return "", errors.New("DEST GENERATE returned an invalid destination")
	}
	if err := writePrivateFile(path, []byte(priv)); err != nil {
		return "", fmt.Errorf("persist I2P destination key: %w", err)
	}
	return priv, nil
}

func stripI2PHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "x-i2p-") {
				r.Header.Del(key)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) Close() error {
	var result error
	s.closeOnce.Do(func() {
		shutdownDeadline := time.Now().Add(10 * time.Second)
		for _, stop := range s.contextStops {
			stop()
		}
		if s.forward != nil {
			result = errors.Join(result, s.forward.Close())
		}
		if s.control != nil {
			result = errors.Join(result, s.control.Close())
		}
		if s.backendHTTP != nil {
			remaining := time.Until(shutdownDeadline)
			if remaining < 0 {
				remaining = 0
			}
			ctx, cancel := context.WithTimeout(context.Background(), remaining)
			shutdownErr := s.backendHTTP.Shutdown(ctx)
			result = errors.Join(result, shutdownErr)
			cancel()
			if shutdownErr != nil && s.backend != nil {
				result = errors.Join(result, s.backend.Close())
			}
		} else if s.backend != nil {
			result = errors.Join(result, s.backend.Close())
		}
		s.stopProcessWithin(time.Until(shutdownDeadline))
	})
	return result
}

func (s *Service) stopProcess() {
	s.stopProcessWithin(10 * time.Second)
}

func (s *Service) stopProcessWithin(timeout time.Duration) {
	if s.command == nil || s.command.Process == nil || s.commandDone == nil {
		return
	}
	if timeout < 0 {
		timeout = 0
	}
	if err := terminateProcess(s.command.Process); err != nil {
		_ = s.command.Process.Kill()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.commandDone:
	case <-timer.C:
		_ = s.command.Process.Kill()
		<-s.commandDone
	}
}
