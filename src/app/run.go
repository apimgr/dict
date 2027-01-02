package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	"github.com/apimgr/dict/src/acme"
	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/blocklist"
	"github.com/apimgr/dict/src/cache"
	commonbanner "github.com/apimgr/dict/src/common/banner"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/common/theme"
	"github.com/apimgr/dict/src/common/timestamp"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/geoip"
	"github.com/apimgr/dict/src/i2p"
	"github.com/apimgr/dict/src/mode"
	"github.com/apimgr/dict/src/notify"
	"github.com/apimgr/dict/src/pid"
	"github.com/apimgr/dict/src/remotelog"
	"github.com/apimgr/dict/src/scheduler"
	"github.com/apimgr/dict/src/securitylog"
	"github.com/apimgr/dict/src/server"
	"github.com/apimgr/dict/src/server/banner"
	appsignal "github.com/apimgr/dict/src/signal"
	"github.com/apimgr/dict/src/svcmgr"
	"github.com/apimgr/dict/src/tor"
)

var (
	i2pAddressPattern         = regexp.MustCompile(`^[a-z2-7]{52}\.b32\.i2p$`)
	onionAddressPattern       = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	auditCredentialPattern    = regexp.MustCompile(`(?i)\b(adm|own|mtr)_[A-Za-z0-9]{32}\b`)
	auditAssignmentPattern    = regexp.MustCompile(`(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)([^\s,;]+)`)
	auditEmailPattern         = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)
	auditURLCredentialPattern = regexp.MustCompile(`(?i)(://)[^/@\s]+@`)
	auditBearerPattern        = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~-]+`)
)

type swappableHTTPHandler struct {
	mu      sync.RWMutex
	handler http.Handler
}

type tlsCertificateSwitch struct {
	mu         sync.RWMutex
	challenges *acme.Challenges
	fallback   *tls.Certificate
}

type securityReportNotifier struct {
	sender          server.ContactMailSender
	configDirectory string
	encryptionKey   []byte
	appName         string
	appURL          string
}

func (s *tlsCertificateSwitch) Set(certificate tls.Certificate) {
	s.mu.Lock()
	s.fallback = &certificate
	s.mu.Unlock()
}

func (s *tlsCertificateSwitch) Current() (tls.Certificate, bool) {
	if s == nil {
		return tls.Certificate{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.fallback == nil || len(s.fallback.Certificate) == 0 {
		return tls.Certificate{}, false
	}
	return *s.fallback, true
}

func (s *tlsCertificateSwitch) ReplaceIfCurrent(previous, next tls.Certificate) bool {
	if len(previous.Certificate) == 0 || len(next.Certificate) == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fallback == nil || len(s.fallback.Certificate) == 0 || !reflect.DeepEqual(s.fallback.Certificate[0], previous.Certificate[0]) {
		return false
	}
	s.fallback = &next
	return true
}

func (s *tlsCertificateSwitch) Config(minimumVersion uint16) *tls.Config {
	return &tls.Config{
		MinVersion: minimumVersion,
		NextProtos: []string{"h2", "http/1.1", "acme-tls/1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.challenges.TLSCertificate(hello, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				s.mu.RLock()
				certificate := s.fallback
				s.mu.RUnlock()
				if certificate == nil {
					return nil, errors.New("HTTPS certificate is not ready")
				}
				return certificate, nil
			})
		},
	}
}

func (h *swappableHTTPHandler) Set(handler http.Handler) {
	h.mu.Lock()
	h.handler = handler
	h.mu.Unlock()
}

func (h *swappableHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	handler := h.handler
	h.mu.RUnlock()
	if handler == nil {
		http.NotFound(w, r)
		return
	}
	handler.ServeHTTP(w, r)
}

type usageError struct {
	message string
}

func (e usageError) Error() string { return e.message }

type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string { return e.err.Error() }
func (e exitError) Unwrap() error { return e.err }

// Run starts the server application with parsed process configuration.
func Run(parent context.Context, cfg config.ServerConfig) error {
	if cfg.Metadata.Version != "" {
		Version = cfg.Metadata.Version
	}
	if cfg.Metadata.CommitID != "" {
		CommitID = cfg.Metadata.CommitID
	}
	if cfg.Metadata.BuildEpoch != "" {
		BuildEpoch = cfg.Metadata.BuildEpoch
	}
	if cfg.Metadata.OfficialSite != "" {
		OfficialSite = cfg.Metadata.OfficialSite
	}
	if cfg.Maintenance == "setup" {
		return runSetupMaintenance(cfg, svcmgr.IsElevated())
	}
	return runPlatformService(parent, cfg)
}

// ExitCode returns the process status for a server application failure.
func ExitCode(err error) int {
	var exit exitError
	if errors.As(err, &exit) {
		return exit.code
	}
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	var configUsage config.UsageError
	if errors.As(err, &configUsage) {
		return 2
	}
	return 1
}

func exitCode(err error) int {
	return ExitCode(err)
}

// IsRestarted reports whether a supervised server update completed its restart.
func IsRestarted(err error) bool {
	return errors.Is(err, errServerUpdateRestarted)
}

func serverUpdateRestartExit(requested bool) error {
	if !requested {
		return nil
	}
	return exitError{code: 75, err: errors.New("verified server update is staged for supervised restart")}
}

func serverShutdownReason(updateRestart bool) string {
	if updateRestart {
		return "update restart"
	}
	return "signal"
}

func canRecoverPendingServerUpdate(goos string, startedElevated, ownsInstall bool) bool {
	if goos == "windows" {
		return ownsInstall
	}
	return startedElevated || ownsInstall
}

func openStartupLog(paths config.Paths) (*os.File, error) {
	path, err := config.SafeFilePath(paths.Log, "server.log")
	if err != nil {
		return nil, fmt.Errorf("resolve startup log path: %w", err)
	}
	mode := os.FileMode(0600)
	if paths.System {
		mode = 0644
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, mode)
	if err != nil {
		return nil, fmt.Errorf("open startup log: %w", err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("set startup log permissions: %w", err)
	}
	return file, nil
}

func openConfiguredServerLog(settings config.Values, logDirectory string) (*securitylog.Logger, error) {
	path, err := config.SafeFilePath(logDirectory, "server.log")
	if err != nil {
		return nil, fmt.Errorf("resolve server log path: %w", err)
	}
	logger, err := securitylog.Open(securitylog.Options{
		Path: path, Format: "text", Rotate: settings.String("logging.rotate", "weekly,50MB"),
		Keep: configuredLogRetention(settings, "logging.retention"), Compress: settings.Bool("logging.compress", false),
		AppName: projectNameFromExecutable(os.Args[0]),
	})
	if err != nil {
		return nil, fmt.Errorf("open server log: %w", err)
	}
	return logger, nil
}

func openExistingUpdateAuditLogger(logDirectory string) (*auditlog.Logger, error) {
	path := filepath.Join(logDirectory, "audit.log")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect update audit log: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("update audit log is not a regular file")
	}
	logger, err := auditlog.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open update audit log: %w", err)
	}
	return logger, nil
}

func runStartupUpdateStep(executable string, paths config.Paths, startedElevated bool, runningVersion, attempt, branch string) (string, bool, bool, error) {
	if executable == "" {
		return "", false, false, errors.New("installed server path is unavailable")
	}
	pendingPath := executable + ".update-pending.json"
	_, pendingErr := os.Lstat(pendingPath)
	pendingExists := pendingErr == nil
	if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
		return attempt, false, false, fmt.Errorf("inspect pending server update: %w", pendingErr)
	}
	markerConsumed := false
	if pendingExists {
		record, err := readPendingServerUpdate(pendingPath, currentStagedUpdateOwner())
		if err != nil {
			return attempt, false, false, fmt.Errorf("read pending server update: %w", err)
		}
		if record.AttemptedVersion == runningVersion && record.Attempt == runningVersion && record.InstallPath == executable {
			if attempt == "" {
				consumed, consumeErr := consumeServerUpdateAttemptMarker(paths.Data, runningVersion)
				if consumeErr != nil {
					return attempt, false, false, fmt.Errorf("consume server update attempt marker: %w", consumeErr)
				}
				if consumed {
					attempt = runningVersion
					markerConsumed = true
				}
			}
			if matchingServerUpdateAttempt(attempt, runningVersion) {
				log.Printf("INFO: matching server update attempt %s", attempt)
			}
		} else if attempt != "" {
			log.Printf("WARN: ignoring server update attempt marker without a matching pending record")
			attempt = ""
		}
	} else if attempt != "" {
		log.Printf("WARN: ignoring server update attempt marker without a pending record")
		attempt = ""
	}

	stagedPath := filepath.Join(paths.Data, "update", "dict.new")
	stagedExists := false
	if startedElevated && goruntime.GOOS != "windows" {
		if _, err := os.Lstat(stagedPath); err == nil {
			stagedExists = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return attempt, markerConsumed, false, fmt.Errorf("inspect staged server update: %w", err)
		}
	}
	stagedOwner := currentStagedUpdateOwner()
	if startedElevated && goruntime.GOOS != "windows" && (pendingExists || stagedExists) {
		owner, err := serviceStagedUpdateOwner()
		if err != nil {
			return attempt, markerConsumed, false, err
		}
		stagedOwner = owner
	}
	ownsInstall := validateManualServerInstall(executable) == nil
	canRecover := canRecoverPendingServerUpdate(goruntime.GOOS, startedElevated, ownsInstall)
	candidateAttempt := pendingExists && matchingServerUpdateAttempt(attempt, runningVersion)
	shouldRecover := pendingExists && canRecover && !candidateAttempt
	shouldApply := stagedExists && !candidateAttempt
	if shouldRecover || shouldApply {
		logger, err := openExistingUpdateAuditLogger(paths.Log)
		if err != nil {
			return attempt, markerConsumed, false, err
		}
		if shouldRecover {
			restarted, err := recoverPendingServerUpdate(executable, paths.Data, runningVersion, attempt, stagedOwner, logger)
			if err != nil {
				return attempt, markerConsumed, false, err
			}
			if restarted {
				return attempt, markerConsumed, true, nil
			}
		}
		if shouldApply {
			updateContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			restarted, err := applyStagedServerRelease(updateContext, nil, executable, paths.Data, canonicalServerUpdateChannel(branch), stagedOwner, logger)
			cancel()
			if err != nil {
				return attempt, markerConsumed, false, err
			}
			if restarted {
				return attempt, markerConsumed, true, nil
			}
		}
	}
	return attempt, markerConsumed, false, nil
}

func runWithContext(parent context.Context, cfg config.ServerConfig) error {
	return run(parent, cfg, nil, nil, nil)
}

func run(parent context.Context, cfg config.ServerConfig, httpListener, dictListener net.Listener, ready chan<- struct{}) error {
	if err := configureServiceIdentity(cfg.Metadata); err != nil {
		return err
	}
	var flushRemoteLogs func()
	defer func() {
		if flushRemoteLogs != nil {
			flushRemoteLogs()
		}
	}()
	startedElevated := processIsRoot() && cfg.Paths.System
	updateAttempt := os.Getenv("DICT_UPDATE_ATTEMPT")
	updateAttemptFromMarker := false
	if !matchingServerUpdateAttempt(updateAttempt, Version) {
		updateAttempt = ""
	}
	updateAttemptDeadline := time.Time{}
	if updateAttempt != "" {
		updateAttemptDeadline = time.Now().Add(60 * time.Second)
	}
	if cfg.ShellHelp {
		_, _ = io.WriteString(os.Stdout, i18n.Text(serverCLIHelpLanguage(cfg.Language), "cli.server.shell_help"))
		return nil
	}
	shell := &cfg.Shell
	modeFlag := &cfg.Mode
	debug := &cfg.Debug
	color := &cfg.Color
	language := &cfg.Language
	baseURL := &cfg.BaseURL
	httpAddress := &cfg.HTTPAddress
	httpPort := &cfg.HTTPPort
	dictAddress := &cfg.DICTAddress
	dictPort := &cfg.DICTPort
	showVersion := &cfg.ShowVersion
	showStatus := &cfg.ShowStatus
	maintenance := &cfg.Maintenance
	operatorToken := &cfg.OperatorToken
	serviceAction := cfg.ServiceAction
	updateCommand := cfg.UpdateCommand
	visited := cfg.Visited
	if cfg.ShowHelp {
		printServerHelp(os.Stdout, serverCLIHelpLanguage(*language))
		return nil
	}
	if maintenanceHelpRequested(*maintenance, cfg.Positionals) {
		_, _ = io.WriteString(os.Stdout, i18n.Text(serverCLIHelpLanguage(*language), "cli.server.maintenance_help"))
		return nil
	}
	if serviceAction != "" {
		return runServiceCommand(serviceAction, serverCLIHelpLanguage(*language))
	}
	if !terminal.ValidateColorMode(*color) {
		return usageError{message: "--color must be auto, on, or off (or a supported boolean value)"}
	}
	_ = terminal.ColorEnabled(*color, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"))
	if *shell != "" {
		return writeCompletion(os.Stdout, *shell, filepath.Base(os.Args[0]))
	}
	if *showVersion {
		fmt.Printf("dict %s (%s)\n", Version, CommitID)
		return nil
	}
	if updateCommand != "" {
		if *maintenance != "" {
			return usageError{message: "--update cannot be combined with --maintenance"}
		}
		*maintenance = "update " + updateCommand
	}
	paths := cfg.Paths
	var err error
	var startupOrderGuard startupOrder
	if err := startupOrderGuard.advance("private-config"); err != nil {
		return err
	}
	if err := config.EnforceConfigPrivate(paths.Config); err != nil {
		return fmt.Errorf("enforce private configuration paths: %w", err)
	}
	instanceLock, err := acquireInstanceLock(paths.Config)
	if err != nil {
		return err
	}
	defer func() {
		if err := instanceLock.Unlock(); err != nil {
			log.Printf("ERROR: release server instance lock: %v", err)
		}
	}()
	if err := startupOrderGuard.advance("instance-lock"); err != nil {
		return err
	}
	defaults := config.Defaults()
	peek, err := config.PeekStartupForMode(paths.Config, defaults, paths.System)
	if err != nil {
		return fmt.Errorf("peek startup path settings: %w", err)
	}
	if err := startupOrderGuard.advance("early-peek"); err != nil {
		return err
	}
	pathOptions := cfg.PathOptions
	if pathOptions.Data == "" && os.Getenv("DATA_DIR") == "" {
		pathOptions.Data = peek.Paths.Data
	}
	if pathOptions.Cache == "" && os.Getenv("CACHE_DIR") == "" {
		pathOptions.Cache = peek.Paths.Cache
	}
	if pathOptions.Log == "" && os.Getenv("LOG_DIR") == "" {
		pathOptions.Log = peek.Paths.Log
	}
	if pathOptions.Backup == "" && os.Getenv("BACKUP_DIR") == "" {
		pathOptions.Backup = peek.Paths.Backup
	}
	paths, err = config.ResolvePaths(pathOptions)
	if err != nil {
		return err
	}
	if err := startupOrderGuard.advance("resolve-paths"); err != nil {
		return err
	}
	cfg.Paths = paths
	cfg.PathOptions = pathOptions
	databaseDirectory := filepath.Join(paths.Data, "db")
	if configuredDatabaseDirectory := strings.TrimSpace(os.Getenv("DATABASE_DIR")); configuredDatabaseDirectory != "" {
		if resolvedDirectory, resolveErr := config.SafeDirPath(configuredDatabaseDirectory); resolveErr != nil {
			log.Printf("WARN: invalid DATABASE_DIR ignored: %v", resolveErr)
		} else {
			databaseDirectory = resolvedDirectory
		}
	}
	var startupReset startupResetState
	if err := startupOrderGuard.advance("reset"); err != nil {
		return err
	}
	if *maintenance == "" && !*showStatus {
		inspection, inspectErr := inspectStartupReset(paths, databaseDirectory, defaults)
		if inspectErr != nil {
			return inspectErr
		}
		resetLockExclusive := false
		if appResetActive() && inspection.state.needsReset {
			if lockErr := lockInstanceForReset(instanceLock); lockErr != nil {
				return lockErr
			}
			resetLockExclusive = true
			inspection, inspectErr = inspectStartupReset(paths, databaseDirectory, defaults)
			if inspectErr != nil {
				return inspectErr
			}
		}
		startupReset, err = applyStartupReset(paths, databaseDirectory, defaults, inspection)
		if err != nil {
			return err
		}
		if resetLockExclusive {
			if err := lockInstanceForServing(instanceLock); err != nil {
				return err
			}
		}
	}
	if err := startupOrderGuard.advance("step-7b-update-recovery"); err != nil {
		return err
	}
	executable, executableErr := os.Executable()
	if executableErr == nil {
		executable, executableErr = filepath.EvalSymlinks(executable)
	}
	if executableErr == nil {
		executable, executableErr = filepath.Abs(executable)
	}
	if executableErr != nil {
		if updateAttempt != "" {
			log.Printf("WARN: ignoring server update attempt marker because the installed path is unavailable")
		}
		updateAttempt = ""
	} else {
		var restarted bool
		updateAttempt, updateAttemptFromMarker, restarted, err = runStartupUpdateStep(
			executable, paths, startedElevated, Version, updateAttempt, peek.UpdateBranch,
		)
		if err != nil {
			return err
		}
		if updateAttempt != "" {
			updateAttemptDeadline = time.Now().Add(60 * time.Second)
		}
		if restarted {
			return errServerUpdateRestarted
		}
	}
	privilegeDropEnabled := startedElevated && goruntime.GOOS != "windows" && *maintenance == "" && !*showStatus
	if err := prepareServiceAccount(paths, privilegeDropEnabled); err != nil {
		return fmt.Errorf("prepare service account: %w", err)
	}
	if err := paths.Ensure(); err != nil {
		return err
	}
	databaseMode := os.FileMode(0700)
	if paths.System {
		databaseMode = 0755
	}
	if err := os.MkdirAll(databaseDirectory, databaseMode); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}
	if err := os.Chmod(databaseDirectory, databaseMode); err != nil {
		return fmt.Errorf("set database directory permissions: %w", err)
	}
	if err := startupOrderGuard.advance("prepare-paths"); err != nil {
		return err
	}
	daemonRequested := *maintenance == "" && daemonFlagOrSetting(cfg.Daemon, visited["daemon"], peek.Daemonize)
	daemonStarted, daemonErr := daemonizeServerProcess(daemonRequested, serviceAction, cfg.Args, serverCLIHelpLanguage(*language))
	if daemonErr != nil {
		return fmt.Errorf("daemonize server: %w", daemonErr)
	}
	if daemonStarted {
		return nil
	}
	initialPort := peek.ServerPort
	if visited["port"] {
		if _, _, portErr := config.ListenerPorts(*httpPort); portErr == nil {
			initialPort = strings.TrimSpace(*httpPort)
		} else {
			log.Printf("WARN: invalid --port value; using the lower-priority port source")
			visited["port"] = false
		}
	}
	if !visited["port"] {
		if value := os.Getenv("PORT"); value != "" {
			if _, _, portErr := config.ListenerPorts(value); portErr == nil {
				initialPort = strings.TrimSpace(value)
			} else {
				log.Printf("WARN: invalid PORT value; using the configured port")
			}
		}
	}
	if !visited["address"] {
		*httpAddress = listenAddressFromEnvironment(peek.ServerAddress)
	}
	if !visited["dict-address"] {
		*dictAddress = peek.DICTAddress
	}
	if !visited["dict-port"] {
		*dictPort = peek.DICTPort
		if strings.TrimSpace(os.Getenv("DICT_PORT")) != "" {
			if environmentPort, ok := dictPortFromEnvironment(); ok {
				*dictPort = environmentPort
			} else {
				log.Printf("WARN: invalid DICT_PORT value; using the configured port")
			}
		}
	}
	var earlyHTTPListener, earlyDICTListener, preboundHTTPSListener net.Listener
	defer func() {
		if earlyHTTPListener != nil {
			_ = earlyHTTPListener.Close()
		}
		if earlyDICTListener != nil {
			_ = earlyDICTListener.Close()
		}
		if preboundHTTPSListener != nil {
			_ = preboundHTTPSListener.Close()
		}
	}()
	var earlyDNSCredentials map[string]string
	var earlyDNSKeyPath string
	var earlyDNSKeyRead bool
	beforeDrop := func(uid, gid int) (int, error) {
		if err := startupOrderGuard.advance("audit-and-prebind"); err != nil {
			return -1, err
		}
		auditGroup, auditFile := "", "audit.log"
		if paths.System {
			auditGroup, auditFile = peek.AuditGroup, peek.AuditFile
		}
		groupID, permissionErr := applyStartupAuditPermissions(paths, auditGroup, auditFile, uid, gid)
		if permissionErr != nil {
			return -1, permissionErr
		}
		if paths.System && peek.DNSKeyFile != "" {
			earlyDNSKeyPath = acme.ResolveTSIGFilePath(paths.Config, peek.DNSKeyFile)
			earlyDNSCredentials, _ = readDNSKeyFile(peek.DNSKeyFile, paths.Config)
			earlyDNSKeyRead = true
		}
		httpPort, httpsPort, portErr := config.ListenerPorts(initialPort)
		if portErr != nil {
			return -1, fmt.Errorf("invalid server.port: %w", portErr)
		}
		listenAddress := strings.TrimSpace(*httpAddress)
		if listenAddress == "" {
			listenAddress = "[::]"
		}
		if httpListener == nil && earlyHTTPListener == nil && httpPort > 0 && httpPort < 1024 {
			earlyHTTPListener, portErr = net.Listen("tcp", listenerAddress(listenAddress, httpPort))
			if portErr != nil {
				return -1, fmt.Errorf("listen for HTTP on %s:%d: %w", listenAddress, httpPort, portErr)
			}
		}
		if preboundHTTPSListener == nil && httpsPort > 0 && httpsPort < 1024 {
			// A dual-port configuration shares the HTTP address and prebinds HTTPS here.
			var httpsListener net.Listener
			httpsListener, portErr = net.Listen("tcp", listenerAddress(listenAddress, httpsPort))
			if portErr != nil {
				return -1, fmt.Errorf("listen for HTTPS on %s:%d: %w", listenAddress, httpsPort, portErr)
			}
			preboundHTTPSListener = httpsListener
		}
		if peek.DICTEnabled && dictListener == nil && earlyDICTListener == nil && *dictPort < 1024 {
			earlyDICTListener, portErr = net.Listen("tcp", listenerAddress(*dictAddress, *dictPort))
			if portErr != nil {
				return -1, fmt.Errorf("listen for DICT on %s:%d: %w", *dictAddress, *dictPort, portErr)
			}
		}
		return groupID, nil
	}
	if err := dropServicePrivileges(paths, databaseDirectory, privilegeDropEnabled, beforeDrop); err != nil {
		return fmt.Errorf("drop service privileges: %w", err)
	}
	if err := startupOrderGuard.advance("privilege-drop"); err != nil {
		return err
	}
	var removePID func() error
	if peek.ServerPID && !pid.IsContainer() && goruntime.GOOS != "windows" && *maintenance == "" && !*showStatus {
		removePID, err = pid.Acquire(paths.PID, paths.System)
		if err != nil {
			return err
		}
	}
	defer func() {
		if removePID != nil {
			if err := removePID(); err != nil {
				log.Printf("ERROR: %v", err)
			}
		}
	}()
	startupLog, err := openStartupLog(paths)
	if err != nil {
		return err
	}
	previousLogOutput := log.Writer()
	log.SetOutput(startupLog)
	log.Printf("Server starting, version %s", Version)
	defer func() {
		log.SetOutput(previousLogOutput)
		if err := startupLog.Close(); err != nil {
			log.Printf("ERROR: close startup log: %v", err)
		}
	}()
	if err := startupOrderGuard.advance("logging"); err != nil {
		return err
	}
	if err := startupOrderGuard.advance("pid"); err != nil {
		return err
	}
	configManager, err := config.NewManager(paths.Config, defaults)
	if err != nil {
		return err
	}
	configManager.SetShadowedKeys(configShadowedKeys(cfg)...)
	configManager.SetInitialPortSpec(initialPort)
	if err := startupOrderGuard.advance("full-config"); err != nil {
		return err
	}
	settings, err := configManager.Load()
	if err != nil {
		return err
	}
	if settings.String("backup.encryption.password", "") == "" {
		log.Printf("WARN: backup encryption is not configured; set backup.encryption.password in secrets.yml")
	}
	if err := startupOrderGuard.complete(); err != nil {
		return err
	}
	if !paths.System && settings.String("logging.audit_log.group", "") != "" {
		log.Printf("WARN: logging.audit_log.group is ignored in user mode")
	}
	cfg.Settings = settings
	cfg.Sections, err = config.SectionsFromValues(settings)
	if err != nil {
		return err
	}
	if err := normalizeServerUpdateBranchSetting(configManager, settings); err != nil {
		return err
	}
	settings, err = randomizeThirdPartyTaskSchedules(configManager, settings, cryptographicSchedulerOffset)
	if err != nil {
		return err
	}
	if visited["baseurl"] {
		if config.ValidBaseURL(*baseURL) {
			applyBaseURLOverride(settings, *baseURL)
		} else {
			log.Printf("WARN: invalid --baseurl value; using configured base URL")
		}
	}
	disclosedToken := ""
	if configManager.ServerTokenGenerated() {
		disclosedToken = settings.String("server.operator_token", "")
	}
	if *maintenance != "" {
		command := strings.TrimSpace(strings.Join(append([]string{*maintenance}, cfg.Positionals...), " "))
		if authErr := maintenanceAuthorizationError(command, processIsRoot(), configManager.ServerTokenValid(), maintenanceTokenMatches(*operatorToken, settings.String("server.operator_token", ""))); authErr != nil {
			return authErr
		}
		if command == "restore" || strings.HasPrefix(command, "restore ") {
			databaseOptions, optionsErr := databaseOptionsFromSettings(settings, databaseDirectory, projectNameFromExecutable(os.Args[0]), databaseCallbacks{})
			if optionsErr != nil {
				return fmt.Errorf("prepare database inspection for restore: %w", optionsErr)
			}
			return runRestoreMaintenance(strings.Fields(command), databaseOptions, settings, configManager, paths.Config, paths.Data, databaseDirectory, paths.Cache, paths.Backup, paths.Log, processIsRoot(), *operatorToken, os.Stdout, nil)
		}
		if strings.HasPrefix(command, "tor ") || command == "tor" {
			return runTorMaintenance(command, settings, paths.Config, paths.Data, *operatorToken, *language, os.Stdout, os.Stderr)
		}
		if command == "mode" || strings.HasPrefix(command, "mode ") {
			return runModeMaintenance(command, configManager, settings, serverCLIHelpLanguage(*language), os.Stdout)
		}
		if command == "config show" {
			return runConfigShow(os.Stdout, configManager, settings, paths, pathOptions,
				visited, *httpPort, *httpAddress, *baseURL, *modeFlag, *color, *dictAddress, *dictPort, *language)
		}
		if _, dryRun, emailTest, parseErr := parseEmailTestCommand(command); emailTest && dryRun {
			if parseErr != nil {
				return parseErr
			}
			return runEmailTemplateDryRun(paths.Config, settings, *language, os.Stdout)
		}
	}
	var importedDNSKeys []string
	if earlyDNSKeyRead {
		settings, importedDNSKeys = applyImportedDNSKeyFile(configManager, settings, earlyDNSKeyPath, earlyDNSCredentials)
	} else {
		settings, importedDNSKeys = importDNSKeyFile(configManager, settings, paths.Config)
	}
	cfg.Settings = settings
	cfg.Sections, err = config.SectionsFromValues(settings)
	if err != nil {
		return err
	}
	persistedMaintenance, maintenanceStateErr := loadMaintenanceState(paths.Data)
	if maintenanceStateErr != nil {
		log.Printf("ERROR: cannot load persisted maintenance state: %v", maintenanceStateErr)
	}
	databaseDriver := strings.ToLower(strings.TrimSpace(settings.String("db.driver", "sqlite")))
	if databaseDriver == "sqlite2" || databaseDriver == "sqlite3" {
		databaseDriver = "sqlite"
	}
	var databaseFailure error
	var databaseStore *database.Store
	databasePath := ""
	installationSecret := ""
	cookieSigningKey := ""
	csrfTokenSecret := ""
	databaseEvents := newDatabaseMirrorEvents()
	databaseOptions, databaseOptionsErr := databaseOptionsFromSettings(settings, databaseDirectory, projectNameFromExecutable(os.Args[0]), databaseEvents.callbacks())
	if databaseOptionsErr != nil {
		databaseFailure = databaseOptionsErr
	} else {
		if databaseDriver == "sqlite" {
			databasePath, databaseFailure = database.SQLitePath(databaseOptions.URL, databaseDirectory)
		}
		if databaseFailure == nil {
			databaseStore, databaseFailure = database.OpenDatabase(parent, databaseOptions)
		}
		if databaseFailure == nil && startupReset.recordSpecVersion {
			specVersion := currentSpecVersion()
			if recordErr := databaseStore.RecordSpecVersion(parent, specVersion); recordErr != nil {
				databaseFailure = fmt.Errorf("record database specification version: %w", recordErr)
			} else if recordErr := configManager.RecordSpecVersion(specVersion); recordErr != nil {
				databaseFailure = fmt.Errorf("record configuration specification version: %w", recordErr)
			} else if serverSettings, ok := settings["server"].(map[string]any); ok {
				serverSettings["spec_version"] = specVersion
			}
		}
		if databaseFailure == nil {
			if migrationErr := runMigrations(parent, databaseStore); migrationErr != nil {
				databaseFailure = fmt.Errorf("run database migrations: %w", migrationErr)
			}
		}
		if databaseFailure == nil {
			var generatedSecrets map[string]string
			generatedSecrets, databaseFailure = databaseStore.InitializeGeneratedSecrets(context.Background())
			if databaseFailure == nil {
				installationSecret = generatedSecrets["installation_secret"]
				cookieSigningKey = generatedSecrets["cookie_signing_key"]
				csrfTokenSecret = generatedSecrets["csrf_token_secret"]
				if adoptionErr := adoptSecurityPGPMetadataWithLock(context.Background(), databaseStore, configManager.Directory()); adoptionErr != nil {
					databaseFailure = fmt.Errorf("adopt security PGP key metadata: %w", adoptionErr)
				}
			}
			if databaseFailure != nil {
				_ = databaseStore.Close()
				databaseStore = nil
			}
		}
	}
	defer func() {
		if databaseStore != nil {
			if err := databaseStore.Close(); err != nil {
				log.Printf("ERROR: close server database: %v", err)
			}
		}
	}()
	if databaseFailure != nil {
		log.Printf("ERROR: database unavailable; starting in maintenance mode: %v", databaseFailure)
		secretBytes := make([]byte, 32)
		if _, err := rand.Read(secretBytes); err != nil {
			return fmt.Errorf("generate temporary installation secret while database is unavailable: %w", err)
		}
		installationSecret = base64.RawStdEncoding.EncodeToString(secretBytes)
	}
	securityType := strings.ToLower(strings.TrimSpace(settings.String("logging.security_log.format", "fail2ban")))
	if securityType != "fail2ban" && securityType != "syslog" && securityType != "cef" && securityType != "json" && securityType != "text" {
		log.Printf("WARN: invalid logging.security_log.format; using fail2ban")
		securityType = "fail2ban"
	}
	securityLogger, securityLogErr := securitylog.Open(securitylog.Options{
		Path: filepath.Join(paths.Log, "security.log"), Format: securityType,
		Rotate: settings.String("logging.rotate", "weekly,50MB"), Keep: configuredLogRetention(settings, "logging.retention"),
		Compress: settings.Bool("logging.compress", false), AppName: projectNameFromExecutable(os.Args[0]),
	})
	if securityLogErr != nil {
		log.Printf("WARN: invalid security log settings; retrying with AI.md defaults: %v", securityLogErr)
		securityLogger, securityLogErr = securitylog.Open(securitylog.Options{
			Path: filepath.Join(paths.Log, "security.log"), Format: securityType,
			Rotate: "weekly,50MB", Keep: "none", AppName: projectNameFromExecutable(os.Args[0]),
		})
		if securityLogErr != nil {
			log.Printf("ERROR: security logging is unavailable: %v", securityLogErr)
		}
	}
	var auditLogger *auditlog.Logger
	{
		if auditType := strings.TrimSpace(settings.String("logging.audit_log.format", "ocsf")); auditType != "ocsf" {
			log.Printf("WARN: invalid logging.audit_log.format; using ocsf")
		}
		auditFile := strings.TrimSpace(settings.String("logging.audit_log.file", "audit.log"))
		if !auditlog.ValidFilename(auditFile) || filepath.Base(auditFile) != auditFile {
			log.Printf("WARN: invalid logging.audit_log.file; using audit.log")
			auditFile = "audit.log"
		}
		compress := settings.Bool("logging.compress", true)
		auditKeep, enforceMinimum := effectiveAuditRetention(settings)
		if enforceMinimum {
			log.Printf("WARN: compliance standards require audit retention of at least %s; logging.audit_log.retention is raised to that minimum", auditKeep)
		}
		auditOptions := auditlog.Options{
			Rotate: settings.String("logging.audit_log.rotate", "daily"),
			Keep:   auditKeep, Compress: compress,
			IncludeUserAgent: settings.Bool("logging.audit_log.include_user_agent", true),
		}
		if err := auditlog.ValidateOptions(auditOptions); err != nil {
			log.Printf("WARN: invalid audit rotation settings; using AI.md defaults")
			auditOptions = auditlog.Options{
				Rotate: "daily", Keep: "none", IncludeUserAgent: settings.Bool("logging.audit_log.include_user_agent", true),
			}
		}
		auditLogger, err = auditlog.OpenWithOptions(filepath.Join(paths.Log, auditFile), auditOptions)
		if err != nil {
			log.Printf("ERROR: audit logging is unavailable: %v", err)
			auditLogger = nil
		} else if verifyErr := auditLogger.Verify(); verifyErr != nil {
			log.Printf("ERROR: audit log integrity verification failed: %v", verifyErr)
			details := auditChainFailureDetails(auditFile, verifyErr)
			reported, reportErr := auditLogger.HasEventDetails("security.audit_chain_broken", details)
			if reportErr != nil {
				log.Printf("ERROR: check prior audit chain failure event: %v", reportErr)
			} else if !reported {
				_, appendErr := auditLogger.Append(auditlog.Event{
					Name: "security.audit_chain_broken", Category: "security", Severity: "critical",
					Actor: auditlog.Actor{Type: "system"}, Result: "failure", Details: details,
				})
				if appendErr != nil {
					log.Printf("ERROR: cannot record audit chain failure: %v", appendErr)
				}
				if securityLogger != nil {
					if appendErr := securityLogger.Append(securitylog.Event{Name: "security.audit_chain_broken", Level: "CRITICAL", Source: "startup", Result: "failure", Details: details}); appendErr != nil {
						log.Printf("ERROR: cannot record security log chain failure: %v", appendErr)
					}
				}
			}
		}
	}
	if len(importedDNSKeys) > 0 {
		recordAuditEvent(databaseStore, auditLogger, auditlog.Event{
			Name: "config.updated", Category: "config", Severity: "info",
			Actor: auditlog.Actor{Type: "system"}, Source: "config_file", Result: "success",
			Target:  map[string]any{"type": "config", "id": "server"},
			Details: map[string]any{"changed_keys": importedDNSKeys},
		})
	}
	recordGeneratedSecretEvents(databaseStore, auditLogger, configManager.GeneratedSecretKeys())
	if *maintenance != "" {
		command := strings.TrimSpace(strings.Join(append([]string{*maintenance}, cfg.Positionals...), " "))
		maintenanceParts := strings.Fields(command)
		if len(maintenanceParts) > 0 && maintenanceParts[0] == "backup" {
			return runBackupMaintenance(maintenanceParts, databaseStore, settings, paths.Config, paths.Data, paths.Cache, paths.Backup, os.Stdout, auditLogger)
		}
		if strings.HasPrefix(command, "email ") {
			return runEmailMaintenance(strings.Fields(command), databaseStore, configManager, settings, os.Stdout, auditLogger)
		}
		if databaseStore == nil {
			return errors.New("maintenance commands require an available database")
		}
		if strings.HasPrefix(command, "security ") || command == "security" {
			parts := append(strings.Fields(*maintenance), cfg.Positionals...)
			var notifier *securityReportNotifier
			if len(parts) > 1 && parts[1] == "update" {
				sender, senderErr := contactEmailSender(context.Background(), settings, nil)
				if senderErr != nil {
					log.Printf("WARN: security report email delivery is unavailable")
				}
				key, keyErr := base64.StdEncoding.DecodeString(settings.String("security.encryption_key", ""))
				if keyErr != nil || len(key) != 32 {
					key = nil
				}
				appName := strings.TrimSpace(settings.String("branding.title", settings.String("branding.title", "dict")))
				notifier = &securityReportNotifier{sender: sender, configDirectory: paths.Config, encryptionKey: key, appName: appName}
			}
			return runSecurityMaintenanceArgs(parts, databaseStore, os.Stdout, auditLogger, securityLogger, notifier)
		}
		if strings.HasPrefix(command, "pgp ") || command == "pgp" {
			isRoot := processIsRoot()
			return runPGPMaintenanceAuthorized(
				strings.Fields(command), databaseStore, configManager, settings, os.Stdout, auditLogger,
				pgpMaintenanceAuthorization{
					IsRoot:          isRoot,
					TokenAuthorized: !isRoot && configManager.ServerTokenValid() && maintenanceTokenMatches(*operatorToken, settings.String("server.operator_token", "")),
				}, os.Stdin,
			)
		}
		return runMaintenance(command, databaseStore, configManager, settings, paths.Data, os.Stdout, auditLogger)
	}
	if databaseStore != nil {
		if err := syncDNSValidationState(context.Background(), databaseStore, settings); err != nil {
			log.Printf("ERROR: synchronize DNS certificate validation state: %v", err)
		}
	}
	configuredColor, colorConfigured := settings.OptionalBool("terminal.color")
	var colorSetting *bool
	if colorConfigured {
		colorSetting = &configuredColor
	}
	_ = terminal.ColorEnabled(*color, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), colorSetting)
	configuredEmoji, emojiConfigured := settings.OptionalBool("terminal.emoji")
	var emojiSetting *bool
	if emojiConfigured {
		emojiSetting = &configuredEmoji
	}
	_ = terminal.EmojiEnabled(os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), emojiSetting)
	serverTimezone := serverTimeLocation()
	defaultLanguage, _ := resolveOutputLanguage(settings.String("i18n.default_language", "en"), configManager.Sources()["i18n.default_language"], *language)
	if *language != "" && !supportedLanguage(*language) {
		log.Printf("WARN: unsupported --lang value; using the configured default language")
	}
	languagePinned := *language != "" && supportedLanguage(*language)
	configuredMode := settings.String("server.mode", "production")
	if _, err := mode.Parse(configuredMode); err != nil {
		log.Printf("WARN: invalid server.mode; using production")
		configuredMode = "production"
	}
	environmentMode := os.Getenv("MODE")
	if environmentMode != "" {
		if _, err := mode.Parse(environmentMode); err != nil {
			log.Printf("WARN: invalid MODE environment value; using server.mode")
			environmentMode = ""
		}
	}
	var debugOverride *bool
	if visited["debug"] {
		debugOverride = debug
	}
	debugEnvironment, debugEnvironmentSet := os.LookupEnv("DEBUG")
	resolvedMode, err := mode.Resolve(*modeFlag, environmentMode, configuredMode, debugOverride, debugEnvironment, debugEnvironmentSet)
	if err != nil {
		return err
	}
	devMode := resolvedMode.Mode == mode.Development
	if resolvedMode.Debug || resolvedMode.Mode == mode.Development {
		log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	}
	if !visited["address"] {
		*httpAddress = listenAddressFromEnvironment(settings.String("server.address", "[::]"))
	}
	portSpec := settings["server"].(map[string]any)["port"]
	if visited["port"] {
		portSpec = *httpPort
	} else if value := os.Getenv("PORT"); value != "" {
		if _, _, portErr := config.ListenerPorts(value); portErr == nil {
			portSpec = strings.TrimSpace(value)
		}
	}
	resolvedHTTPPort, resolvedHTTPSPort, portErr := config.ListenerPorts(portSpec)
	if portErr != nil {
		return fmt.Errorf("invalid server.port: %w", portErr)
	}
	httpListenPort := resolvedHTTPPort
	httpsPort := resolvedHTTPSPort
	sslDomains := publicDomainsFromEnvironment(devMode, projectNameFromExecutable(os.Args[0]))
	sslEnabled := configuredSSLEnabled(settings, paths.Config, sslDomains)
	if httpListenPort == 443 && httpsPort == 0 {
		sslEnabled = true
	}
	*dictAddress, *dictPort = dictListenerDefaults(settings, *dictAddress, *dictPort, visited["dict-address"], visited["dict-port"])
	dictEnabled := settings.Bool("dictd.enabled", true)
	if !dictEnabled {
		if dictListener != nil {
			_ = dictListener.Close()
			dictListener = nil
		}
		if earlyDICTListener != nil {
			_ = earlyDICTListener.Close()
			earlyDICTListener = nil
		}
	}
	if *showStatus {
		statusLanguage := serverCLIStatusLanguage(settings.String("i18n.default_language", "en"), configManager.Sources()["i18n.default_language"], *language)
		statusDisplay := statusDisplayFor(os.Stdout, *color, colorSetting, emojiSetting)
		var serviceStatus *svcmgr.ServiceStatus
		if goruntime.GOOS == "windows" {
			identity, identityErr := currentServiceIdentity()
			if identityErr != nil {
				return identityErr
			}
			status := svcmgr.QueryStatus(identity.name, identity.organization)
			serviceStatus = &status
		}
		statusDictPort := *dictPort
		if !dictEnabled {
			statusDictPort = 0
		}
		statusErr := checkStatusWithDisplay(httpListenPort, statusDictPort, settingsHTTPSOnly(settings, sslEnabled), os.Stdout, databaseStore, serviceStatus, statusDisplay, statusLanguage, settings.String("server.base_path", "/"), paths.Data)
		if pid.IsContainer() {
			return statusErr
		}
		if goruntime.GOOS == "windows" {
			return statusErr
		}
		if settings.Bool("server.pid_file", true) {
			if err := writePIDStatusWithDisplay(os.Stdout, paths.PID, filepath.Base(os.Args[0]), statusLanguage, statusDisplay); err != nil {
				return err
			}
		}
		return statusErr
	}
	if httpListenPort < 1 || httpListenPort > 65535 || (dictEnabled && (*dictPort < 1 || *dictPort > 65535)) {
		return errors.New("listener ports must be between 1 and 65535")
	}
	catalog, err := dictionary.New()
	if err != nil {
		return err
	}
	if dictEnabled && dictListener == nil && earlyDICTListener != nil {
		dictListener = earlyDICTListener
	}
	if dictEnabled && dictListener == nil {
		dictListener, err = net.Listen("tcp", listenerAddress(*dictAddress, *dictPort))
		if err != nil {
			return fmt.Errorf("listen for DICT on %s:%d: %w", *dictAddress, *dictPort, err)
		}
	}
	if dictListener != nil {
		defer func() { _ = dictListener.Close() }()
	}
	if httpListener == nil && earlyHTTPListener != nil {
		httpListener = earlyHTTPListener
	}
	if httpListener == nil {
		httpListener, err = net.Listen("tcp", listenerAddress(*httpAddress, httpListenPort))
		if err != nil {
			return fmt.Errorf("listen for HTTP on %s:%d: %w", *httpAddress, httpListenPort, err)
		}
	}
	defer func() { _ = httpListener.Close() }()
	var httpsListener net.Listener
	if httpsPort > 0 {
		httpsListener = preboundHTTPSListener
		if httpsListener == nil {
			httpsListener, err = net.Listen("tcp", listenerAddress(*httpAddress, httpsPort))
			if err != nil {
				return fmt.Errorf("listen for HTTPS on %s:%d: %w", *httpAddress, httpsPort, err)
			}
		}
		defer func() { _ = httpsListener.Close() }()
	}
	if sslEnabled || httpsPort > 0 {
		if !sslEnabled && httpsPort == 0 {
			return errors.New("HTTPS listener is not enabled")
		}
	}
	ctx, stop := appsignal.Context(parent, appsignal.Handlers{})
	defer stop()
	var updateRestartRequested atomic.Bool
	var updateWatchdogExpired atomic.Bool
	var updateWatchdog *time.Timer
	if updateAttempt != "" {
		updateWatchdog = time.AfterFunc(time.Until(updateAttemptDeadline), func() {
			updateWatchdogExpired.Store(true)
			stop()
		})
		defer updateWatchdog.Stop()
	}
	terminalSize := terminal.StartSizeWatcher(ctx, os.Stdout)
	if resolvedMode.Debug {
		size := terminalSize.Current()
		log.Printf("Terminal size: %dx%d", size.Cols, size.Rows)
	}
	publicDomains, domainChanges, invalidDomains := normalizeDomainEntriesForMode(os.Getenv("DOMAIN"), devMode, projectNameFromExecutable(os.Args[0]))
	acmeDomains := append([]string(nil), publicDomains...)
	if len(acmeDomains) == 0 {
		if hostname, hostnameErr := os.Hostname(); hostnameErr == nil && hostname != "" {
			acmeDomains = []string{hostname}
		}
	}
	challengeStore := acme.NewChallenges()
	for _, change := range domainChanges {
		log.Printf("INFO: normalized DOMAIN entry %q", change)
	}
	for _, invalid := range invalidDomains {
		log.Printf("WARN: invalid DOMAIN entry %q ignored", invalid)
	}
	dictServer := &dictd.Server{Catalog: catalog, CommandTimeout: 30 * time.Second, MaxResponse: 8 << 20}
	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = settings.String("branding.title", "dict")
	}
	appDescription := strings.TrimSpace(settings.String("branding.description", ""))
	if appDescription == "" {
		appDescription = "A self-hosted dictionary and lexical reference service."
	}
	webApp := &server.Server{
		Catalog: catalog, DICT: catalog, Language: defaultLanguage, TimeZone: serverTimezone,
		DebugEnabled: resolvedMode.Debug,
		AssetStamp:   Version + "-" + CommitID + "-" + BuildEpoch,
		Version:      Version, AppName: appName, AppDescription: appDescription,
		BuildCommit: CommitID, BuildEpoch: BuildEpoch, Mode: healthMode(resolvedMode),
		DBType: settings.String("db.driver", "sqlite"), DBLocality: databaseLocalityWithHost(
			settings.String("db.driver", "sqlite"), settings.String("db.url", ""), settings.String("db.host", "localhost")),
		HealthzRootEnabled: settings.Bool("healthz.root_alias", false),
		PublicDomains:      publicDomains,
		Pages:              pageSettings(settings, paths.Data),
		LLMS:               llmsSettings(settings),
	}
	blocklistManager := configuredBlocklistManager(settings, paths.Data, *httpAddress, httpListenPort, httpsPort, publicDomains, devMode)
	if blocklistManager != nil && settings.Bool("security.blocklists.enabled", true) {
		blocklistManager.Load()
	}
	geoIPManager, geoIPManagerErr := geoip.New(filepath.Join(paths.Data, "security", "geoip"))
	var geoIPInitialUpdate sync.WaitGroup
	if geoIPManagerErr != nil {
		log.Printf("ERROR: GeoIP manager unavailable: %v", geoIPManagerErr)
	} else {
		_ = geoIPManager.Load()
	}
	if geoIPManager != nil {
		defer func() {
			if err := geoIPManager.Close(); err != nil {
				log.Printf("WARN: close GeoIP databases: %v", err)
			}
		}()
	}
	defer geoIPInitialUpdate.Wait()
	webApp.SetGeoIPManager(geoIPManager)
	webApp.SetGeoIPPolicy(geoIPPolicySettings(settings))
	webApp.SetGlobalIP(server.GlobalPublicIP())
	webApp.SetRobotsSettings(server.RobotsSettings{Allow: settings.Strings("web.robots.allow", []string{"/", "/api"}), Deny: settings.Strings("web.robots.deny", nil)})
	webApp.SetMetricsSettings(metricsSettings(settings, paths.Data))
	localLogOutput := log.Writer()
	mainLog, mainLogErr := openConfiguredServerLog(settings, paths.Log)
	if mainLogErr != nil {
		log.Printf("WARN: rotating server log is unavailable: %v", mainLogErr)
	} else {
		localLogOutput = mainLog
		webApp.SetMainLogRotator(mainLog.RotateIfNeeded)
	}
	remoteWriter := remotelog.NewRouter()
	remoteWriter.Replace(remoteLogSinks(settings, paths.Config, webApp, localLogOutput))
	webApp.SetRemoteAccessWriter(remoteWriter)
	webApp.SetAccessLogger(openConfiguredAccessLogger(settings, paths.Log))
	dictLogger, dictLogRotator := openDICTProtocolLogger(settings, paths.Log)
	dictServer.SetLogger(dictLogger)
	webApp.SetProtocolLogRotator(dictLogRotator)
	if auditLogger != nil {
		auditLogger.SetRemoteWriter(remoteWriter)
	}
	if securityLogger != nil {
		securityLogger.SetRemoteWriter(remoteWriter)
	}
	log.SetOutput(io.MultiWriter(commonbanner.ConsoleWriter(localLogOutput), remoteWriter))
	flushRemoteLogs = func() {
		flushContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := remoteWriter.CloseContext(flushContext); err != nil {
			log.Printf("WARN: remote log flush timed out: %v", err)
		}
		log.SetOutput(localLogOutput)
		webApp.SetRemoteAccessWriter(nil)
		if auditLogger != nil {
			auditLogger.SetRemoteWriter(nil)
		}
		if securityLogger != nil {
			securityLogger.SetRemoteWriter(nil)
		}
	}
	webApp.SetAuditLogger(auditLogger)
	webApp.SetSecurityLogger(securityLogger)
	webApp.SetSecurityPGPPublicKeyPath(filepath.Join(paths.Config, "security", "pgp.pub.asc"))
	challengeHandler := &swappableHTTPHandler{handler: challengeStore.HTTPHandler(nil)}
	httpsHandler := &swappableHTTPHandler{handler: http.NotFoundHandler()}
	webServer := &http.Server{Handler: challengeHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	httpDone := make(chan error, 1)
	httpServeStarted := false
	httpsDone := make(chan error, 1)
	httpsServeStarted := false
	var httpsServer *http.Server
	http01Available := httpsPort > 0 && settings.Bool("ssl.letsencrypt.enabled", false) && settings.String("ssl.letsencrypt.challenge", "http-01") == "http-01"
	tlsALPNAvailable := (httpsPort > 0 || sslEnabled) && settings.Bool("ssl.letsencrypt.enabled", false) && settings.String("ssl.letsencrypt.challenge", "http-01") == "tls-alpn-01"
	if http01Available {
		challengeHandler.Set(challengeStore.HTTPHandler(nil))
		go func() { httpDone <- webServer.Serve(httpListener) }()
		httpServeStarted = true
	}
	var tlsSwitcher *tlsCertificateSwitch
	if sslEnabled || httpsPort > 0 {
		tlsSwitcher = &tlsCertificateSwitch{challenges: challengeStore}
	}
	if tlsALPNAvailable {
		minimumVersion := uint16(tls.VersionTLS12)
		if strings.EqualFold(strings.TrimSpace(settings.String("ssl.min_version", "TLS1.2")), "TLS1.3") {
			minimumVersion = tls.VersionTLS13
		}
		challengeTLSListener := tls.NewListener(httpListener, tlsSwitcher.Config(minimumVersion))
		if httpsListener != nil {
			httpsListener = challengeTLSListener
			httpsServer = &http.Server{Handler: httpsHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
			go func() { httpsDone <- httpsServer.Serve(httpsListener) }()
			httpsServeStarted = true
		} else {
			httpListener = challengeTLSListener
			go func() { httpDone <- webServer.Serve(httpListener) }()
			httpServeStarted = true
		}
	}
	if sslEnabled || httpsPort > 0 {
		webTLSConfig, tlsErr := loadServerTLSConfigWithStore(settings, paths.Config, publicDomains, challengeStore, databaseStore, http01Available, tlsALPNAvailable)
		if tlsErr != nil {
			return tlsErr
		}
		if tlsSwitcher != nil {
			if len(webTLSConfig.Certificates) == 0 {
				return errors.New("TLS-ALPN certificate was not returned")
			}
			tlsSwitcher.Set(webTLSConfig.Certificates[0])
			if !tlsALPNAvailable {
				liveTLSConfig := tlsSwitcher.Config(webTLSConfig.MinVersion)
				if httpsListener != nil {
					httpsListener = tls.NewListener(httpsListener, liveTLSConfig)
				} else {
					httpListener = tls.NewListener(httpListener, liveTLSConfig)
				}
			}
		}
	}
	contactMailer, contactMailerErr := contactEmailSender(ctx, settings, publicDomains)
	if contactMailerErr != nil {
		log.Printf("WARN: SMTP unavailable; email delivery is disabled")
	}
	webApp.SetContactMailSender(contactMailer)
	log.Printf("email.configured=%t", contactMailer != nil)
	var startMirrorWorker func(*database.Store)
	if databaseOptions.Driver != "sqlite" {
		var mirrorWorkerMu sync.Mutex
		var cancelMirror context.CancelFunc
		var mirrorDone chan struct{}
		startMirrorWorker = func(store *database.Store) {
			if store == nil {
				return
			}
			mirrorWorkerMu.Lock()
			defer mirrorWorkerMu.Unlock()
			if mirrorDone != nil {
				return
			}
			mirrorContext, cancel := context.WithCancel(ctx)
			cancelMirror = cancel
			mirrorDone = make(chan struct{})
			go func() {
				defer close(mirrorDone)
				if err := store.RunMirror(mirrorContext); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("ERROR: local SQLite mirror stopped: %v", err)
				}
			}()
		}
		defer func() {
			mirrorWorkerMu.Lock()
			cancel := cancelMirror
			done := mirrorDone
			mirrorWorkerMu.Unlock()
			if cancel != nil {
				cancel()
			}
			if done != nil {
				<-done
			}
		}()
		startMirrorWorker(databaseStore)
		eventsContext, cancelEvents := context.WithCancel(ctx)
		eventsDone := make(chan struct{})
		defer func() {
			cancelEvents()
			<-eventsDone
		}()
		degradedSince := time.Time{}
		lastNotification := time.Time{}
		lastError := "database connection failed"
		logTicker := time.NewTicker(15 * time.Minute)
		notificationInterval := 24 * time.Hour
		go func() {
			defer close(eventsDone)
			defer logTicker.Stop()
			processEvent := func(event databaseMirrorEvent) {
				previousDegradedSince := degradedSince
				degradedSince = databaseEvents.recordAudit(databaseStore, auditLogger, event, degradedSince)
				switch event.kind {
				case "degraded":
					errorText := mirrorErrorText(event.err)
					lastError = errorText
					log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", errorText)
					if notificationEventEnabled(settings, "database_error") {
						values := map[string]string{"error": errorText, "since": localizedEmailTime(event.at, settings.String("i18n.default_language", "en"))}
						if err := sendMaintenanceNotification(ctx, contactMailer, webApp, paths.Config, settings, publicDomains, "database_error", values); err != nil {
							log.Printf("ERROR: database outage notification failed: %v", err)
						}
						lastNotification = event.at
					}
				case "recovered":
					log.Printf("INFO: Database connection recovered, mirror synced")
					if notificationEventEnabled(settings, "database_error") {
						duration := event.at.Sub(previousDegradedSince)
						if duration < 0 {
							duration = 0
						}
						values := map[string]string{
							"since":     localizedEmailTime(previousDegradedSince, settings.String("i18n.default_language", "en")),
							"duration":  duration.Round(time.Second).String(),
							"replayed":  strconv.Itoa(event.recovery.Applied + event.recovery.AlreadyApplied),
							"conflicts": strconv.Itoa(event.recovery.Conflicts),
						}
						if err := sendMaintenanceNotification(ctx, contactMailer, webApp, paths.Config, settings, publicDomains, "database_recovered", values); err != nil {
							log.Printf("ERROR: database recovery notification failed: %v", err)
						}
					}
					lastNotification = time.Time{}
				case "conflict":
					log.Printf("WARN: local database mirror conflict in %s at key %s", event.conflict.Table, event.conflict.RowKey)
				}
			}
			for {
				select {
				case <-eventsContext.Done():
					return
				case <-logTicker.C:
					if !degradedSince.IsZero() {
						log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", lastError)
					}
				case <-databaseEvents.wake:
					for _, event := range databaseEvents.takeAll() {
						processEvent(event)
					}
				}
				if !degradedSince.IsZero() && notificationEventEnabled(settings, "database_error") && !lastNotification.IsZero() && time.Since(lastNotification) >= notificationInterval {
					values := map[string]string{"error": "remote database remains unreachable", "since": localizedEmailTime(degradedSince, settings.String("i18n.default_language", "en"))}
					if err := sendMaintenanceNotification(ctx, contactMailer, webApp, paths.Config, settings, publicDomains, "database_error", values); err != nil {
						log.Printf("ERROR: repeated database outage notification failed: %v", err)
					}
					lastNotification = time.Now()
				}
			}
		}()
	}
	webApp.SetDebugConfig(settings.Sanitized())
	if databaseStore != nil {
		webApp.SetSecurityReportStore(databaseStore)
		encryptionKey, keyErr := base64.StdEncoding.DecodeString(settings.String("security.encryption_key", ""))
		if keyErr == nil && len(encryptionKey) == 32 {
			webApp.SetOwnerTokenStore(databaseStore, encryptionKey, settings.Int("token.max_linked", 25))
			if keyErr := configureOwnerTokenCookieSigningKeys(webApp, databaseStore, cookieSigningKey); keyErr != nil {
				log.Printf("WARN: owner token cookie signing keys could not be fully loaded: %v", keyErr)
			}
			csrfKey, _ := base64.RawStdEncoding.DecodeString(csrfTokenSecret)
			webApp.SetCSRFTokenSecret(csrfKey)
		} else {
			log.Printf("ERROR: owner token persistence unavailable because security.encryption_key is invalid")
		}
	}
	webApp.SetOwnerTokenCookieMaxAge(settings.String("token.cookie_expiry", "1y"))
	cacheConfig, cacheConfigErr := cacheSettings(settings, paths.Config)
	cacheBackend, cacheBackendErr := cache.New(cacheConfig)
	cacheEnabled := strings.ToLower(strings.TrimSpace(cacheConfig.Type)) != "none"
	cacheProbe := func(probeContext context.Context) error {
		if cacheConfigErr != nil || cacheBackendErr != nil {
			return errors.New("cache configuration is unavailable")
		}
		return cache.Probe(probeContext, cacheBackend, cacheConfig.Prefix)
	}
	if cacheConfigErr != nil || cacheBackendErr != nil {
		log.Printf("WARN: cache backend configuration is unavailable; using in-process fallback")
		if cacheBackend != nil {
			_ = cacheBackend.Close()
		}
		cacheBackend, _ = cache.New(cache.Settings{Type: "memory"})
	}
	if cacheBackend != nil {
		defer func() {
			if err := cacheBackend.Close(); err != nil {
				log.Printf("WARN: cache backend close failed")
			}
		}()
	}
	if databaseStore != nil {
		databaseStore.SetOwnerTokenCache(cacheBackend, cacheConfig.Prefix)
	}
	webApp.SetCacheHealthProbe(cacheEnabled, cacheProbe)
	webApp.SetResponseCache(cacheBackend, cacheConfig.Prefix)
	if databaseStore != nil {
		webApp.SetDatabaseHealthProbe(databaseStore.HealthCheck)
		webApp.SetDatabaseStats(databaseStore.PoolStats)
	} else {
		webApp.SetDatabaseHealthProbe(nil)
		webApp.SetDatabaseStats(nil)
	}
	if err := webApp.RefreshCoreHealth(ctx, paths.Data); err != nil {
		log.Printf("WARN: initial core health probe failed")
	}
	webApp.SetCORSSettings(corsSettings(settings, *httpAddress, httpListenPort, httpsPort, sslEnabled, publicDomains, devMode))
	webApp.SetSecurityIPEntries(serverSecurityIPEntries(settings.SecurityIPEntries("security.allowlist")), serverSecurityIPEntries(settings.SecurityIPEntries("security.ip_block.addresses")))
	webApp.SetBlocklistManager(blocklistManager, settings.Bool("security.blocklists.enabled", true), "reject", "", true)
	webApp.SetAbuseNotifier(abuseNotificationHandler(webApp, paths.Config, settings, publicDomains, contactMailer))
	webApp.SetRateLimitSettings(rateLimitSettings(settings), installationSecret)
	if rateLimitCache, ok := cacheBackend.(cache.RateLimiter); ok {
		webApp.SetRateLimitCache(rateLimitCache, cacheConfig.Prefix)
	}
	var maintenanceStartedAt time.Time
	if persistedMaintenance != nil && !maintenanceStateIsTerminal(*persistedMaintenance) {
		maintenanceStartedAt, _ = timestamp.Parse(persistedMaintenance.Since)
	}
	maintenanceJustEntered := false
	beginMaintenance := func() {
		if !maintenanceStartedAt.IsZero() {
			return
		}
		startedAt := time.Now().UTC().Truncate(time.Second)
		state, stateErr := newMaintenanceState(startedAt)
		if stateErr != nil {
			log.Printf("ERROR: cannot create maintenance episode: %v", stateErr)
			return
		}
		if err := saveMaintenanceState(paths.Data, state); err != nil {
			log.Printf("ERROR: cannot persist maintenance state: %v", err)
			return
		}
		maintenanceStartedAt = startedAt
		maintenanceJustEntered = true
		persistedMaintenance = &state
	}
	if databaseStore != nil {
		if err := webApp.SetRateLimitStore(databaseStore); err != nil {
			log.Printf("ERROR: database unavailable while restoring rate-limit counters; starting in maintenance mode: %v", err)
			_ = databaseStore.Close()
			databaseStore = nil
			beginMaintenance()
			webApp.SetMaintenanceReason("database_unavailable")
		}
		if databaseStore != nil {
			if err := webApp.SetIPBlockStore(databaseStore); err != nil {
				log.Printf("ERROR: database unavailable while restoring temporary IP blocks; starting in maintenance mode: %v", err)
				_ = databaseStore.Close()
				databaseStore = nil
				beginMaintenance()
				webApp.SetMaintenanceReason("database_unavailable")
			}
		}
	}
	if databaseStore == nil {
		beginMaintenance()
		webApp.SetMaintenanceReason("database_unavailable")
		if persistedMaintenance != nil && persistedMaintenance.Exhausted {
			webApp.SetMaintenanceProgress(persistedMaintenance.Attempts, nil, nil, true)
		}
		if maintenanceJustEntered && notificationEventEnabled(settings, "maintenance_entered") {
			maintenanceEmailValues := map[string]string{
				"reason": "database_unavailable", "since": localizedEmailTime(maintenanceStartedAt, settings.String("i18n.default_language", "en")),
			}
			if err := sendMaintenanceNotification(ctx, contactMailer, webApp, paths.Config, settings, publicDomains, "maintenance_entered", maintenanceEmailValues); err != nil {
				log.Printf("ERROR: maintenance entry notification failed: %v", err)
			}
		}
	}
	if databaseStore != nil && persistedMaintenance != nil {
		recoveredAt := time.Now().UTC().Truncate(time.Second)
		recoveryStatus := "healthy"
		if len(configManager.HealthDegradedReasons()) > 0 {
			recoveryStatus = "degraded"
		}
		webApp.SetMaintenanceReason("database_unavailable")
		if err := finishMaintenanceRecovery(ctx, databaseStore, auditLogger, contactMailer, webApp, paths.Config, paths.Data, settings, publicDomains, persistedMaintenance, "operator_restart", recoveryStatus, recoveredAt); err != nil {
			log.Printf("ERROR: finish maintenance recovery: %v", err)
		} else {
			webApp.SetMaintenanceReason("")
		}
	}
	databaseRecoveryDone := make(chan struct{})
	if databaseOptionsErr == nil && databaseStore == nil && (databaseDriver != "sqlite" || filepath.IsAbs(databasePath)) && (persistedMaintenance == nil || !persistedMaintenance.Exhausted) {
		retryInterval, retryErr := time.ParseDuration(settings.String("maintenance.self_healing.retry_interval", "30s"))
		if retryErr != nil || retryInterval <= 0 {
			retryInterval = 30 * time.Second
		}
		maxAttempts := settings.Int("maintenance.self_healing.max_attempts", 0)
		nextAttempt := time.Now().UTC().Add(retryInterval)
		attempts := 0
		if persistedMaintenance != nil && !maintenanceStateIsTerminal(*persistedMaintenance) {
			attempts = persistedMaintenance.Attempts
		}
		webApp.SetMaintenanceProgress(attempts, nil, &nextAttempt, false)
		go func() {
			defer close(databaseRecoveryDone)
			ticker := time.NewTicker(retryInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				attemptTime := time.Now().UTC()
				attempts++
				if persistedMaintenance == nil || maintenanceStateIsTerminal(*persistedMaintenance) {
					state, stateErr := newMaintenanceState(attemptTime)
					if stateErr != nil {
						log.Printf("ERROR: cannot create maintenance episode during recovery: %v", stateErr)
						continue
					}
					persistedMaintenance = &state
					maintenanceStartedAt = attemptTime
				}
				persistedMaintenance.Attempts = attempts
				if err := saveMaintenanceState(paths.Data, *persistedMaintenance); err != nil {
					log.Printf("ERROR: persist maintenance attempt count: %v", err)
					continue
				}
				recoveredStore, recoveryErr := database.OpenDatabase(ctx, databaseOptions)
				if recoveryErr == nil {
					generatedSecrets, secretErr := recoveredStore.InitializeGeneratedSecrets(ctx)
					recoveryErr = secretErr
					recoveredSecret := generatedSecrets["installation_secret"]
					recoveredCookieSigningKey := generatedSecrets["cookie_signing_key"]
					recoveredCSRFTokenSecret := generatedSecrets["csrf_token_secret"]
					if recoveryErr == nil {
						recoveryErr = webApp.SetRateLimitStore(recoveredStore)
					}
					if recoveryErr != nil {
						_ = recoveredStore.Close()
					} else {
						databaseStore = recoveredStore
						if databaseOptions.Driver != "sqlite" {
							startMirrorWorker(recoveredStore)
						}
						recoveredStore.SetOwnerTokenCache(cacheBackend, cacheConfig.Prefix)
						webApp.SetSecurityReportStore(recoveredStore)
						webApp.SetDatabaseHealthProbe(recoveredStore.HealthCheck)
						webApp.SetDatabaseStats(recoveredStore.PoolStats)
						webApp.SetRateLimitSettings(rateLimitSettings(settings), recoveredSecret)
						csrfKey, _ := base64.RawStdEncoding.DecodeString(recoveredCSRFTokenSecret)
						webApp.SetCSRFTokenSecret(csrfKey)
						if encryptionKey, decodeErr := base64.StdEncoding.DecodeString(settings.String("security.encryption_key", "")); decodeErr == nil && len(encryptionKey) == 32 {
							webApp.SetOwnerTokenStore(recoveredStore, encryptionKey, settings.Int("token.max_linked", 25))
						}
						if keyErr := configureOwnerTokenCookieSigningKeys(webApp, recoveredStore, recoveredCookieSigningKey); keyErr != nil {
							log.Printf("WARN: owner token cookie signing keys could not be fully loaded after database recovery: %v", keyErr)
						}
						webApp.SetOwnerTokenCookieMaxAge(settings.String("token.cookie_expiry", "1y"))
						recoveredAt := time.Now().UTC().Truncate(time.Second)
						recoveryStatus := "healthy"
						if len(configManager.HealthDegradedReasons()) > 0 {
							recoveryStatus = "degraded"
						}
						for {
							if err := finishMaintenanceRecovery(ctx, databaseStore, auditLogger, contactMailer, webApp, paths.Config, paths.Data, settings, publicDomains, persistedMaintenance, "self_healing", recoveryStatus, recoveredAt); err == nil {
								webApp.SetMaintenanceReason("")
								log.Printf("INFO: database recovered; leaving maintenance mode")
								return
							} else {
								log.Printf("ERROR: finish maintenance recovery: %v", err)
							}
							retry := time.NewTimer(retryInterval)
							select {
							case <-ctx.Done():
								retry.Stop()
								return
							case <-retry.C:
							}
						}
					}
				}
				if maxAttempts > 0 && attempts >= maxAttempts {
					webApp.SetMaintenanceProgress(attempts, &attemptTime, nil, true)
					log.Printf("ERROR: database recovery exhausted after %d attempts", attempts)
					persistedMaintenance.Exhausted = true
					if err := saveMaintenanceState(paths.Data, *persistedMaintenance); err != nil {
						log.Printf("ERROR: persist exhausted maintenance state: %v", err)
					}
					values := map[string]string{
						"reason": "database_unavailable", "attempts": strconv.Itoa(attempts),
						"since": localizedEmailTime(maintenanceStartedAt, settings.String("i18n.default_language", "en")),
					}
					if err := sendMaintenanceNotification(ctx, contactMailer, webApp, paths.Config, settings, publicDomains, "self_healing_exhausted", values); err != nil {
						log.Printf("ERROR: self-healing exhaustion notification failed: %v", err)
					}
					return
				}
				nextAttempt := time.Now().UTC().Add(retryInterval)
				webApp.SetMaintenanceProgress(attempts, &attemptTime, &nextAttempt, false)
				log.Printf("WARN: database recovery attempt failed: %v", recoveryErr)
			}
		}()
	} else {
		if databaseStore == nil && persistedMaintenance != nil && !persistedMaintenance.Exhausted {
			webApp.SetMaintenanceProgress(persistedMaintenance.Attempts, nil, nil, false)
		}
		close(databaseRecoveryDone)
	}
	defer func() {
		flushContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := webApp.FlushRateLimits(flushContext); err != nil {
			log.Printf("ERROR: flush rate-limit counters: %v", err)
		}
	}()
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				flushContext, cancel := context.WithTimeout(ctx, 10*time.Second)
				if err := webApp.FlushRateLimits(flushContext); err != nil && ctx.Err() == nil {
					log.Printf("ERROR: flush rate-limit counters: %v", err)
				}
				cancel()
			}
		}
	}()
	defer func() {
		stop()
		<-flushDone
		<-databaseRecoveryDone
	}()
	var i2pNoProviderWarning sync.Once
	makeI2PConfig := func(values config.Values) i2p.Config {
		expose := values.Bool("i2p.publish_address", false)
		return i2p.Config{
			Enabled: values.Bool("i2p.enabled", false), Expose: expose, Binary: values.String("i2p.binary", ""),
			SAMAddress: values.String("i2p.sam_address", ""), ConfigDir: paths.Config, DataDir: paths.Data, LogDir: paths.Log,
			OnState: func(state string, service *i2p.Service, stateErr error) {
				provider, hostname := "none", ""
				running := state == "running" && service != nil
				if service != nil {
					provider = string(service.Provider())
					hostname = service.Address()
				}
				if state == "running" && hostname != "" {
					log.Printf("INFO: I2P eepsite: %s", hostname)
				}
				if stateErr != nil {
					switch state {
					case "no_provider":
						i2pNoProviderWarning.Do(func() {
							log.Printf("WARN: I2P provider unavailable: %v", stateErr)
						})
					case "unavailable", "error":
						log.Printf("WARN: I2P eepsite unavailable: %v", stateErr)
					}
				}
				active := service != nil && state != "disabled" && state != "no_provider"
				webApp.SetI2PHealth(active, running, state, hostname, provider, expose)
			},
		}
	}
	webApp.SetI2PHealth(false, false, "disabled", "", "none", false)
	childContext, cancelChildren := context.WithCancel(context.Background())
	var childRuntimesDone []<-chan struct{}
	defer func() {
		cancelChildren()
		if err := waitForChildRuntimes(10*time.Second, childRuntimesDone...); err != nil {
			log.Printf("WARN: %v", err)
		}
	}()
	i2pRuntime := i2p.NewRuntime(makeI2PConfig(settings))
	webApp.SetI2PRuntime(i2pRuntime)
	i2pDone := make(chan struct{})
	childRuntimesDone = append(childRuntimesDone, i2pDone)
	go func() {
		defer close(i2pDone)
		i2pRuntime.Run(childContext, server.I2PBackendHandler(webApp.Handler()))
	}()
	var taskRunner *scheduler.Runner
	emailState := newSchedulerEmailState()
	schedulerRuntime := schedulerEmailRuntime(webApp, settings, paths.Config, acmeDomains, contactMailer, emailState, challengeStore, tlsSwitcher, auditLogger, startedElevated)
	schedulerRuntime.sslEnabled = sslEnabled
	schedulerRuntime.blocklistManager = blocklistManager
	schedulerRuntime.geoIPManager = geoIPManager
	if blocklistManager != nil && settings.Bool("security.blocklists.enabled", true) {
		if err := blocklistManager.UpdateMissing(ctx); err != nil {
			log.Printf("WARN: initial blocklist update failed: %v", err)
		}
	}
	if geoIPManager != nil {
		geoIPInitialUpdate.Add(1)
		go func() {
			defer geoIPInitialUpdate.Done()
			if err := geoIPManager.UpdateMissing(ctx); err != nil {
				log.Printf("WARN: initial GeoIP database update failed: %v", err)
			}
		}()
	}
	schedulerRuntime.i2pRuntime = i2pRuntime
	schedulerRuntime.dataDirectory = paths.Data
	schedulerRuntime.cacheDirectory = paths.Cache
	schedulerRuntime.backupDirectory = paths.Backup
	if selected, _, backupErr := chooseBackupDirectory(paths.Backup, paths.Data, projectNameFromExecutable(os.Args[0])); backupErr != nil {
		log.Printf("WARN: backup directories are unavailable at startup: %v", backupErr)
	} else {
		if err := sweepStaleBackupStaging(selected, projectNameFromExecutable(os.Args[0]), time.Now()); err != nil {
			log.Printf("WARN: backup staging sweep at startup failed: %v", err)
		}
		if databaseStore != nil && selected == paths.Backup {
			if err := applyScheduledBackupRetention(databaseStore, settings, paths.Backup, projectNameFromExecutable(os.Args[0]), auditLogger); err != nil {
				log.Printf("WARN: backup retention after startup sync failed: %v", err)
			}
		}
	}
	if noticeErr := deliverServerUpdateRollbackNotices(ctx, paths.Data, settings, schedulerRuntime); noticeErr != nil {
		log.Printf("WARN: update rollback notification delivery failed: %v", noticeErr)
	}
	webApp.SetOperatorToken(settings.String("server.operator_token", ""), configManager.ServerTokenValid())
	webApp.SetCLIBinarySettings(cliBinaryDirectory(settings, paths.Data), settings.Bool("cli.binary_download.require_auth", false), settings.String("update.min_version.cli", ""))
	webApp.SetHealthDegradedReasons(configManager.HealthDegradedReasons())
	webApp.SetRestartRequiredSettings(nil)
	webHandler := webApp.Handler()
	if httpsPort > 0 {
		webHandler = webApp.HTTPSRedirectHandler(webHandler, httpsPort)
	}
	webHandler = challengeStore.HTTPHandler(webHandler)
	challengeHandler.Set(webHandler)
	httpsHandler.Set(webApp.Handler())
	torEnabled := settings.Bool("tor.enabled", true)
	torBinary := settings.String("tor.binary", "")
	torExpose := settings.Bool("tor.publish_address", false)
	var torRuntime *tor.Runtime
	torConfig := tor.Config{
		Enabled: torEnabled, Binary: torBinary, UseNetwork: settings.Bool("tor.outbound", false),
		ConfigDir: paths.Config, DataDir: paths.Data, Debug: resolvedMode.Debug,
		OnStart: func(service *tor.Service) {
			webApp.SetTorService(service)
			if service != nil {
				webApp.SetTorHealth(true, false, "starting", "", false)
			}
		},
		OnState: func(state string, service *tor.Service, stateErr error) {
			if state == "healthy" && service != nil {
				log.Printf("INFO: Tor hidden service: %s", service.OnionAddress())
				webApp.SetTorHealth(true, true, "healthy", service.OnionAddress(), torExpose)
				return
			}
			if state == "unavailable" {
				if stateErr != nil {
					log.Printf("WARN: Tor hidden service unavailable: %v", stateErr)
				}
				webApp.SetTorHealth(true, false, "unavailable", "", false)
			}
		},
	}
	webApp.SetTorConfiguration(torConfig)
	if !torEnabled {
		webApp.SetTorHealth(false, false, "disabled", "", false)
		log.Printf("INFO: Tor hidden service disabled by configuration")
	} else if _, resolveErr := tor.ResolveBinary(torBinary); errors.Is(resolveErr, tor.ErrBinaryNotFound) {
		webApp.SetTorHealth(false, false, "disabled", "", false)
		log.Printf("INFO: Tor binary not found, hidden service disabled")
	} else if resolveErr != nil {
		webApp.SetTorHealth(true, false, "unavailable", "", false)
		log.Printf("WARN: Tor hidden service unavailable: %v", resolveErr)
	} else {
		webApp.SetTorHealth(true, false, "starting", "", false)
		torRuntime = tor.NewRuntime(torConfig)
		webApp.SetTorRuntime(torRuntime)
		torDone := make(chan struct{})
		childRuntimesDone = append(childRuntimesDone, torDone)
		go func() {
			defer close(torDone)
			torRuntime.Run(childContext, server.TorBackendHandler(webApp.Handler()))
		}()
	}
	if databaseStore != nil {
		schedulerRuntime.torRuntime = torRuntime
		webApp.SetSchedulerStatus(databaseStore.LoadSchedulerTasks)
		if !settings.Bool("i2p.enabled", false) {
			if err := databaseStore.SyncSchedulerTasks(ctx, []database.SchedulerTask{{
				ID: "i2p_health", Name: "I2P provider health check", Enabled: false,
				Schedule: "@every 10m",
			}}); err != nil {
				log.Printf("WARN: keep disabled I2P scheduler state: %v", err)
			}
		}
		if torRuntime == nil {
			if err := databaseStore.SyncSchedulerTasks(ctx, []database.SchedulerTask{{
				ID: "tor_health", Name: "Tor hidden service health check", Enabled: false,
				Schedule: "@every 10m",
			}}); err != nil {
				log.Printf("WARN: keep disabled Tor scheduler state: %v", err)
			}
		}
		if startedElevated && updateRestartAfterExit75() {
			schedulerRuntime.requestUpdateRestart = func() {
				updateRestartRequested.Store(true)
				stop()
			}
		}
		definitions := schedulerTaskDefinitions(databaseStore, settings, httpListener.Addr(), paths.Data, schedulerRuntime)
		taskRunner, err = scheduler.NewRunner(databaseStore, definitions, schedulerLocation(settings), time.Hour, schedulerNodeID(), func(level, message string) {
			log.Printf("%s: %s", level, message)
		}, webApp)
		if err == nil {
			err = taskRunner.Start(ctx)
		}
		if err != nil {
			log.Printf("ERROR: built-in scheduler unavailable: %v", err)
			taskRunner = nil
		}
	}
	if taskRunner != nil {
		webApp.SetSchedulerHealthProbe(taskRunner.Healthy)
		defer func() {
			shutdownContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := taskRunner.Stop(shutdownContext); err != nil {
				log.Printf("WARN: scheduler shutdown did not complete: %v", err)
			}
		}()
	}
	if httpsListener != nil {
		if httpsServer == nil {
			httpsServer = &http.Server{Handler: httpsHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
		}
	}
	if err := printStartupBanner(webApp, settings, resolvedMode, defaultLanguage, *color, colorSetting, emojiSetting, httpListener.Addr(), httpsPort, sslEnabled, disclosedToken, contactMailer.Address(), terminalSize); err != nil {
		return fmt.Errorf("write startup banner: %w", err)
	}
	configWatchDone := configManager.Watch(ctx, time.Second, func(values config.Values) {
		i2pRuntime.UpdateConfig(makeI2PConfig(values))
		if databaseStore != nil {
			if err := syncDNSValidationState(ctx, databaseStore, values); err != nil {
				log.Printf("ERROR: synchronize DNS certificate validation state: %v", err)
			}
		}
		if visited["baseurl"] && config.ValidBaseURL(*baseURL) {
			applyBaseURLOverride(values, *baseURL)
		}
		webApp.SetOperatorToken(values.String("server.operator_token", ""), configManager.ServerTokenValid())
		webApp.SetCLIBinarySettings(cliBinaryDirectory(values, paths.Data), values.Bool("cli.binary_download.require_auth", false), values.String("update.min_version.cli", ""))
		webApp.SetDebugConfig(values.Sanitized())
		webApp.SetGeoIPPolicy(geoIPPolicySettings(values))
		webApp.SetOwnerTokenCookieMaxAge(values.String("token.cookie_expiry", "1y"))
		webApp.SetHealthDegradedReasons(configManager.HealthDegradedReasons())
		webApp.SetRestartRequiredSettings(restartRequiredSettings(settings, values))
		webApp.SetPageSettings(pageSettings(values, paths.Data))
		webApp.SetRobotsSettings(server.RobotsSettings{Allow: values.Strings("web.robots.allow", []string{"/", "/api"}), Deny: values.Strings("web.robots.deny", nil)})
		mailSender, mailErr := contactEmailSender(ctx, values, publicDomains)
		if mailErr != nil {
			log.Printf("WARN: SMTP unavailable after configuration reload; email delivery is disabled")
		}
		webApp.SetContactMailSender(mailSender)
		log.Printf("email.configured=%t", mailSender != nil)
		webApp.SetLLMSSettings(llmsSettings(values))
		webApp.SetMetricsSettings(metricsSettings(values, paths.Data))
		remoteWriter.Replace(remoteLogSinks(values, paths.Config, webApp, localLogOutput))
		webApp.SetAccessLogger(openConfiguredAccessLogger(values, paths.Log))
		dictLogger, dictLogRotator := openDICTProtocolLogger(values, paths.Log)
		dictServer.SetLogger(dictLogger)
		webApp.SetProtocolLogRotator(dictLogRotator)
		webApp.SetCORSSettings(corsSettings(values, *httpAddress, httpListenPort, httpsPort, sslEnabled, publicDomains, devMode))
		webApp.SetSecurityIPEntries(serverSecurityIPEntries(values.SecurityIPEntries("security.allowlist")), serverSecurityIPEntries(values.SecurityIPEntries("security.ip_block.addresses")))
		blocklistManager = configuredBlocklistManager(values, paths.Data, *httpAddress, httpListenPort, httpsPort, publicDomains, devMode)
		if blocklistManager != nil && values.Bool("security.blocklists.enabled", true) {
			blocklistManager.Load()
			updateContext, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if err := blocklistManager.UpdateMissing(updateContext); err != nil {
				log.Printf("WARN: blocklist source recovery after configuration reload failed: %v", err)
			}
			cancel()
		}
		webApp.SetBlocklistManager(blocklistManager, values.Bool("security.blocklists.enabled", true), "reject", "", true)
		webApp.SetAbuseNotifier(abuseNotificationHandler(webApp, paths.Config, values, publicDomains, mailSender))
		if taskRunner != nil {
			reloadedSchedulerRuntime := schedulerEmailRuntime(webApp, values, paths.Config, acmeDomains, mailSender, emailState, challengeStore, tlsSwitcher, auditLogger, startedElevated)
			reloadedSchedulerRuntime.sslEnabled = sslEnabled
			reloadedSchedulerRuntime.torRuntime = torRuntime
			reloadedSchedulerRuntime.i2pRuntime = i2pRuntime
			reloadedSchedulerRuntime.dataDirectory = paths.Data
			reloadedSchedulerRuntime.blocklistManager = blocklistManager
			reloadedSchedulerRuntime.geoIPManager = geoIPManager
			reloadedSchedulerRuntime.cacheDirectory = paths.Cache
			reloadedSchedulerRuntime.backupDirectory = schedulerRuntime.backupDirectory
			definitions := schedulerTaskDefinitions(databaseStore, values, httpListener.Addr(), paths.Data, reloadedSchedulerRuntime)
			for _, definition := range definitions {
				if err := taskRunner.UpdateTask(ctx, definition); err != nil {
					log.Printf("ERROR: apply scheduler configuration for %s: %v", definition.ID, err)
				}
			}
			if !values.Bool("i2p.enabled", false) {
				if err := taskRunner.RemoveTask(ctx, "i2p_health"); err != nil {
					log.Printf("ERROR: remove scheduler task i2p_health: %v", err)
				}
			}
			if !values.Bool("tor.enabled", true) || torRuntime == nil {
				if err := taskRunner.RemoveTask(ctx, "tor_health"); err != nil {
					log.Printf("ERROR: remove scheduler task tor_health: %v", err)
				}
			}
		}
		webApp.SetRateLimitSettings(rateLimitSettings(values), installationSecret)
		if !languagePinned {
			reloadedLanguage := values.String("i18n.default_language", "en")
			if supportedLanguage(reloadedLanguage) {
				webApp.SetDefaultLanguage(reloadedLanguage)
			} else {
				log.Printf("WARN: unsupported i18n.default_language after reload; using en")
				webApp.SetDefaultLanguage("en")
			}
		}
		if fmt.Sprint(values["server"].(map[string]any)["port"]) != fmt.Sprint(settings["server"].(map[string]any)["port"]) || values.String("server.address", "[::]") != settings.String("server.address", "[::]") || values.Bool("dictd.enabled", true) != settings.Bool("dictd.enabled", true) || values.Int("dictd.port", 2628) != settings.Int("dictd.port", 2628) || values.String("dictd.address", "[::]") != settings.String("dictd.address", "[::]") {
			log.Printf("WARN: listener configuration changed; restart is required")
		}
		log.Printf("configuration reloaded")
	})
	childRuntimesDone = append(childRuntimesDone, configWatchDone)
	connections := make(chan struct{}, 256)
	var dictConnections sync.WaitGroup
	dictAcceptDone := make(chan struct{})
	if dictListener != nil {
		go func() {
			defer close(dictAcceptDone)
			for {
				conn, err := dictListener.Accept()
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("DICT accept failed: %v", err)
					}
					return
				}
				select {
				case connections <- struct{}{}:
					dictConnections.Add(1)
					go func() {
						defer dictConnections.Done()
						defer func() { <-connections }()
						if err := dictServer.ServeConn(ctx, conn); err != nil && ctx.Err() == nil {
							log.Printf("DICT connection failed: %v", err)
						}
					}()
				default:
					_ = conn.Close()
				}
			}
		}()
	} else {
		close(dictAcceptDone)
	}
	shutdownDone := make(chan struct{})
	startedAt := time.Time{}
	serverStarted := false
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		gracefulShutdownWithHTTPS(webServer, httpsServer, dictListener, webApp.SetShuttingDown, func(shutdownCtx context.Context) error {
			select {
			case <-dictAcceptDone:
			case <-shutdownCtx.Done():
				return errors.New("DICT listener did not stop before the shutdown deadline")
			}
			dictDone := make(chan struct{})
			go func() {
				dictConnections.Wait()
				close(dictDone)
			}()
			select {
			case <-dictDone:
				return nil
			case <-shutdownCtx.Done():
				return errors.New("DICT connections did not drain before the shutdown deadline")
			}
		})
		cancelChildren()
		if err := waitForChildRuntimes(10*time.Second, childRuntimesDone...); err != nil {
			log.Printf("WARN: %v", err)
		}
	}()
	defer func() {
		stop()
		<-shutdownDone
		if serverStarted {
			reason := serverShutdownReason(updateRestartRequested.Load())
			recordAuditEvent(databaseStore, auditLogger, auditlog.Event{
				Name: "server.stopped", Category: "server", Severity: "info",
				Actor: auditlog.Actor{Type: "system"}, Result: "success",
				Details: map[string]any{"reason": reason, "uptime_seconds": int64(time.Since(startedAt).Seconds())},
			})
		}
	}()
	listenerProtocol := "HTTP"
	if httpsPort == 0 && sslEnabled {
		listenerProtocol = "HTTPS"
	}
	if dictListener != nil {
		log.Printf("dict %s listening: %s %s, DICT %s", Version, listenerProtocol, httpListener.Addr(), dictListener.Addr())
	} else {
		log.Printf("dict %s listening: %s %s, DICT disabled", Version, listenerProtocol, httpListener.Addr())
	}
	startedAt = time.Now().UTC()
	serverStarted = true
	if !httpServeStarted {
		go func() { httpDone <- webServer.Serve(httpListener) }()
		httpServeStarted = true
	}
	if httpsServer != nil && !httpsServeStarted {
		go func() { httpsDone <- httpsServer.Serve(httpsListener) }()
		httpsServeStarted = true
	}
	if ready != nil {
		close(ready)
	}
	recordAuditEvent(databaseStore, auditLogger, auditlog.Event{
		Name: "server.started", Category: "server", Severity: "info",
		Actor: auditlog.Actor{Type: "system"}, Result: "success",
		Details: map[string]any{"version": Version, "mode": appModeLabel(resolvedMode)},
	})
	if httpsServer != nil {
		log.Printf("dict HTTPS listening: %s", httpsListener.Addr())
		if !httpsServeStarted {
			go func() { httpsDone <- httpsServer.Serve(httpsListener) }()
		}
		if !httpServeStarted {
			go func() { httpDone <- webServer.Serve(httpListener) }()
		}
		if updateAttempt != "" {
			if err := completeServerUpdateAttempt(ctx, httpListener.Addr(), settings, settingsHTTPSOnly(settings, sslEnabled), paths.Data, updateAttempt, updateAttemptDeadline); err != nil {
				return fmt.Errorf("server update candidate did not become ready: %w", err)
			}
			if !updateAttemptFromMarker {
				if err := finalizeOwnedServerUpdate(executable, paths.Data, updateAttempt, startedElevated, auditLogger); err != nil {
					return fmt.Errorf("finalize ready per-user server update: %w", err)
				}
			}
			if updateWatchdog != nil {
				updateWatchdog.Stop()
			}
		}
		select {
		case httpsErr := <-httpsDone:
			if updateWatchdogExpired.Load() {
				return errors.New("server update candidate exceeded its readiness deadline")
			}
			if errors.Is(httpsErr, http.ErrServerClosed) {
				return serverUpdateRestartExit(updateRestartRequested.Load())
			}
			return httpsErr
		case httpErr := <-httpDone:
			if updateWatchdogExpired.Load() {
				return errors.New("server update candidate exceeded its readiness deadline")
			}
			if errors.Is(httpErr, http.ErrServerClosed) {
				return serverUpdateRestartExit(updateRestartRequested.Load())
			}
			return httpErr
		}
	}
	if !httpServeStarted {
		go func() { httpDone <- webServer.Serve(httpListener) }()
	}
	if updateAttempt != "" {
		if err := completeServerUpdateAttempt(ctx, httpListener.Addr(), settings, settingsHTTPSOnly(settings, sslEnabled), paths.Data, updateAttempt, updateAttemptDeadline); err != nil {
			return fmt.Errorf("server update candidate did not become ready: %w", err)
		}
		if !updateAttemptFromMarker {
			if err := finalizeOwnedServerUpdate(executable, paths.Data, updateAttempt, startedElevated, auditLogger); err != nil {
				return fmt.Errorf("finalize ready per-user server update: %w", err)
			}
		}
		if updateWatchdog != nil {
			updateWatchdog.Stop()
		}
	}
	err = <-httpDone
	if updateWatchdogExpired.Load() {
		return errors.New("server update candidate exceeded its readiness deadline")
	}
	if errors.Is(err, http.ErrServerClosed) {
		return serverUpdateRestartExit(updateRestartRequested.Load())
	}
	return err
}

func extractServiceCommand(args []string) (string, []string, error) {
	result := make([]string, 0, len(args))
	service := ""
	for index := 0; index < len(args); index++ {
		if args[index] != "--service" {
			result = append(result, args[index])
			continue
		}
		if service != "" {
			return "", nil, usageError{message: "--service may be specified only once"}
		}
		if index+1 >= len(args) {
			return "", nil, usageError{message: "--service requires an action"}
		}
		index++
		service = args[index]
		switch service {
		case "start", "restart", "stop", "reload", "--install", "--uninstall", "--disable", "--help":
		default:
			return "", nil, usageError{message: "invalid --service action: " + service}
		}
	}
	return service, result, nil
}

func runServiceCommand(action, language string) (result error) {
	language = serverCLIHelpLanguage(language)
	if action == "--help" {
		return writeServiceHelp(os.Stdout, language)
	}
	defer func() {
		if result != nil {
			result = localizedServiceError(result, language)
		}
	}()
	manager, err := svcmgr.Detect()
	if err != nil {
		if action == "--install" && errors.Is(err, svcmgr.ErrUnavailable) {
			_, writeErr := fmt.Fprintln(os.Stdout, i18n.Text(language, "cli.service.no_user_service"))
			return writeErr
		}
		return err
	}
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	if action == "--install" {
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve server executable: %w", err)
		}
		if !svcmgr.CanInstallSystemService(manager, identity.name) {
			if err := svcmgr.InstallUser(context.Background(), manager, identity.name, identity.organization, executable); err != nil {
				if errors.Is(err, svcmgr.ErrUnavailable) {
					_, writeErr := fmt.Fprintln(os.Stdout, i18n.Text(language, "cli.service.no_user_service"))
					return writeErr
				}
				return err
			}
			return nil
		}
		if err := svcmgr.Install(context.Background(), manager, identity.name, identity.organization, executable); err != nil {
			return serviceManagementError(err)
		}
		return nil
	}
	elevated := svcmgr.IsElevated()
	if !elevated {
		userManager, userInstalled, err := svcmgr.DetectUserService(context.Background(), identity.name, identity.launchdLabel)
		if err != nil {
			return err
		}
		if userInstalled {
			if action == "--disable" || action == "--uninstall" {
				if action == "--uninstall" {
					return runConfirmedServiceUninstall(func() (bool, error) {
						confirmed, confirmErr := confirmServiceUninstallFromTerminal(language)
						if !confirmed && confirmErr == nil {
							_, confirmErr = fmt.Fprintln(os.Stdout, i18n.Text(language, "cli.service.uninstall_cancelled"))
						}
						return confirmed, confirmErr
					}, func() error {
						return serviceManagementError(svcmgr.RemoveUser(context.Background(), userManager, identity.name, identity.organization, identity.launchdLabel, true))
					})
				}
				return svcmgr.RemoveUser(context.Background(), userManager, identity.name, identity.organization, identity.launchdLabel, false)
			}
			return svcmgr.ControlUser(context.Background(), userManager, action, identity.name, identity.launchdLabel)
		}
		if serviceSystemActionNeedsPrivilege(action, elevated, false) {
			return exitError{code: 77, err: errors.New(i18n.Text(language, "cli.service.system_privilege_required"))}
		}
	}
	if action == "--disable" || action == "--uninstall" {
		if action == "--uninstall" {
			return runConfirmedServiceUninstall(func() (bool, error) {
				confirmed, confirmErr := confirmServiceUninstallFromTerminal(language)
				if !confirmed && confirmErr == nil {
					_, confirmErr = fmt.Fprintln(os.Stdout, i18n.Text(language, "cli.service.uninstall_cancelled"))
				}
				return confirmed, confirmErr
			}, func() error {
				return serviceManagementError(svcmgr.Remove(context.Background(), manager, identity.name, identity.organization, true))
			})
		}
		return svcmgr.Remove(context.Background(), manager, identity.name, identity.organization, false)
	}
	return svcmgr.Control(context.Background(), manager, action, identity.name)
}

func serviceManagementError(err error) error {
	if errors.Is(err, svcmgr.ErrServiceAccountToolsUnavailable) || errors.Is(err, svcmgr.ErrUnavailable) {
		return exitError{code: 69, err: err}
	}
	return err
}

func localizedServiceError(err error, language string) error {
	code := ExitCode(err)
	if code == 69 || errors.Is(err, svcmgr.ErrServiceAccountToolsUnavailable) || errors.Is(err, svcmgr.ErrUnavailable) {
		return exitError{code: 69, err: errors.New(i18n.Text(language, "cli.service.manager_unavailable"))}
	}
	if code == 77 || strings.Contains(strings.ToLower(err.Error()), "privilege") || strings.Contains(strings.ToLower(err.Error()), "permission denied") || strings.Contains(strings.ToLower(err.Error()), "access is denied") {
		return exitError{code: 77, err: errors.New(i18n.Text(language, "cli.service.permission_denied"))}
	}
	return exitError{code: code, err: errors.New(i18n.Text(language, "cli.service.operation_failed"))}
}

func writeServiceHelp(output io.Writer, language string) error {
	identity, identityErr := currentServiceIdentity()
	if identityErr != nil {
		identity.name = filepath.Base(os.Args[0])
	}
	status := serviceHelpStatus(identity)
	values := map[string]string{
		"{installed}": i18n.Text(language, "cli.service."+status.installed),
		"{state}":     i18n.Text(language, "cli.service.state."+status.state),
		"{autostart}": i18n.Text(language, "cli.service."+status.autostart),
		"{pid}":       i18n.Text(language, "cli.service.pid_unavailable"),
	}
	if status.pid > 0 {
		values["{pid}"] = strconv.Itoa(status.pid)
	}
	text := i18n.Text(language, "cli.service.help")
	text = strings.NewReplacer("{name}", identity.name, "{installed}", values["{installed}"], "{state}", values["{state}"], "{autostart}", values["{autostart}"], "{pid}", values["{pid}"]).Replace(text)
	_, err := io.WriteString(output, text)
	if err != nil {
		return exitError{code: 74, err: errors.New(i18n.Text(language, "cli.service.output_failed"))}
	}
	return nil
}

type serviceHelpSnapshot struct {
	installed string
	state     string
	autostart string
	pid       int
}

func serviceHelpStatus(identity serviceIdentity) serviceHelpSnapshot {
	status := svcmgr.QueryStatus(identity.name, identity.organization)
	if status.Installed == "" || status.State == "" || status.AutoStart == "" {
		return serviceHelpSnapshot{installed: "unknown", state: "unknown", autostart: "unknown"}
	}
	return serviceHelpSnapshot{installed: status.Installed, state: status.State, autostart: status.AutoStart, pid: status.PID}
}

func runConfirmedServiceUninstall(confirm func() (bool, error), uninstall func() error) error {
	confirmed, err := confirm()
	if err != nil || !confirmed {
		return err
	}
	return uninstall()
}

func confirmServiceUninstall(input io.Reader, output io.Writer, language string) (bool, error) {
	if _, err := fmt.Fprintln(output, i18n.Text(language, "cli.service.uninstall_confirm")); err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer = strings.TrimSpace(strings.ToLower(answer))
	return answer == "y" || answer == "yes", nil
}

func confirmServiceUninstallFromTerminal(language string) (bool, error) {
	return confirmServiceUninstall(os.Stdin, os.Stdout, language)
}

func serviceSystemActionNeedsPrivilege(action string, elevated, userInstalled bool) bool {
	if elevated || userInstalled || action == "--install" || action == "--help" {
		return false
	}
	switch action {
	case "--disable", "--uninstall", "start", "stop", "restart", "reload":
		return true
	default:
		return false
	}
}

func serverCLIHelpLanguage(language string) string {
	resolved, _ := resolveOutputLanguage("en", "default", language)
	return resolved
}

func printServerHelp(output io.Writer, language string) {
	help := strings.NewReplacer(
		"{name}", filepath.Base(os.Args[0]),
		"{version}", Version,
	).Replace(i18n.Text(language, "cli.server.help"))
	_, _ = io.WriteString(output, help)
}

func maintenanceHelpRequested(command string, arguments []string) bool {
	if command == "--help" || command == "-h" {
		return true
	}
	for _, argument := range arguments {
		if argument == "--help" || argument == "-h" {
			return true
		}
	}
	return false
}

func remoteLogSinks(values config.Values, configDir string, webApp *server.Server, localOutput io.Writer) []remotelog.Sink {
	sinks := make([]remotelog.Sink, 0, 2)
	secrets := remoteLogSecrets(values)
	if values.String("metric.loki.url", "") != "" {
		loki, err := remotelog.New(remotelog.Options{
			URL: values.String("metric.loki.url", ""), Tenant: values.String("metric.loki.tenant", ""),
			Token: values.String("metric.loki.push_token", ""), Username: values.String("metric.loki.user", ""),
			Password: values.String("metric.loki.password", ""), Service: "dict",
			Environment: values.String("metric.loki.environment", ""), Debug: values.Bool("metric.loki.debug", false),
			Secrets: secrets, OnStatus: webApp.UpdateLokiDelivery,
			OnDropped: func() { webApp.RecordRemoteLogDropped("loki") },
			OnWarning: func(message string) { _, _ = fmt.Fprintln(localOutput, "WARN: "+message) },
		})
		if err != nil {
			failure := "invalid_config"
			webApp.UpdateLokiDelivery("error", 0, nil, &failure)
			log.Printf("WARN: Loki delivery disabled because its configuration is invalid: %v", err)
		} else {
			webApp.UpdateLokiDelivery("idle", 0, nil, nil)
			sinks = append(sinks, loki)
		}
	}
	if values.String("logging.syslog.address", "") != "" {
		syslogSink, err := remotelog.NewSyslog(remotelog.SyslogOptions{
			Address: values.String("logging.syslog.address", ""), Transport: values.String("logging.syslog.transport", "udp"),
			AppName: "dict", Facility: values.String("logging.syslog.facility", "user"),
			TLSVerifyPeer: values.Bool("logging.syslog.tls.verify", true), TLSVerifyPeerSet: true,
			ConfigDir: configDir, TLSCAFile: values.String("logging.syslog.tls.ca", ""),
			TLSClientCertFile: values.String("logging.syslog.tls.cert", ""),
			TLSClientKeyFile:  values.String("logging.syslog.tls.key", ""),
			ForwardDebug:      values.Bool("logging.syslog.debug", false), Secrets: secrets,
			OnDropped: func() { webApp.RecordRemoteLogDropped("syslog") },
			OnWarning: func(message string) { _, _ = fmt.Fprintln(localOutput, "WARN: "+message) },
		})
		if err != nil {
			log.Printf("WARN: remote syslog delivery disabled because its configuration is invalid: %v", err)
		} else {
			sinks = append(sinks, syslogSink)
		}
	}
	return sinks
}

func remoteLogSecrets(values config.Values) []string {
	secrets := make([]string, 0)
	collectRemoteSecrets(values, "", &secrets)
	return secrets
}

func collectRemoteSecrets(value any, key string, secrets *[]string) {
	key = strings.ToLower(key)
	secretKey := strings.Contains(key, "secret") || strings.Contains(key, "password") || strings.Contains(key, "token") || strings.Contains(key, "credential")
	switch item := value.(type) {
	case config.Values:
		for childKey, child := range item {
			collectRemoteSecrets(child, key+"."+childKey, secrets)
		}
	case map[string]any:
		for childKey, child := range item {
			collectRemoteSecrets(child, key+"."+childKey, secrets)
		}
	case string:
		if secretKey && strings.TrimSpace(item) != "" {
			*secrets = append(*secrets, item)
		}
	case []any:
		for _, child := range item {
			collectRemoteSecrets(child, key, secrets)
		}
	}
}

func auditChainFailureDetails(file string, failure error) map[string]any {
	details := map[string]any{"file": file}
	message := failure.Error()
	switch {
	case strings.Contains(message, "anchor mismatch"):
		details["reason"] = "anchor_mismatch"
	case strings.Contains(message, "anchor missing"):
		details["reason"] = "anchor_missing"
	default:
		const prefix = "audit chain invalid at line "
		line := strings.TrimPrefix(message, prefix)
		if line != message {
			if lineNumber, err := strconv.Atoi(line); err == nil && lineNumber > 0 {
				details["line"] = lineNumber
			} else {
				details["reason"] = "anchor_mismatch"
			}
		} else {
			details["reason"] = "anchor_mismatch"
		}
	}
	return details
}

func configuredLogRetention(settings config.Values, path string) string {
	if count := settings.Int(path, -1); count >= 0 {
		if count == 0 {
			return "none"
		}
		return strconv.Itoa(count)
	}
	value := strings.ToLower(strings.TrimSpace(settings.String(path, "none")))
	if value == "0" {
		return "none"
	}
	return value
}

func securityReportRetentionDays(settings config.Values) int {
	value := strings.TrimSpace(settings.String("security.reports.retention", "365d"))
	value = strings.TrimSuffix(value, "d")
	days, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return days
}

func notificationEventEnabled(settings config.Values, event string) bool {
	for _, configured := range settings.Strings("notify.email.events", nil) {
		if strings.EqualFold(strings.TrimSpace(configured), event) {
			return true
		}
	}
	return false
}

func complianceStandardEnabled(settings config.Values, standard string) bool {
	for _, configured := range settings.Strings("compliance.standards", nil) {
		if strings.EqualFold(strings.TrimSpace(configured), standard) {
			return true
		}
	}
	return false
}

func effectiveAuditRetention(settings config.Values) (string, bool) {
	minimumDays := 0
	for _, standard := range []struct {
		key  string
		days int
	}{
		{key: "gdpr", days: 365}, {key: "ccpa", days: 365},
		{key: "hipaa", days: 2190}, {key: "soc2", days: 365},
		{key: "pci_dss", days: 365}, {key: "iso27001", days: 1095},
	} {
		if complianceStandardEnabled(settings, standard.key) && standard.days > minimumDays {
			minimumDays = standard.days
		}
	}
	configured := strings.ToLower(configuredLogRetention(settings, "logging.audit_log.retention"))
	if minimumDays == 0 || configured == "forever" {
		return configured, false
	}
	configuredDays := auditRetentionDays(configured)
	if configuredDays >= minimumDays {
		return configured, false
	}
	return strconv.Itoa(minimumDays) + "d", true
}

func auditRetentionDays(value string) int {
	if len(value) < 2 {
		return 0
	}
	count, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || count < 1 {
		return 0
	}
	switch value[len(value)-1] {
	case 'd':
		return count
	case 'w':
		return count * 7
	case 'm':
		return count * 30
	default:
		return 0
	}
}

func importDNSKeyFile(manager *config.Manager, settings config.Values, configDirectory string) (config.Values, []string) {
	ssl, ok := settings["ssl"].(map[string]any)
	if !ok {
		return settings, nil
	}
	letsencrypt, ok := ssl["letsencrypt"].(map[string]any)
	if !ok {
		return settings, nil
	}
	dns, ok := letsencrypt["dns"].(map[string]any)
	if !ok {
		return settings, nil
	}
	credentials, ok := dns["credentials"].(map[string]any)
	if !ok {
		return settings, nil
	}
	configuredPath, ok := credentials["DNSUPDATE_TSIG_FILE"].(string)
	configuredPath = strings.TrimSpace(configuredPath)
	if !ok || configuredPath == "" {
		return settings, nil
	}
	path := acme.ResolveTSIGFilePath(configDirectory, configuredPath)
	imported, valid := readDNSKeyFile(configuredPath, configDirectory)
	if !valid {
		return settings, nil
	}
	return applyImportedDNSKeyFile(manager, settings, path, imported)
}

func readDNSKeyFile(configuredPath, configDirectory string) (map[string]string, bool) {
	configuredPath = strings.TrimSpace(configuredPath)
	if !filepath.IsAbs(configuredPath) && !filepath.IsLocal(configuredPath) {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s invalid path", configuredPath)
		return nil, false
	}
	path := acme.ResolveTSIGFilePath(configDirectory, configuredPath)
	info, err := os.Lstat(path)
	if err != nil {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s unavailable", path)
		return nil, false
	}
	if !info.Mode().IsRegular() {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s not regular", path)
		return nil, false
	}
	if info.Mode().Perm()&0044 != 0 {
		log.Printf("WARN: DNSUPDATE_TSIG_FILE %s is readable by group or others", path)
	}
	imported, err := acme.ImportTSIGFile(path)
	if err != nil {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s invalid", path)
		return nil, false
	}
	return imported, true
}

func applyImportedDNSKeyFile(manager *config.Manager, settings config.Values, path string, imported map[string]string) (config.Values, []string) {
	if len(imported) == 0 {
		return settings, nil
	}
	ssl, _ := settings["ssl"].(map[string]any)
	letsencrypt, _ := ssl["letsencrypt"].(map[string]any)
	dns, _ := letsencrypt["dns"].(map[string]any)
	credentials, _ := dns["credentials"].(map[string]any)
	toPersist := make(map[string]string, len(imported))
	changedKeys := make([]string, 0, len(imported))
	for key, value := range imported {
		if key == "DNSUPDATE_NAMESERVER" {
			if existing, _ := credentials[key].(string); strings.TrimSpace(existing) != "" {
				continue
			}
		}
		if current, _ := credentials[key].(string); current == value {
			continue
		}
		toPersist[key] = value
		changedKeys = append(changedKeys, "ssl.letsencrypt.dns.credentials."+key)
	}
	if len(toPersist) == 0 {
		return settings, nil
	}
	if err := manager.SetDNSCredentialValues(toPersist); err != nil {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s settings update failed", path)
		return settings, nil
	}
	loaded, err := manager.Load()
	if err != nil {
		log.Printf("ERROR: DNSUPDATE_TSIG_FILE %s settings reload failed", path)
		return settings, nil
	}
	log.Printf("INFO: imported DNSUPDATE_TSIG_FILE settings")
	sort.Strings(changedKeys)
	return loaded, changedKeys
}

func gracefulShutdown(webServer *http.Server, dictListener net.Listener, markShuttingDown func(), waitForDICT func(context.Context) error) {
	gracefulShutdownWithHTTPS(webServer, nil, dictListener, markShuttingDown, waitForDICT)
}

func gracefulShutdownWithHTTPS(webServer, httpsServer *http.Server, dictListener net.Listener, markShuttingDown func(), waitForDICT func(context.Context) error) {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if dictListener != nil {
		if err := dictListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("WARN: close DICT listener: %v", err)
		}
	}
	markShuttingDown()
	if httpsServer != nil {
		if err := httpsServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("WARN: HTTPS shutdown timed out or failed: %v", err)
			if closeErr := httpsServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				log.Printf("WARN: force-close HTTPS connections: %v", closeErr)
			}
		}
	}
	if err := webServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("WARN: HTTP shutdown timed out or failed: %v", err)
		if closeErr := webServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
			log.Printf("WARN: force-close HTTP connections: %v", closeErr)
		}
	}
	if err := waitForDICT(shutdownCtx); err != nil {
		log.Printf("WARN: %v", err)
	}
	log.Printf("INFO: graceful shutdown complete")
}

func waitForChildRuntimes(timeout time.Duration, done ...<-chan struct{}) error {
	if len(done) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, childDone := range done {
		select {
		case <-childDone:
		case <-ctx.Done():
			return errors.New("child processes did not stop before the shutdown deadline")
		}
	}
	return nil
}

func cliBinaryDirectory(_ config.Values, dataDirectory string) string {
	return filepath.Join(dataDirectory, "cli")
}

func rateLimitSettings(values config.Values) server.RateLimitSettings {
	return server.RateLimitSettings{
		ReadRequests: values.Int("limit.rate.read.requests", 120), ReadWindow: time.Duration(60) * time.Second,
		WriteRequests: values.Int("limit.rate.write.requests", 10), WriteWindow: time.Duration(60) * time.Second,
		HealthRequests: values.Int("limit.rate.health.requests", 120), HealthWindow: time.Duration(60) * time.Second,
		GlobalBurst: values.Int("limit.rate.per_client_max", 240), StrictRequests: values.Int("limit.rate.token_ops.requests", 10),
		StrictWindow:        time.Duration(900) * time.Second,
		AuthFailureRequests: values.Int("limit.rate.auth_failures.per_ip", 5), AuthFailureWindow: time.Duration(900) * time.Second,
		AuthPrefixRequests: 20, AuthGlobalRequests: 1000,
	}
}

func metricsSettings(values config.Values, dataDir string) server.MetricsSettings {
	return server.MetricsSettings{
		Enabled: values.Bool("metric.enabled", true), RootEnabled: values.Bool("metric.root_alias", true),
		AllowUnauthenticated: values.Bool("metric.allow_unauthenticated", false),
		PrometheusToken:      values.String("metric.prometheus.token", ""),
		GrafanaToken:         values.String("metric.grafana.token", ""),
		LokiToken:            values.String("metric.loki.status_token", ""),
		LokiEnabled:          values.String("metric.loki.url", "") != "", IncludeRuntime: true,
		IncludeSystem: true, DataDir: dataDir,
		DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
	}
}

func settingsHTTPSOnly(values config.Values, sslEnabled bool) bool {
	httpPort, httpsPort, err := config.ListenerPorts(values["server"].(map[string]any)["port"])
	return err == nil && httpsPort == 0 && (sslEnabled || httpPort == 443)
}

func configuredSSLEnabled(values config.Values, configDirectory string, domains []string) bool {
	ssl, ok := values["ssl"].(map[string]any)
	if !ok {
		return false
	}
	configured, ok := ssl["enabled"]
	if !ok {
		return false
	}
	switch value := configured.(type) {
	case bool:
		return value
	case string:
		if !strings.EqualFold(strings.TrimSpace(value), "auto") {
			return config.ParseBoolOrDefault("ssl.enabled", value, false)
		}
		if values.Bool("ssl.letsencrypt.enabled", false) {
			return true
		}
		_, err := loadServerTLSConfig(values, configDirectory, domains)
		return err == nil
	default:
		return false
	}
}

func cacheSettings(values config.Values, configDirectory string) (cache.Settings, error) {
	settings := cache.Settings{
		Type: values.String("db.cache.type", "memory"), URL: values.String("db.cache.url", ""),
		Host: values.String("db.cache.host", "localhost"), Port: values.Int("db.cache.port", 6379),
		Username: values.String("db.cache.user", ""), Password: values.String("db.cache.password", ""),
		DB: values.Int("db.cache.db", 0), PoolSize: values.Int("db.cache.pool_size", 10),
		Prefix: values.String("db.cache.key_prefix", "dict:"),
	}
	tlsMode := strings.ToLower(strings.TrimSpace(values.String("db.cache.tls.mode", "")))
	settings.TLSMode = tlsMode
	settings.TLS = tlsMode != "off" && (tlsMode != "" || strings.HasPrefix(settings.URL, "rediss://") || strings.HasPrefix(settings.URL, "valkeys://"))
	settings.TLSSkipVerify = tlsMode != "verify-ca" && tlsMode != "verify-full"
	if settings.Prefix == "" {
		settings.Prefix = "dict:"
	}
	timeout, err := time.ParseDuration(values.String("db.cache.timeout", "5s"))
	if err != nil || timeout <= 0 {
		return settings, errors.New("invalid cache timeout")
	}
	settings.Timeout = timeout
	ttl, err := time.ParseDuration("1h")
	if err != nil || ttl <= 0 {
		return settings, errors.New("invalid cache TTL")
	}
	settings.TTL = ttl
	for _, option := range []struct {
		key    string
		target *string
	}{
		{key: "db.cache.tls.ca", target: &settings.TLSCA},
		{key: "db.cache.tls.cert", target: &settings.TLSCert},
		{key: "db.cache.tls.key", target: &settings.TLSKey},
	} {
		name := strings.TrimSpace(values.String(option.key, ""))
		if name == "" {
			continue
		}
		resolved, err := config.SafeFilePath(filepath.Join(configDirectory, "ssl"), name)
		if err != nil {
			return settings, errors.New("invalid cache TLS file path")
		}
		*option.target = resolved
	}
	return settings, nil
}

func applyBaseURLOverride(values config.Values, baseURL string) {
	serverValues, ok := values["server"].(map[string]any)
	if ok {
		serverValues["base_path"] = baseURL
	}
}

func configuredPathOptions(options config.PathOptions, values config.Values) config.PathOptions {
	if options.Data == "" && os.Getenv("DATA_DIR") == "" {
		options.Data = values.String("data.dir", "")
	}
	if options.Cache == "" && os.Getenv("CACHE_DIR") == "" {
		options.Cache = values.String("cache.dir", "")
	}
	if options.Log == "" && os.Getenv("LOG_DIR") == "" {
		options.Log = values.String("logging.dir", "")
	}
	if options.Backup == "" && os.Getenv("BACKUP_DIR") == "" {
		options.Backup = values.String("backup.dir", "")
	}
	return options
}

func openConfiguredAccessLogger(settings config.Values, logDirectory string) *server.AccessLogger {
	accessFile := configuredLogFile(settings.String("logging.access_log.file", "access.log"), "access.log", logDirectory)
	errorFile := configuredLogFile(settings.String("logging.error_log.file", "error.log"), "error.log", logDirectory)
	if accessFile == errorFile {
		log.Printf("WARN: logging.access_log.file and logging.error_log.file must be different; restoring the default filenames")
		accessFile = configuredLogFile("access.log", "access.log", logDirectory)
		errorFile = configuredLogFile("error.log", "error.log", logDirectory)
	}
	if accessFile == "dict-access.log" || accessFile == "dict-error.log" {
		log.Printf("WARN: HTTP access log filename conflicts with a DICT log stream; using access.log")
		accessFile = configuredLogFile("access.log", "access.log", logDirectory)
	}
	if errorFile == "dict-access.log" || errorFile == "dict-error.log" {
		log.Printf("WARN: HTTP error log filename conflicts with a DICT log stream; using error.log")
		errorFile = configuredLogFile("error.log", "error.log", logDirectory)
	}
	accessPath, accessPathErr := config.SafeFilePath(logDirectory, accessFile)
	errorPath, errorPathErr := config.SafeFilePath(logDirectory, errorFile)
	if accessPathErr != nil || errorPathErr != nil {
		log.Printf("WARN: HTTP access logging is unavailable because a log path is invalid")
		return nil
	}
	rotate := settings.String("logging.rotate", "weekly,50MB")
	keep := configuredLogRetention(settings, "logging.retention")
	compress := settings.Bool("logging.compress", false)
	accessRotate := settings.String("logging.access_log.rotate", "monthly")
	accessWriter, err := securitylog.Open(securitylog.Options{Path: accessPath, Format: "text", Rotate: accessRotate, Keep: keep, Compress: compress, AppName: "dict"})
	if err != nil {
		log.Printf("WARN: HTTP access logging is unavailable")
		return nil
	}
	errorWriter, err := securitylog.Open(securitylog.Options{Path: errorPath, Format: "text", Rotate: rotate, Keep: keep, Compress: compress, AppName: "dict"})
	if err != nil {
		log.Printf("WARN: HTTP error logging is unavailable")
	}
	accessType := strings.ToLower(strings.TrimSpace(settings.String("logging.access_log.format", "apache")))
	custom := settings.String("logging.access_log.pattern", "")
	if strings.TrimSpace(custom) == "" {
		custom = settings.String("logging.access_log.pattern", "")
	}
	if accessType == "custom" && strings.TrimSpace(custom) == "" {
		log.Printf("WARN: custom access log format is empty; using apache")
		accessType = "apache"
	}
	errorType := strings.ToLower(strings.TrimSpace("text"))
	if errorType != "text" && errorType != "json" {
		log.Printf("WARN: invalid project error log format; using text")
		errorType = "text"
	}
	logger, err := server.NewAccessLogger(accessWriter, errorWriter, accessType, custom, errorType)
	if err != nil {
		log.Printf("WARN: invalid logging.access_log.format; using apache")
		logger, err = server.NewAccessLogger(accessWriter, errorWriter, "apache", "", errorType)
	}
	if err != nil {
		log.Printf("ERROR: HTTP access logger could not be initialized")
		return nil
	}
	return logger
}

func openDICTProtocolLogger(settings config.Values, logDirectory string) (func(dictd.ProtocolLogEvent), func(time.Time) error) {
	accessFile := configuredLogFile(settings.String("logging.protocol.dict.access.file", "dict-access.log"), "dict-access.log", logDirectory)
	errorFile := configuredLogFile(settings.String("logging.protocol.dict.error.file", "dict-error.log"), "dict-error.log", logDirectory)
	commonAccess := configuredLogFile(settings.String("logging.access_log.file", "access.log"), "access.log", logDirectory)
	commonError := configuredLogFile(settings.String("logging.error_log.file", "error.log"), "error.log", logDirectory)
	if accessFile == commonAccess || accessFile == commonError {
		log.Printf("WARN: DICT access log filename conflicts with an HTTP log stream; using dict-access.log")
		accessFile = configuredLogFile("dict-access.log", "dict-access.log", logDirectory)
	}
	if errorFile == commonAccess || errorFile == commonError || errorFile == accessFile {
		log.Printf("WARN: DICT error log filename conflicts with another log stream; using dict-error.log")
		errorFile = configuredLogFile("dict-error.log", "dict-error.log", logDirectory)
	}
	if accessFile == errorFile {
		log.Printf("WARN: DICT access and error log files must be different; using dict-error.log for the error stream")
		errorFile = configuredLogFile("dict-error.log", "dict-error.log", logDirectory)
	}
	accessPath, accessPathErr := config.SafeFilePath(logDirectory, accessFile)
	errorPath, errorPathErr := config.SafeFilePath(logDirectory, errorFile)
	if accessPathErr != nil || errorPathErr != nil {
		log.Printf("WARN: DICT protocol logging is unavailable because a log path is invalid")
		return nil, nil
	}
	rotate := settings.String("logging.rotate", "weekly,50MB")
	keep := configuredLogRetention(settings, "logging.retention")
	compress := settings.Bool("logging.compress", false)
	accessType := strings.ToLower(strings.TrimSpace(settings.String("logging.protocol.dict.access.format", "json")))
	errorType := strings.ToLower(strings.TrimSpace(settings.String("logging.protocol.dict.error.format", "json")))
	if accessType != "json" || errorType != "json" {
		log.Printf("WARN: DICT protocol log types must be json; using json")
	}
	accessWriter, err := securitylog.Open(securitylog.Options{Path: accessPath, Format: "json", Rotate: rotate, Keep: keep, Compress: compress, AppName: "dict"})
	if err != nil {
		log.Printf("WARN: DICT access logging is unavailable")
		return nil, nil
	}
	errorWriter, err := securitylog.Open(securitylog.Options{Path: errorPath, Format: "json", Rotate: rotate, Keep: keep, Compress: compress, AppName: "dict"})
	if err != nil {
		log.Printf("WARN: DICT error logging is unavailable")
		return nil, nil
	}
	logEvent := func(event dictd.ProtocolLogEvent) {
		writer := accessWriter
		if event.Stream == "error" {
			writer = errorWriter
		} else if event.Stream != "access" {
			return
		}
		level := "INFO"
		if event.Stream == "error" {
			level = "WARN"
			if event.Outcome == "failed" {
				level = "ERROR"
			}
		}
		details := map[string]any{
			"peer": event.Peer, "command": event.Command, "status": event.Status,
			"outcome": event.Outcome, "duration_ms": event.Duration.Milliseconds(),
		}
		if event.Reason != "" {
			details["reason"] = event.Reason
		}
		if err := writer.Append(securitylog.Event{Name: "dict." + event.Stream, Level: level, Message: "DICT protocol event", Source: "dict_listener", Result: event.Outcome, Details: details}); err != nil {
			log.Printf("ERROR: DICT protocol log write failed")
		}
	}
	rotateLogs := func(now time.Time) error {
		return errors.Join(accessWriter.RotateIfNeeded(now), errorWriter.RotateIfNeeded(now))
	}
	return logEvent, rotateLogs
}

func configuredLogFile(value, fallback, logDirectory string) string {
	value = strings.TrimSpace(value)
	safe, err := config.SafeResourcePath(value)
	if err != nil || safe != value || filepath.Base(value) != value || value == "" {
		log.Printf("WARN: invalid log filename; using %s", fallback)
		return fallback
	}
	switch value {
	case "server.log", "audit.log", "security.log", "debug.log":
		log.Printf("WARN: log filename collides with a reserved stream; using %s", fallback)
		return fallback
	}
	if logDirectory == "" {
		return fallback
	}
	return value
}

func restartRequiredSettings(initial, current config.Values) []string {
	initialValues := flattenSettings(map[string]any(initial), "")
	currentValues := flattenSettings(map[string]any(current), "")
	keys := make(map[string]struct{}, len(initialValues)+len(currentValues))
	for key := range initialValues {
		keys[key] = struct{}{}
	}
	for key := range currentValues {
		keys[key] = struct{}{}
	}
	changed := make([]string, 0)
	for key := range keys {
		if restartRequiredSetting(key) && !reflect.DeepEqual(initialValues[key], currentValues[key]) {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

func flattenSettings(values map[string]any, prefix string) map[string]any {
	flattened := make(map[string]any)
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			for nestedPath, nestedValue := range flattenSettings(nested, path) {
				flattened[nestedPath] = nestedValue
			}
			continue
		}
		flattened[path] = value
	}
	return flattened
}

func restartRequiredSetting(path string) bool {
	if strings.HasPrefix(path, "ssl.") && !strings.HasPrefix(path, "ssl.letsencrypt.") {
		return true
	}
	if strings.HasPrefix(path, "db.") {
		return true
	}
	switch path {
	case "server.address", "server.port", "server.mode", "server.daemonize", "server.pid_file",
		"data.dir", "cache.dir", "logging.dir", "backup.dir",
		"logging.audit_log.group", "logging.audit_log.file":
		return true
	default:
		return false
	}
}

func publicDomainsFromEnvironment(devMode bool, projectName string) []string {
	domains, _, _ := normalizeDomainEntriesForMode(os.Getenv("DOMAIN"), devMode, projectName)
	return domains
}

func projectNameFromExecutable(value string) string {
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(value, "\\", "/")))
	return strings.TrimSuffix(name, ".exe")
}

func normalizeDomainEntriesForMode(value string, devMode bool, projectName string) ([]string, []string, []string) {
	domains, changes, invalid := normalizeDomainEntries(value)
	valid := make([]string, 0, len(domains))
	for _, domain := range domains {
		if isValidFQDN(domain, devMode, projectName) {
			valid = append(valid, domain)
			continue
		}
		invalid = append(invalid, domain)
	}
	return valid, changes, invalid
}

func normalizeDomainEntries(value string) ([]string, []string, []string) {
	domains := make([]string, 0)
	changes := make([]string, 0)
	invalid := make([]string, 0)
	seen := make(map[string]struct{})
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		domain, ok := NormalizeDomainEntry(entry)
		if !ok {
			invalid = append(invalid, entry)
			continue
		}
		if entry != domain {
			changes = append(changes, entry+" -> "+domain)
		}
		if _, duplicate := seen[domain]; duplicate {
			if entry == domain {
				changes = append(changes, entry+" -> duplicate omitted")
			}
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	return domains, changes, invalid
}

func NormalizeDomainEntry(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	var parsed *url.URL
	var err error
	if strings.Contains(value, "://") {
		parsed, err = url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return "", false
		}
	} else {
		parsed, err = url.Parse("//" + value)
		if err != nil {
			return "", false
		}
	}
	if parsed.User != nil || parsed.Host == "" {
		return "", false
	}
	if strings.Contains(parsed.Host, ":") && (!strings.HasPrefix(parsed.Host, "[") || !strings.HasSuffix(parsed.Host, "]")) {
		if _, _, err := net.SplitHostPort(parsed.Host); err != nil {
			return "", false
		}
	}
	domain := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !validDomainSyntax(domain) {
		return "", false
	}
	return domain, true
}

var devOnlyDomainSuffixes = map[string]struct{}{
	"localhost": {}, "test": {}, "example": {}, "invalid": {}, "local": {}, "lan": {},
	"internal": {}, "home": {}, "localdomain": {}, "home.arpa": {}, "intranet": {},
	"corp": {}, "private": {},
}

func isValidFQDN(host string, devMode bool, projectName string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil || looksLikeIPv4Address(host) || !validDomainSyntax(host) {
		return false
	}
	if host == "localhost" {
		return devMode
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, overlay := range []string{".onion", ".i2p", ".exit"} {
		if strings.HasSuffix(host, overlay) {
			return false
		}
	}
	if projectName = strings.ToLower(strings.TrimSpace(projectName)); projectName != "" && strings.HasSuffix(host, "."+projectName) {
		return devMode
	}
	for suffix := range devOnlyDomainSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return devMode
		}
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	if _, devOnly := devOnlyDomainSuffixes[suffix]; devOnly {
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func looksLikeIPv4Address(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, char := range label {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func validDomainSyntax(host string) bool {
	if host == "localhost" {
		return true
	}
	if strings.Contains(host, ":") || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char < '0' && char != '-' || char > '9' && char < 'a' || char > 'z' {
				return false
			}
		}
	}
	return true
}

func printStartupBanner(webApp *server.Server, settings config.Values, resolvedMode mode.Settings, language, colorMode string, colorSetting, emojiSetting *bool, listener net.Addr, httpsPort int, sslEnabled bool, disclosedToken, smtpAddress string, terminalSize *terminal.SizeWatcher) error {
	labels := banner.Labels{
		RunningInMode: i18n.Text(language, "cli.running_in_mode_label"),
		RunningAs:     i18n.Text(language, "cli.banner_running_as_label"),
		SMTP:          i18n.Text(language, "cli.banner_smtp_label"),
		Listening:     i18n.Text(language, "cli.banner_listening_label"),
		Started:       i18n.Text(language, "cli.banner_started_label"),
		Token:         i18n.Text(language, "cli.banner_admin_token_label"),
		ShownOnce:     i18n.Text(language, "cli.banner_shown_once"),
	}
	devMode := resolvedMode.Mode == mode.Development
	projectName := projectNameFromExecutable(os.Args[0])
	host, invalidHostEnvironment := displayHostnameForMode(devMode, projectName)
	urls := []string(nil)
	if invalidHostEnvironment {
		if host == "" {
			log.Printf("WARN: invalid DOMAIN or HOSTNAME value ignored; unable to resolve startup hostname")
		} else {
			log.Printf("WARN: invalid DOMAIN or HOSTNAME value ignored during hostname resolution")
		}
	}
	listenPort := 0
	if _, port, err := net.SplitHostPort(listener.String()); err == nil {
		listenPort, _ = strconv.Atoi(port)
	}
	domains := publicDomainsFromEnvironment(devMode, projectName)
	urlResolver := &server.Server{PublicDomains: domains}
	urlResolver.SetCORSSettings(corsSettings(settings, "", listenPort, httpsPort, sslEnabled, domains, devMode))
	if address, ok := urlResolver.BuildStartupURL(""); ok {
		urls = append(urls, address)
		if httpsPort > 0 {
			if parsed, parseErr := url.Parse(address); parseErr == nil {
				parsed.Scheme = "https"
				if httpsPort == 443 {
					parsed.Host = parsed.Hostname()
					if strings.Contains(parsed.Host, ":") {
						parsed.Host = "[" + parsed.Host + "]"
					}
				} else {
					parsed.Host = net.JoinHostPort(parsed.Hostname(), strconv.Itoa(httpsPort))
				}
				urls = append(urls, parsed.String())
			}
		}
	} else if !invalidHostEnvironment {
		log.Printf("WARN: unable to resolve startup display hostname")
	}
	appMode := appModeLabel(resolvedMode)
	torAddress, i2pAddress := webApp.StartupOverlayAddresses()
	listeningAddress := ""
	if globalIP := webApp.GlobalIP(); globalIP != "" && listenPort > 0 {
		listeningAddress = net.JoinHostPort(globalIP, strconv.Itoa(listenPort))
	}
	size := terminalSize.Current()
	options := banner.RenderOptions{
		Width: size.Cols, StdoutIsTTY: terminal.IsTerminal(os.Stdout),
		ColorEnabled: terminal.ColorEnabled(colorMode, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), colorSetting),
		NoColor:      os.Getenv("NO_COLOR") != "", TermDumb: os.Getenv("TERM") == "dumb",
		EmojiEnabled: terminal.EmojiEnabled(os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), emojiSetting),
	}
	info := banner.ServerBannerInfo{
		AppName: "dict", Version: Version, AppMode: appMode, RunningAs: startupUserGroup(),
		StartupDatetime: i18n.FormatTimeInZone(time.Now(), language, serverTimeLocation()), URLs: urls,
		ListeningAddress: listeningAddress,
		OnionURL:         startupOverlayURL(torAddress, ".onion"), I2PURL: startupOverlayURL(i2pAddress, ".b32.i2p"),
		SMTPAddress: smtpAddress, AdminToken: disclosedToken, Labels: labels,
	}
	return commonbanner.Print(os.Stdout, banner.ServerStartupBanner(info), options)
}

func startupOverlayURL(address, suffix string) string {
	address = strings.ToLower(strings.TrimSpace(address))
	valid := suffix == ".onion" && onionAddressPattern.MatchString(address) || suffix == ".b32.i2p" && i2pAddressPattern.MatchString(address)
	if !valid {
		return ""
	}
	return "http://" + address
}

func startupDisplayURL(host string, listener net.Addr, baseURL string) (string, bool) {
	_, port, err := net.SplitHostPort(listener.String())
	if err != nil || host == "" {
		return "", false
	}
	address := "http://" + net.JoinHostPort(host, port)
	if port == "80" {
		address = "http://" + host
		if strings.Contains(host, ":") {
			address = "http://[" + host + "]"
		}
	}
	if baseURL != "" && baseURL != "/" {
		address += "/" + strings.Trim(baseURL, "/")
	}
	return address, true
}

func appModeLabel(settings mode.Settings) string {
	label := string(settings.Mode)
	if label == "" {
		label = string(mode.Production)
	}
	if settings.Debug {
		label += " [debugging]"
	}
	return label
}

func databaseLocalityWithHost(driver, endpoint, configuredHost string) string {
	driver = strings.ToLower(strings.TrimSpace(driver))
	if driver == "" || driver == "sqlite" || driver == "sqlite2" || driver == "sqlite3" {
		return "local"
	}
	host := ""
	if strings.TrimSpace(endpoint) != "" {
		parsed, err := url.Parse(strings.TrimSpace(endpoint))
		if err == nil {
			host = parsed.Hostname()
		}
	}
	if host == "" {
		host = strings.TrimSpace(configuredHost)
		if splitHost, _, err := net.SplitHostPort(host); err == nil {
			host = splitHost
		}
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "local"
	}
	if strings.EqualFold(host, "localhost") {
		return "local"
	}
	if address := net.ParseIP(host); address != nil && address.IsLoopback() {
		return "local"
	}
	return "remote"
}

func healthMode(settings mode.Settings) string {
	if settings.Debug {
		return string(mode.Debug)
	}
	if settings.Mode == "" {
		return string(mode.Production)
	}
	return string(settings.Mode)
}

func displayHostnameForMode(devMode bool, projectName string) (string, bool) {
	domains, _, invalid := normalizeDomainEntriesForMode(os.Getenv("DOMAIN"), devMode, projectName)
	invalidEnvironmentValue := len(invalid) > 0
	if len(domains) > 0 {
		return domains[0], invalidEnvironmentValue
	}
	if candidate := systemHostname(); validDisplayHost(candidate) && isValidFQDN(candidate, devMode, projectName) {
		return candidate, invalidEnvironmentValue
	}
	if candidate := strings.TrimSpace(os.Getenv("HOSTNAME")); candidate != "" {
		if validDisplayHost(candidate) && isValidFQDN(candidate, devMode, projectName) {
			return candidate, invalidEnvironmentValue
		}
		invalidEnvironmentValue = true
	}
	return "", invalidEnvironmentValue
}

func validDisplayHost(candidate string) bool {
	if strings.EqualFold(candidate, "localhost") || strings.HasSuffix(strings.ToLower(candidate), ".localhost") {
		return false
	}
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	if strings.Contains(candidate, ":") || len(candidate) > 253 || strings.HasPrefix(candidate, ".") || strings.HasSuffix(candidate, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(candidate), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char < '0' && char != '-' || char > '9' && char < 'a' || char > 'z' {
				return false
			}
		}
	}
	return true
}

func systemHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	return hostname
}

func configureTimezone() {
	if location := serverTimeLocation(); location != nil {
		time.Local = location
	}
}

func serverTimeLocation() *time.Location {
	name := os.Getenv("TZ")
	if name == "" {
		name = "America/New_York"
	}
	location, err := time.LoadLocation(name)
	if err != nil {
		log.Printf("WARN: invalid TZ value; using America/New_York")
		location, _ = time.LoadLocation("America/New_York")
	}
	if location == nil {
		return time.UTC
	}
	return location
}

func schedulerLocation(values config.Values) *time.Location {
	name := values.String("scheduler.timezone", "America/New_York")
	location, err := time.LoadLocation(name)
	if err == nil {
		return location
	}
	defaultLocation, defaultErr := time.LoadLocation("America/New_York")
	if defaultErr != nil {
		log.Printf("WARN: invalid scheduler.timezone %q; using UTC because the default timezone is unavailable", name)
		return time.UTC
	}
	log.Printf("WARN: invalid scheduler.timezone %q; using America/New_York", name)
	return defaultLocation
}

type schedulerACMERuntime struct {
	webApp               *server.Server
	configDirectory      string
	dataDirectory        string
	blocklistManager     *blocklist.Manager
	geoIPManager         *geoip.Manager
	cacheDirectory       string
	backupDirectory      string
	torRuntime           schedulerTorRuntime
	i2pRuntime           *i2p.Runtime
	startedElevated      bool
	sslEnabled           bool
	domains              []string
	challenges           *acme.Challenges
	tlsSwitcher          *tlsCertificateSwitch
	emailSender          server.ContactMailSender
	emailRecipient       string
	emailReplyTo         string
	emailLanguage        string
	emailAppName         string
	emailAppURL          string
	emailFQDN            string
	emailState           *schedulerEmailState
	auditLogger          *auditlog.Logger
	updateHTTPClient     *http.Client
	requestUpdateRestart func()
}

type schedulerTorRuntime interface {
	Service() *tor.Service
	RequestRestart(context.Context) error
}

type certificateExpiryInfo struct {
	days    int
	expires time.Time
	managed bool
}

type schedulerEmailState struct {
	mu           sync.Mutex
	failureSent  map[string]time.Time
	failureCount map[string]int
	expirySent   map[string]map[int]bool
}

func newSchedulerEmailState() *schedulerEmailState {
	return &schedulerEmailState{
		failureSent: make(map[string]time.Time), failureCount: make(map[string]int),
		expirySent: make(map[string]map[int]bool),
	}
}

func schedulerEmailRuntime(webApp *server.Server, settings config.Values, configDirectory string, domains []string, sender server.ContactMailSender, state *schedulerEmailState, challenges *acme.Challenges, tlsSwitcher *tlsCertificateSwitch, auditLogger *auditlog.Logger, startedElevated bool) schedulerACMERuntime {
	fqdn := notificationFQDN(domains)
	recipient := strings.TrimSpace(settings.String("contact.admin.email", ""))
	recipient = strings.ReplaceAll(recipient, "{fqdn}", fqdn)
	appURL := ""
	if webApp != nil {
		appURL, _ = webApp.BuildStartupURL("/")
	}
	return schedulerACMERuntime{
		webApp: webApp, configDirectory: configDirectory, startedElevated: startedElevated, domains: append([]string(nil), domains...), challenges: challenges, tlsSwitcher: tlsSwitcher,
		emailSender: sender, emailRecipient: recipient, emailReplyTo: strings.TrimSpace(settings.String("notify.email.reply_to", "")),
		emailLanguage: settings.String("i18n.default_language", "en"), emailAppName: settings.String("branding.title", "dict"),
		emailAppURL: appURL, emailFQDN: fqdn, emailState: state, auditLogger: auditLogger,
	}
}

func deliverServerUpdateRollbackNotices(ctx context.Context, dataDirectory string, settings config.Values, runtime schedulerACMERuntime) error {
	if ctx == nil {
		return errors.New("update rollback notification context is required")
	}
	notices, takeErr := takeServerUpdateRollbackNotices(dataDirectory)
	var deliveryErr error
	for _, consumed := range notices {
		delivered := !notificationEventEnabled(settings, "update_failed")
		if !delivered {
			if runtime.emailSender == nil || runtime.emailRecipient == "" {
				restoreErr := finishServerUpdateRollbackNotice(dataDirectory, consumed.Notice, false)
				deliveryErr = errors.Join(deliveryErr, errors.New("update rollback notification email is unavailable"), restoreErr)
				continue
			}
			values := map[string]string{
				"version":          consumed.Notice.AttemptedVersion,
				"previous_version": consumed.Notice.PreviousVersion,
				"stage":            consumed.Notice.FailureStage,
				"reason":           consumed.Notice.Reason,
				"app_name":         runtime.emailAppName,
				"app_url":          runtime.emailAppURL,
				"fqdn":             runtime.emailFQDN,
			}
			sendContext, cancel := context.WithTimeout(ctx, 15*time.Second)
			sendErr := server.SendOperatorEmail(sendContext, runtime.emailSender, runtime.configDirectory, "update_failed", runtime.emailLanguage, runtime.emailRecipient, runtime.emailReplyTo, values)
			cancel()
			if sendErr != nil {
				restoreErr := finishServerUpdateRollbackNotice(dataDirectory, consumed.Notice, false)
				deliveryErr = errors.Join(deliveryErr, errors.New("send update rollback notification failed"), restoreErr)
				continue
			}
			delivered = true
		}
		if err := finishServerUpdateRollbackNotice(dataDirectory, consumed.Notice, delivered); err != nil {
			deliveryErr = errors.Join(deliveryErr, err)
		}
	}
	return errors.Join(takeErr, deliveryErr)
}

func sendMaintenanceNotification(ctx context.Context, sender server.ContactMailSender, webApp *server.Server, configDirectory string, settings config.Values, domains []string, templateName string, values map[string]string) error {
	if sender == nil {
		return nil
	}
	recipient := strings.TrimSpace(settings.String("contact.admin.email", ""))
	if recipient == "" {
		return nil
	}
	fqdn := notificationFQDN(domains)
	if strings.Contains(recipient, "{fqdn}") && fqdn == "" {
		return nil
	}
	recipient = strings.ReplaceAll(recipient, "{fqdn}", fqdn)
	appURL := ""
	if webApp != nil {
		appURL, _ = webApp.BuildStartupURL("/")
	}
	language := settings.String("i18n.default_language", "en")
	values = cloneStringMap(values)
	values["app_name"] = settings.String("branding.title", "dict")
	values["app_url"] = appURL
	values["fqdn"] = fqdn
	replyTo := strings.TrimSpace(settings.String("notify.email.reply_to", ""))
	sendContext, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return server.SendOperatorEmail(sendContext, sender, configDirectory, templateName, language, recipient, replyTo, values)
}

func serverSecurityIPEntries(entries []config.SecurityIPEntry) []server.SecurityIPEntry {
	result := make([]server.SecurityIPEntry, 0, len(entries))
	for _, entry := range entries {
		result = append(result, server.SecurityIPEntry{Prefix: entry.Prefix, Description: entry.Description})
	}
	return result
}

func configuredBlocklistManager(settings config.Values, dataDirectory, listenAddress string, listenPort, httpsPort int, publicDomains []string, development bool) *blocklist.Manager {
	trusted := make([]netip.Prefix, 0)
	if address, err := netip.ParseAddr(strings.TrimSpace(listenAddress)); err == nil && address.IsValid() && !address.IsUnspecified() {
		address = address.Unmap()
		bits := 24
		if address.Is6() {
			bits = 64
		}
		trusted = append(trusted, netip.PrefixFrom(address, bits).Masked())
	}
	for _, entry := range settings.SecurityIPEntries("security.allowlist") {
		trusted = append(trusted, entry.Prefix)
	}
	for _, value := range settings.Strings("proxy.trusted", nil) {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
			trusted = append(trusted, prefix.Masked())
			continue
		}
		if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			address = address.Unmap()
			trusted = append(trusted, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	sources := make([]blocklist.Source, 0)
	for _, source := range settings.BlocklistSources() {
		sources = append(sources, blocklist.Source{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled})
	}
	manager, err := blocklist.New(filepath.Join(dataDirectory, "security", "blocklists"), sources, trusted)
	if err != nil {
		log.Printf("WARN: configured blocklist sources are invalid: %v", err)
		manager, err = blocklist.New(filepath.Join(dataDirectory, "security", "blocklists"), nil, trusted)
		if err != nil {
			return nil
		}
	}
	return manager
}

func abuseNotificationHandler(webApp *server.Server, configDirectory string, settings config.Values, domains []string, sender server.ContactMailSender) func(context.Context, string, map[string]string) error {
	return func(ctx context.Context, event string, values map[string]string) error {
		values = cloneStringMap(values)
		values["alert_type"] = i18n.Text(settings.String("i18n.default_language", "en"), "email.templates.security_alert."+event)
		return sendMaintenanceNotification(ctx, sender, webApp, configDirectory, settings, domains, "security_alert", values)
	}
}

func finishMaintenanceRecovery(ctx context.Context, store *database.Store, logger *auditlog.Logger, sender server.ContactMailSender, webApp *server.Server, configDirectory, dataDirectory string, settings config.Values, domains []string, state *maintenanceState, cause, status string, recoveredAt time.Time) error {
	if state == nil {
		return errors.New("maintenance recovery state is unavailable")
	}
	if maintenanceStateIsTerminal(*state) {
		return clearMaintenanceState(dataDirectory)
	}
	if cause != "self_healing" && cause != "operator_restart" {
		return errors.New("maintenance recovery cause is invalid")
	}
	if status != "healthy" && status != "degraded" {
		return errors.New("maintenance recovery status is invalid")
	}
	since, err := timestamp.Parse(state.Since)
	if err != nil || state.Reason != "database_unavailable" || !validMaintenanceEpisodeID(state.EpisodeID) {
		return errors.New("maintenance recovery state is invalid")
	}
	if state.Phase == "open" {
		state.Cause = cause
		state.Status = status
		state.RecoveredAt = recoveredAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		state.Phase = "recovery_confirmed"
		if err := saveMaintenanceState(dataDirectory, *state); err != nil {
			return fmt.Errorf("persist maintenance recovery confirmation: %w", err)
		}
	} else if state.Phase != "recovery_confirmed" {
		return errors.New("maintenance recovery phase is invalid")
	}
	cause = state.Cause
	status = state.Status
	recoveredAt, err = timestamp.Parse(state.RecoveredAt)
	if err != nil {
		return errors.New("maintenance recovery timestamp is invalid")
	}
	recoveredAt = recoveredAt.UTC().Truncate(time.Second)
	duration := recoveredAt.Sub(since)
	if duration < 0 {
		duration = 0
	}
	if logger == nil {
		return errors.New("authoritative audit logger is unavailable during maintenance recovery")
	}
	details := map[string]any{
		"episode_id": state.EpisodeID, "cause": cause,
		"duration_seconds": int64(duration.Seconds()), "status": status,
	}
	found, err := logger.HasEventDetails("server.maintenance_exited", details)
	if err != nil {
		return fmt.Errorf("scan audit chain for maintenance recovery: %w", err)
	}
	if !found {
		event := auditlog.Event{
			Name: "server.maintenance_exited", Category: "server", Severity: "info",
			Actor: auditlog.Actor{Type: "system"}, Source: cause, Result: "success",
			Target: map[string]any{"type": "maintenance", "id": state.EpisodeID}, Details: details,
		}
		entry, appendErr := logger.Append(event)
		if appendErr != nil {
			return fmt.Errorf("append maintenance recovery audit event: %w", appendErr)
		}
		if store != nil {
			rawDetails, marshalErr := json.Marshal(event.Details)
			if marshalErr == nil {
				if mirrorErr := store.RecordAuditMirror(ctx, entry.ID, event.Category, event.Name, event.Severity, "", "maintenance", state.EpisodeID, rawDetails, true); mirrorErr != nil {
					log.Printf("ERROR: audit mirror failed for %s: %v", event.Name, mirrorErr)
				}
			}
		}
	}
	state.Phase = "notification_suppressed"
	if maintenanceRecoveryNotificationAvailable(sender, settings, domains) {
		state.Phase = "notification_attempted"
	}
	if err := saveMaintenanceState(dataDirectory, *state); err != nil {
		return fmt.Errorf("persist maintenance notification decision: %w", err)
	}
	if state.Phase == "notification_attempted" {
		language := settings.String("i18n.default_language", "en")
		values := map[string]string{
			"cause":        i18n.Text(language, "email.maintenance.cause."+cause),
			"recovered_at": localizedEmailTime(recoveredAt, language),
			"status":       i18n.Text(language, "email.maintenance.status."+status),
		}
		if err := sendMaintenanceNotification(ctx, sender, webApp, configDirectory, settings, domains, "maintenance_recovered", values); err != nil {
			log.Printf("ERROR: send maintenance recovery notification failed: %v", err)
		}
	}
	return clearMaintenanceState(dataDirectory)
}

func maintenanceRecoveryNotificationAvailable(sender server.ContactMailSender, settings config.Values, domains []string) bool {
	if sender == nil || !notificationEventEnabled(settings, "maintenance_recovered") {
		return false
	}
	recipient := strings.TrimSpace(settings.String("contact.admin.email", ""))
	if recipient == "" || strings.Contains(recipient, "{fqdn}") && notificationFQDN(domains) == "" {
		return false
	}
	if availability, ok := sender.(interface{ Available() bool }); ok && !availability.Available() {
		return false
	}
	if address, ok := sender.(interface{ Address() string }); ok && strings.TrimSpace(address.Address()) == "" {
		return false
	}
	return true
}

func localizedEmailTime(value time.Time, language string) string {
	return i18n.FormatTimeInZone(value, language, serverTimeLocation())
}

func cloneStringMap(values map[string]string) map[string]string {
	copy := make(map[string]string, len(values)+3)
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func recordSchedulerAudit(store *database.Store, runtime schedulerACMERuntime, eventName, severity, result, taskID, taskName, source string, runErr error, extra ...map[string]any) {
	if runtime.auditLogger == nil {
		return
	}
	details := map[string]any{"task_id": taskID, "task_name": taskName}
	if runErr != nil {
		details["error"] = sanitizeAuditError(runErr.Error())
	}
	for _, values := range extra {
		for key, value := range values {
			details[key] = value
		}
	}
	actorType := "system"
	if source == "cli" {
		actorType = "operator"
	}
	event := auditlog.Event{
		Name: eventName, Category: "scheduler", Severity: severity,
		Actor: auditlog.Actor{Type: actorType}, Source: source, Result: result,
		Target: map[string]any{"type": "task", "id": taskID}, Details: details,
	}
	recordAuditEvent(store, runtime.auditLogger, event)
}

func recordAuditEvent(store *database.Store, logger *auditlog.Logger, event auditlog.Event) {
	if logger == nil {
		return
	}
	entry, err := logger.Append(event)
	if err != nil {
		log.Printf("ERROR: append audit event %s: %v", event.Name, err)
		return
	}
	if store == nil {
		return
	}
	rawDetails, err := json.Marshal(event.Details)
	if err != nil {
		log.Printf("ERROR: encode audit mirror %s: %v", event.Name, err)
		return
	}
	targetType, targetID := "", ""
	if event.Target != nil {
		targetType, _ = event.Target["type"].(string)
		targetID, _ = event.Target["id"].(string)
	}
	if err := store.RecordAuditMirror(context.Background(), entry.ID, event.Category, event.Name, event.Severity, event.Actor.IP, targetType, targetID, rawDetails, event.Result == "success"); err != nil {
		log.Printf("ERROR: audit mirror failed for %s: %v", event.Name, err)
	}
}

func recordGeneratedSecretEvents(store *database.Store, logger *auditlog.Logger, keys []string) {
	for _, key := range keys {
		recordAuditEvent(store, logger, auditlog.Event{
			Name: "config.secret_generated", Category: "config", Severity: "info",
			Actor: auditlog.Actor{Type: "system"}, Source: "config_file", Result: "success",
			Target:  map[string]any{"type": "config", "id": "server"},
			Details: map[string]any{"key": key},
		})
	}
}

func sanitizeAuditError(value string) string {
	value = auditBearerPattern.ReplaceAllString(value, "Bearer [redacted]")
	value = auditURLCredentialPattern.ReplaceAllString(value, `${1}[redacted]@`)
	value = auditAssignmentPattern.ReplaceAllString(value, `${1}${2}[redacted]`)
	value = auditCredentialPattern.ReplaceAllString(value, "[redacted-token]")
	value = auditEmailPattern.ReplaceAllString(value, "[redacted-email]")
	if len(value) > 1024 {
		value = value[:1024]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

func notificationFQDN(domains []string) string {
	for _, domain := range domains {
		value := strings.TrimSpace(domain)
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil {
			continue
		}
		host := parsed.Hostname()
		if host == "" {
			parsed, err = url.Parse("//" + strings.TrimPrefix(value, "//"))
			if err == nil {
				host = parsed.Hostname()
			}
		}
		if host != "" {
			return host
		}
	}
	return strings.TrimSpace(systemHostname())
}

func (state *schedulerEmailState) allowFailure(taskID string, now time.Time) bool {
	if state == nil {
		return true
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if previous := state.failureSent[taskID]; !previous.IsZero() && now.Sub(previous) < 24*time.Hour {
		return false
	}
	state.failureSent[taskID] = now
	return true
}

func (state *schedulerEmailState) recordFailure(taskID string) int {
	if state == nil {
		return 3
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	state.failureCount[taskID]++
	return state.failureCount[taskID]
}

func (state *schedulerEmailState) resetFailure(taskID string) {
	if state == nil {
		return
	}
	state.mu.Lock()
	delete(state.failureSent, taskID)
	delete(state.failureCount, taskID)
	state.mu.Unlock()
}

func schedulerFailureEmailReady(taskID string, consecutiveFailures int) bool {
	return !isDatasetSchedulerTask(taskID) || consecutiveFailures >= 3
}

func isDatasetSchedulerTask(taskID string) bool {
	switch taskID {
	case "geoip_update", "blocklist_update", "cve_update":
		return true
	default:
		return false
	}
}

func (state *schedulerEmailState) resetExpiry(domain string) {
	if state == nil {
		return
	}
	state.mu.Lock()
	for key := range state.expirySent {
		if key == domain || strings.HasPrefix(key, domain+":") {
			delete(state.expirySent, key)
		}
	}
	state.mu.Unlock()
}

func (state *schedulerEmailState) markExpiry(domain string, days int) bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.expirySent[domain] == nil {
		state.expirySent[domain] = make(map[int]bool)
	}
	if state.expirySent[domain][days] {
		return false
	}
	state.expirySent[domain][days] = true
	return true
}

func schedulerEmailValues(runtime schedulerACMERuntime) map[string]string {
	return map[string]string{
		"app_name": runtime.emailAppName, "app_url": runtime.emailAppURL,
		"fqdn": runtime.emailFQDN, "notification_reply_to": runtime.emailReplyTo,
	}
}

func firstDomain(domains []string) string {
	if len(domains) == 0 {
		return ""
	}
	return strings.TrimSpace(domains[0])
}

func managedCertificateExpiryInfo(configDirectory, domain string, now time.Time) (certificateExpiryInfo, error) {
	pair, _, err := acme.ManagedCertificateForRenewal(configDirectory, domain, now)
	if err != nil {
		return certificateExpiryInfo{}, err
	}
	if pair.Leaf == nil {
		return certificateExpiryInfo{}, nil
	}
	remaining := pair.Leaf.NotAfter.Sub(now)
	days := 0
	if remaining > 0 {
		days = int((remaining + 24*time.Hour - 1) / (24 * time.Hour))
	}
	return certificateExpiryInfo{days: days, expires: pair.Leaf.NotAfter, managed: true}, nil
}

func notifyCertificateExpiry(settings config.Values, runtime schedulerACMERuntime) error {
	pair, exists := runtime.tlsSwitcher.Current()
	if !exists {
		return nil
	}
	leaf := pair.Leaf
	if leaf == nil {
		if len(pair.Certificate) == 0 {
			return errors.New("active TLS certificate is empty")
		}
		parsed, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return errors.New("active TLS certificate is invalid")
		}
		leaf = parsed
	}
	domain := firstDomain(runtime.domains)
	if domain == "" && len(leaf.DNSNames) > 0 {
		domain = leaf.DNSNames[0]
	}
	if domain == "" {
		domain = leaf.Subject.CommonName
	}
	if domain == "" {
		return nil
	}
	now := time.Now().UTC()
	remaining := leaf.NotAfter.Sub(now)
	days := 0
	if remaining > 0 {
		days = int((remaining + 24*time.Hour - 1) / (24 * time.Hour))
	}
	if days > 30 {
		return nil
	}
	expiryKey := domain + ":" + leaf.SerialNumber.String()
	for _, threshold := range []int{30, 14, 7, 3, 1} {
		if days > threshold || days < threshold-1 {
			continue
		}
		if runtime.emailState != nil && !runtime.emailState.markExpiry(expiryKey, threshold) {
			continue
		}
		if threshold == 30 || threshold == 14 {
			log.Printf("WARN: TLS certificate for %s expires in %d days", domain, days)
			continue
		}
		if !notificationEventEnabled(settings, "ssl_expiring") || runtime.emailSender == nil || runtime.emailRecipient == "" {
			continue
		}
		values := schedulerEmailValues(runtime)
		values["certificate_domain"] = domain
		values["expires_in"] = strconv.Itoa(days)
		values["expiry_date"] = leaf.NotAfter.Format(i18n.Text(runtime.emailLanguage, "format.datetime"))
		if err := server.SendOperatorEmail(context.Background(), runtime.emailSender, runtime.configDirectory, "ssl_expiring", runtime.emailLanguage, runtime.emailRecipient, runtime.emailReplyTo, values); err != nil {
			log.Printf("ERROR: SSL expiry notification delivery failed")
		}
	}
	return nil
}

func runSecurityCleanup(ctx context.Context, store *database.Store, settings config.Values, configDirectory string) error {
	if store == nil {
		return errors.New("security cleanup database is unavailable")
	}
	now := time.Now().UTC()
	retentionDays := securityReportRetentionDays(settings)
	if retentionDays < 1 || retentionDays > 2_900_000 {
		return errors.New("security report retention days are invalid")
	}
	cutoff := now.AddDate(0, 0, -retentionDays)
	if _, err := store.DeleteClosedSecurityReportsBefore(ctx, cutoff); err != nil {
		return err
	}
	keep, _ := effectiveAuditRetention(settings)
	keep = strings.ToLower(strings.TrimSpace(keep))
	if keep != "forever" {
		days := auditRetentionDays(keep)
		if days < 1 {
			days = 90
		}
		if days > 2_900_000 {
			return errors.New("audit mirror retention is invalid")
		}
		if _, err := store.DeleteAuditMirrorBefore(ctx, now.AddDate(0, 0, -days)); err != nil {
			return err
		}
	}
	return removeRetiredSecurityPGPKey(configDirectory, now)
}

func removeRetiredSecurityPGPKey(configDirectory string, now time.Time) error {
	if strings.TrimSpace(configDirectory) == "" {
		return nil
	}
	path := filepath.Join(configDirectory, "security", "pgp.priv.old.asc.enc")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect retired security PGP key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("retired security PGP key is not a regular file")
	}
	if info.ModTime().After(now.Add(-30 * 24 * time.Hour)) {
		return nil
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove expired retired security PGP key: %w", err)
	}
	return nil
}

func schedulerTaskDefinitions(store *database.Store, settings config.Values, listener net.Addr, dataDirectory string, acmeRuntimes ...schedulerACMERuntime) []scheduler.TaskDefinition {
	var acmeRuntime schedulerACMERuntime
	if len(acmeRuntimes) > 0 {
		acmeRuntime = acmeRuntimes[0]
	}
	acmeRuntime.dataDirectory = dataDirectory
	geoIPTask := scheduler.TaskDefinition{
		ID: "geoip_update", Name: "GeoIP database refresh",
		Expression:  settings.String("scheduler.geoip_update.schedule", "0 3 * * 0"),
		Enabled:     schedulerTaskEnabled(settings, "geoip_update", true),
		Timeout:     time.Hour,
		RetryOnFail: true,
		RetryDelay:  time.Hour,
		Handler: func(taskContext context.Context) error {
			if acmeRuntime.geoIPManager == nil {
				return errors.New("GeoIP manager is unavailable")
			}
			return acmeRuntime.geoIPManager.Update(taskContext)
		},
	}
	if acmeRuntime.blocklistManager == nil {
		acmeRuntime.blocklistManager = configuredBlocklistManager(settings, dataDirectory, "", 0, 0, nil, false)
		if acmeRuntime.blocklistManager != nil {
			acmeRuntime.blocklistManager.Load()
		}
	}
	sslRenewed := false
	definitions := []scheduler.TaskDefinition{
		geoIPTask,
		{
			ID: "blocklist_update", Name: "IP and domain blocklist refresh",
			Expression:  settings.String("scheduler.blocklist_update.schedule", "0 4 * * *"),
			Enabled:     schedulerTaskEnabled(settings, "blocklist_update", true) && settings.Bool("security.blocklists.enabled", true) && true,
			Timeout:     2*time.Minute + 30*time.Second,
			RetryOnFail: true,
			RetryDelay:  time.Hour,
			Handler: func(taskContext context.Context) error {
				if acmeRuntime.blocklistManager == nil {
					return errors.New("blocklist manager is unavailable")
				}
				return acmeRuntime.blocklistManager.Update(taskContext, false)
			},
		},
		{
			ID: "backup_daily", Name: "Daily full and incremental backup",
			Expression:  settings.String("scheduler.backup_daily.schedule", "0 2 * * *"),
			Enabled:     schedulerTaskEnabled(settings, "backup_daily", true),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return runScheduledBackup(taskContext, store, settings, acmeRuntime.configDirectory, acmeRuntime.dataDirectory, acmeRuntime.cacheDirectory, acmeRuntime.backupDirectory, projectNameFromExecutable(os.Args[0]), false, acmeRuntime.auditLogger)
			},
		},
		{
			ID: "backup_hourly", Name: "Hourly incremental backup",
			Expression:  settings.String("scheduler.backup_hourly.schedule", "@hourly"),
			Enabled:     schedulerTaskEnabled(settings, "backup_hourly", true),
			Skippable:   true,
			Timeout:     30 * time.Second,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return runScheduledBackup(taskContext, store, settings, acmeRuntime.configDirectory, acmeRuntime.dataDirectory, acmeRuntime.cacheDirectory, acmeRuntime.backupDirectory, projectNameFromExecutable(os.Args[0]), true, acmeRuntime.auditLogger)
			},
		},
		{
			ID: "ssl_renewal", Name: "Managed TLS certificate renewal",
			Expression:  "0 3 * * *",
			Enabled:     schedulerTaskEnabled(settings, "ssl_renewal", false),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				sslRenewed = false
				if err := notifyCertificateExpiry(settings, acmeRuntime); err != nil {
					log.Printf("WARN: certificate expiry inspection failed: %v", err)
				}
				if !settings.Bool("ssl.letsencrypt.enabled", false) || acmeRuntime.configDirectory == "" || len(acmeRuntime.domains) == 0 {
					return renewManagedTLSCertificate(taskContext, store, settings, acmeRuntime)
				}
				_, due, err := acme.ManagedCertificateForRenewal(acmeRuntime.configDirectory, firstDomain(acmeRuntime.domains), time.Now().UTC())
				if err != nil || !due {
					return err
				}
				err = renewManagedTLSCertificate(taskContext, store, settings, acmeRuntime)
				sslRenewed = err == nil
				return err
			},
		},
		{
			ID: "disk_check", Name: "Disk space check",
			Expression:  "@every 5m",
			Enabled:     schedulerTaskEnabled(settings, "disk_check", true),
			Skippable:   true,
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				if err := taskContext.Err(); err != nil {
					return err
				}
				if acmeRuntime.dataDirectory != "" && acmeRuntime.backupDirectory != "" {
					if selected, _, err := chooseBackupDirectory(acmeRuntime.backupDirectory, acmeRuntime.dataDirectory, projectNameFromExecutable(os.Args[0])); err != nil {
						log.Printf("WARN: backup fallback sync during disk_check failed: %v", err)
					} else if selected == acmeRuntime.backupDirectory {
						if err := applyScheduledBackupRetention(store, settings, selected, projectNameFromExecutable(os.Args[0]), acmeRuntime.auditLogger); err != nil {
							log.Printf("WARN: backup retention after disk_check sync failed: %v", err)
						}
					}
				}
				return server.CheckDisk(dataDirectory)
			},
		},
		{
			ID: "database_check", Name: "Database connection check",
			Expression:  "@every 1m",
			Enabled:     schedulerTaskEnabled(settings, "database_check", true),
			Skippable:   true,
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler:     store.HealthCheck,
		},
		{
			ID: "cookie_key_rotation", Name: "Cookie signing key rotation",
			Expression:  "20 3 * * *",
			Enabled:     schedulerTaskEnabled(settings, "cookie_key_rotation", false),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return runCookieSigningKeyRotation(taskContext, store, acmeRuntime.webApp, acmeRuntime.auditLogger, time.Now().UTC())
			},
		},
		{
			ID: "update_check", Name: "Server release update check",
			Expression:  settings.String("scheduler.update_check.schedule", "31 3 * * *"),
			Enabled:     schedulerTaskEnabled(settings, "update_check", true),
			Skippable:   true,
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return runScheduledUpdateCheck(taskContext, store, settings, acmeRuntime)
			},
		},
		{
			ID: "token_cleanup", Name: "Token and one-use record cleanup",
			Expression:  "@every 15m",
			Enabled:     schedulerTaskEnabled(settings, "token_cleanup", false),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				_, cleanupErr := store.CleanupTokenState(taskContext, time.Now().Unix(), settings.Int("token.idle_retention", 0))
				return cleanupErr
			},
		},
		{
			ID: "ip_block_cleanup", Name: "Expired temporary IP block cleanup",
			Expression:  "@every 1m",
			Enabled:     schedulerTaskEnabled(settings, "ip_block_cleanup", false),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler:     ipBlockCleanupTaskHandler(store),
		},
		{
			ID: "keyserver_retry", Name: "Security PGP keyserver retry",
			Expression:  "@every 15m",
			Enabled:     schedulerTaskEnabled(settings, "keyserver_retry", false),
			Timeout:     7*time.Minute + 30*time.Second,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return retrySecurityPGPKeyserverPublications(taskContext, store, acmeRuntime.configDirectory, settings)
			},
		},
		{
			ID: "security_cleanup", Name: "Security report and audit mirror cleanup",
			Expression:  "30 3 * * *",
			Enabled:     schedulerTaskEnabled(settings, "security_cleanup", false),
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return runSecurityCleanup(taskContext, store, settings, acmeRuntime.configDirectory)
			},
		},
		{
			ID: "log_rotation", Name: "Log rotation and retention",
			Expression:  "0 0 * * *",
			Enabled:     schedulerTaskEnabled(settings, "log_rotation", false),
			Timeout:     time.Minute,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			UTC:         true,
			Handler: func(taskContext context.Context) error {
				if err := taskContext.Err(); err != nil {
					return err
				}
				if acmeRuntime.webApp == nil {
					return errors.New("log rotation is unavailable")
				}
				return acmeRuntime.webApp.RotateLogs(time.Now().UTC())
			},
		},
		{
			ID: "health_probe", Name: "Core health probes",
			Expression:  "@every 30s",
			Enabled:     schedulerTaskEnabled(settings, "health_probe", false),
			Timeout:     15 * time.Second,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				if acmeRuntime.webApp == nil {
					return errors.New("health server is unavailable")
				}
				return acmeRuntime.webApp.RefreshCoreHealth(taskContext, acmeRuntime.dataDirectory)
			},
		},
		{
			ID: "healthcheck_self", Name: "Self health check",
			Expression:  "@every 5m",
			Enabled:     schedulerTaskEnabled(settings, "healthcheck_self", false),
			Timeout:     2*time.Minute + 30*time.Second,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return selfHealthCheck(taskContext, listener, settings, settingsHTTPSOnly(settings, acmeRuntime.sslEnabled))
			},
		},
		{
			ID: "public_ip_refresh", Name: "Public IP refresh",
			Expression:  "@every 12h",
			Enabled:     schedulerTaskEnabled(settings, "public_ip_refresh", true),
			Skippable:   true,
			Timeout:     time.Hour,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				return refreshPublicIP(taskContext, acmeRuntime.webApp, server.GlobalPublicIP)
			},
		},
	}
	if settings.Bool("tor.enabled", true) && acmeRuntime.torRuntime != nil {
		definitions = append(definitions, scheduler.TaskDefinition{
			ID: "tor_health", Name: "Tor hidden service health check",
			Expression:  "@every 10m",
			Enabled:     schedulerTaskEnabled(settings, "tor_health", false),
			Timeout:     5 * time.Minute,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler:     torHealthTaskHandler(acmeRuntime.torRuntime),
		})
	}
	if settings.Bool("i2p.enabled", false) {
		definitions = append(definitions, scheduler.TaskDefinition{
			ID: "i2p_health", Name: "I2P provider health check",
			Expression:  "@every 10m",
			Enabled:     true,
			Timeout:     5 * time.Minute,
			RetryOnFail: false,
			RetryDelay:  5 * time.Minute,
			Handler: func(taskContext context.Context) error {
				if acmeRuntime.i2pRuntime == nil {
					return errors.New("I2P runtime is unavailable")
				}
				return acmeRuntime.i2pRuntime.HealthCheck(taskContext)
			},
		})
	}
	for index := range definitions {
		definition := &definitions[index]
		taskID := definition.ID
		definition.WarnOnFail = isDatasetSchedulerTask(taskID)
		definition.OnSuccess = func(successContext context.Context, _ time.Time) {
			if acmeRuntime.emailState != nil {
				acmeRuntime.emailState.resetFailure(taskID)
			}
			if (taskID == "backup_daily" || taskID == "backup_hourly") && notificationEventEnabled(settings, "backup_complete") && acmeRuntime.emailSender != nil && acmeRuntime.emailRecipient != "" {
				projectName := projectNameFromExecutable(os.Args[0])
				directory, _, err := chooseBackupDirectory(acmeRuntime.backupDirectory, acmeRuntime.dataDirectory, projectName)
				if err != nil {
					log.Printf("WARN: cannot locate completed scheduled backup: %v", err)
					return
				}
				filename := ""
				if taskID == "backup_hourly" {
					extension := ".tar.gz"
					if settings.String("backup.encryption.password", "") != "" {
						extension += ".enc"
					}
					filename = filepath.Join(directory, projectName+"-hourly"+extension)
				} else {
					filename, err = newestFullBackup(directory, projectName)
				}
				if err != nil {
					log.Printf("WARN: cannot inspect completed scheduled backup: %v", err)
					return
				}
				info, err := os.Stat(filename)
				if err != nil {
					log.Printf("WARN: cannot inspect completed scheduled backup: %v", err)
					return
				}
				values := schedulerEmailValues(acmeRuntime)
				values["filename"] = filepath.Base(filename)
				values["size"] = strconv.FormatInt(info.Size(), 10) + " bytes"
				if err := server.SendOperatorEmail(successContext, acmeRuntime.emailSender, acmeRuntime.configDirectory, "backup_complete", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
					log.Printf("ERROR: backup completion notification delivery failed for %s", taskID)
				}
			}
		}
		definition.OnFailure = func(ctx context.Context, taskErr error, nextRun time.Time) {
			if taskID == "backup_daily" || taskID == "backup_hourly" {
				acmeRuntime.emailState.recordFailure(taskID)
				if !notificationEventEnabled(settings, "backup_failed") || acmeRuntime.emailSender == nil || acmeRuntime.emailRecipient == "" || !acmeRuntime.emailState.allowFailure(taskID, time.Now()) {
					return
				}
				values := schedulerEmailValues(acmeRuntime)
				values["filename"] = "scheduled backup"
				values["size"] = ""
				values["error"] = taskErr.Error()
				if err := server.SendOperatorEmail(ctx, acmeRuntime.emailSender, acmeRuntime.configDirectory, "backup_failed", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
					log.Printf("ERROR: backup failure notification delivery failed for %s", taskID)
				}
				return
			}
			recordSchedulerAudit(store, acmeRuntime, "scheduler.task_failed", "error", "failure", taskID, definition.Name, "scheduler", taskErr)
			consecutiveFailures := acmeRuntime.emailState.recordFailure(taskID)
			if !schedulerFailureEmailReady(taskID, consecutiveFailures) {
				log.Printf("WARN: scheduled task %s failed on consecutive run %d; retaining the last good data", taskID, consecutiveFailures)
				return
			}
			if !notificationEventEnabled(settings, "scheduler_error") || acmeRuntime.emailSender == nil || acmeRuntime.emailRecipient == "" || !acmeRuntime.emailState.allowFailure(taskID, time.Now()) {
				return
			}
			values := schedulerEmailValues(acmeRuntime)
			values["task_name"] = definition.Name
			values["error"] = taskErr.Error()
			values["next_run"] = nextRun.Format(i18n.Text(acmeRuntime.emailLanguage, "format.datetime"))
			if err := server.SendOperatorEmail(ctx, acmeRuntime.emailSender, acmeRuntime.configDirectory, "scheduler_error", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
				log.Printf("ERROR: scheduler failure notification delivery failed for %s", taskID)
			}
		}
		if taskID == "ssl_renewal" {
			definition.OnSuccess = func(ctx context.Context, _ time.Time) {
				justRenewed := sslRenewed
				if justRenewed && notificationEventEnabled(settings, "ssl_renewed") && acmeRuntime.emailSender != nil && acmeRuntime.emailRecipient != "" {
					values := schedulerEmailValues(acmeRuntime)
					values["certificate_domain"] = firstDomain(acmeRuntime.domains)
					if expiry, err := managedCertificateExpiryInfo(acmeRuntime.configDirectory, values["certificate_domain"], time.Now().UTC()); err == nil && expiry.managed {
						values["expires_in"] = strconv.Itoa(expiry.days)
						values["expiry_date"] = expiry.expires.Format(i18n.Text(acmeRuntime.emailLanguage, "format.datetime"))
						values["valid_until"] = values["expiry_date"]
						if err := server.SendOperatorEmail(ctx, acmeRuntime.emailSender, acmeRuntime.configDirectory, "ssl_renewed", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
							log.Printf("ERROR: SSL renewal notification delivery failed")
						}
					}
				}
				sslRenewed = false
				if acmeRuntime.emailState != nil {
					acmeRuntime.emailState.resetFailure(taskID)
					if justRenewed {
						acmeRuntime.emailState.resetExpiry(firstDomain(acmeRuntime.domains))
					}
				}
			}
			definition.OnFailure = func(ctx context.Context, taskErr error, nextRun time.Time) {
				recordSchedulerAudit(store, acmeRuntime, "scheduler.task_failed", "error", "failure", taskID, definition.Name, "scheduler", taskErr)
				if acmeRuntime.emailSender == nil || acmeRuntime.emailRecipient == "" {
					return
				}
				if notificationEventEnabled(settings, "ssl_renewal_failed") {
					if !acmeRuntime.emailState.allowFailure(taskID, time.Now()) {
						return
					}
					values := schedulerEmailValues(acmeRuntime)
					values["certificate_domain"] = firstDomain(acmeRuntime.domains)
					values["error"] = taskErr.Error()
					values["next_retry"] = nextRun.Format(i18n.Text(acmeRuntime.emailLanguage, "format.datetime"))
					if expiry, expiryErr := managedCertificateExpiryInfo(acmeRuntime.configDirectory, values["certificate_domain"], time.Now().UTC()); expiryErr == nil {
						values["expires_in"] = strconv.Itoa(expiry.days)
						values["expiry_date"] = expiry.expires.Format(i18n.Text(acmeRuntime.emailLanguage, "format.datetime"))
					}
					if err := server.SendOperatorEmail(ctx, acmeRuntime.emailSender, acmeRuntime.configDirectory, "ssl_renewal_failed", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
						log.Printf("ERROR: SSL renewal failure notification delivery failed")
					}
					return
				}
				if notificationEventEnabled(settings, "scheduler_error") {
					if !acmeRuntime.emailState.allowFailure(taskID, time.Now()) {
						return
					}
					values := schedulerEmailValues(acmeRuntime)
					values["task_name"] = definition.Name
					values["error"] = taskErr.Error()
					values["next_run"] = nextRun.Format(i18n.Text(acmeRuntime.emailLanguage, "format.datetime"))
					if err := server.SendOperatorEmail(ctx, acmeRuntime.emailSender, acmeRuntime.configDirectory, "scheduler_error", acmeRuntime.emailLanguage, acmeRuntime.emailRecipient, acmeRuntime.emailReplyTo, values); err != nil {
						log.Printf("ERROR: scheduler failure notification delivery failed for %s", taskID)
					}
				}
			}
		}
		definition.OnManual = func(_ context.Context, status string, runErr error) {
			severity, result := "info", "success"
			if status != "success" {
				severity, result = "error", "failure"
			}
			recordSchedulerAudit(store, acmeRuntime, "scheduler.task_manual_run", severity, result, taskID, definition.Name, "cli", runErr)
		}
	}
	return definitions
}

func torHealthTaskHandler(runtime schedulerTorRuntime) func(context.Context) error {
	return func(ctx context.Context) error {
		if runtime == nil {
			return errors.New("tor runtime is unavailable")
		}
		service := runtime.Service()
		if service != nil && service.Running() && service.CircuitEstablished() {
			return nil
		}
		return runtime.RequestRestart(ctx)
	}
}

func ipBlockCleanupTaskHandler(store *database.Store) func(context.Context) error {
	return func(ctx context.Context) error {
		if store == nil {
			return errors.New("IP block database is unavailable")
		}
		_, err := store.CleanupExpiredTemporaryIPBlocks(ctx, time.Now().UTC())
		return err
	}
}

func refreshPublicIP(ctx context.Context, webApp *server.Server, detect func() string) error {
	if ctx == nil || webApp == nil || detect == nil {
		return errors.New("public IP refresh requires a context, server, and detector")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	address, err := netip.ParseAddr(strings.TrimSpace(detect()))
	if err != nil || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return errors.New("no global public IP is available")
	}
	webApp.SetGlobalIP(address.String())
	return nil
}

func renewManagedTLSCertificate(ctx context.Context, store *database.Store, settings config.Values, runtime schedulerACMERuntime) error {
	if !settings.Bool("ssl.letsencrypt.enabled", false) {
		return nil
	}
	if runtime.configDirectory == "" || len(runtime.domains) == 0 {
		return nil
	}
	domain := runtime.domains[0]
	previous, due, err := acme.ManagedCertificateForRenewal(runtime.configDirectory, domain, time.Now().UTC())
	if err != nil || !due {
		return err
	}
	challengeType := strings.ToLower(strings.TrimSpace(settings.String("ssl.letsencrypt.challenge", "http-01")))
	options := acme.ObtainOptions{
		ConfigDirectory: runtime.configDirectory,
		Email:           settings.String("ssl.letsencrypt.email", ""),
		Domains:         letsEncryptDomains(settings, domain),
		UserAgent:       projectNameFromExecutable(os.Args[0]) + "/" + Version,
		Staging:         settings.Bool("ssl.letsencrypt.staging", false),
		Challenge:       challengeType,
	}
	switch challengeType {
	case "http-01":
		if runtime.challenges == nil {
			return errors.New("HTTP-01 renewal requires the running HTTP listener")
		}
		options.HTTPProvider = runtime.challenges.HTTP01()
	case "tls-alpn-01":
		if runtime.challenges == nil || runtime.tlsSwitcher == nil {
			return errors.New("TLS-ALPN-01 renewal requires the running HTTPS listener")
		}
		options.TLSALPNProvider = runtime.challenges.TLSALPN01()
	case "dns-01":
		options.DNSProvider = settings.String("ssl.letsencrypt.dns.provider", "")
		options.DNSCredentials = dnsProviderCredentials(settings)
	default:
		return errors.New("unsupported Let's Encrypt challenge type")
	}
	next, err := acme.Obtain(ctx, options)
	if err != nil {
		return err
	}
	if runtime.tlsSwitcher != nil {
		runtime.tlsSwitcher.ReplaceIfCurrent(previous, next)
	}
	if challengeType == "dns-01" && store != nil {
		return store.SetSecret(ctx, "dns_validated_at", time.Now().UTC().Format(time.RFC3339))
	}
	return nil
}

func cryptographicSchedulerOffset(limit int64) (int64, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		return 0, err
	}
	return value.Int64(), nil
}

func normalizeServerUpdateBranchSetting(manager *config.Manager, settings config.Values) error {
	if manager == nil {
		return errors.New("server configuration manager is required")
	}
	branch := settings.String("update.branch", "stable")
	canonical := canonicalServerUpdateChannel(branch)
	if canonical == branch {
		return nil
	}
	if err := manager.Set("update.branch", canonical); err != nil {
		return fmt.Errorf("save canonical update branch: %w", err)
	}
	settings["update"].(map[string]any)["branch"] = canonical
	return nil
}

func randomizeThirdPartyTaskSchedules(manager *config.Manager, settings config.Values, draw func(int64) (int64, error)) (config.Values, error) {
	if manager == nil || draw == nil {
		return nil, errors.New("scheduler configuration manager and random source are required")
	}
	sources := manager.Sources()
	for _, taskID := range []string{"geoip_update", "blocklist_update", "cve_update", "update_check"} {
		key := "scheduler." + taskID + ".schedule"
		if sources[key] != "default" {
			continue
		}
		offset, err := draw(180)
		if err != nil {
			return nil, fmt.Errorf("randomize scheduler.%s.schedule: %w", taskID, err)
		}
		if offset < 0 || offset >= 180 {
			return nil, errors.New("random scheduler minute is outside the requested range")
		}
		hour := 3 + offset/60
		minute := offset % 60
		schedule := fmt.Sprintf("%d %d * * *", minute, hour)
		if taskID == "geoip_update" {
			schedule = fmt.Sprintf("%d %d * * 0", minute, hour)
		}
		if err := manager.Set(key, schedule); err != nil {
			return nil, fmt.Errorf("save randomized scheduler.%s.schedule: %w", taskID, err)
		}
		settings["scheduler"].(map[string]any)[taskID].(map[string]any)["schedule"] = schedule
	}
	return settings, nil
}

func schedulerTaskEnabled(settings config.Values, taskID string, skippable bool) bool {
	if !skippable {
		return true
	}
	enabled := settings.Bool("scheduler."+taskID+".enabled", true)
	return enabled
}

func selfHealthCheck(ctx context.Context, listener net.Addr, settings config.Values, useTLS bool) error {
	if ctx == nil {
		return errors.New("self health check context is required")
	}
	tcpAddress, ok := listener.(*net.TCPAddr)
	if !ok {
		host := listenAddressFromEnvironment(settings.String("server.address", "[::]"))
		port := httpPortFromEnvironment(settings.Int("server.port", 80))
		resolved, err := net.ResolveTCPAddr("tcp", listenerAddress(host, port))
		if err != nil {
			return fmt.Errorf("resolve self health listener: %w", err)
		}
		tcpAddress = resolved
	}
	if tcpAddress == nil || tcpAddress.Port < 1 || tcpAddress.Port > 65535 {
		return errors.New("self health check listener address is invalid")
	}
	host := tcpAddress.IP.String()
	if tcpAddress.IP.IsUnspecified() {
		if tcpAddress.IP.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	basePath := strings.Trim(settings.String("server.base_path", "/"), "/")
	path := "/api/v1/server/healthz"
	if basePath != "" {
		path = "/" + basePath + path
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if useTLS {
		scheme = "https"
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, (&url.URL{
		Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(tcpAddress.Port)), Path: path,
	}).String(), nil)
	if err != nil {
		return fmt.Errorf("create self health request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "dict/healthcheck_self")
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("self health request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		return fmt.Errorf("self health request returned %s", response.Status)
	}
	return nil
}

func completeServerUpdateAttempt(ctx context.Context, listener net.Addr, settings config.Values, useTLS bool, dataDirectory, version string, deadline time.Time) error {
	if ctx == nil || !matchingServerUpdateAttempt(version, version) || deadline.IsZero() {
		return errors.New("server update attempt settings are invalid")
	}
	readinessContext, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := selfHealthCheck(readinessContext, listener, settings, useTLS); err == nil {
			return writeServerUpdateReadyMarker(dataDirectory, version)
		} else {
			lastErr = err
		}
		select {
		case <-readinessContext.Done():
			return errors.Join(errors.New("local server readiness check did not pass before the update deadline"), lastErr, readinessContext.Err())
		case <-ticker.C:
		}
	}
}

func recoverPendingServerUpdate(currentPath, dataDirectory, runningVersion, attempt, stagedOwner string, auditLogger *auditlog.Logger) (bool, error) {
	pendingPath := currentPath + ".update-pending.json"
	if _, err := os.Lstat(pendingPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect pending server update: %w", err)
	}
	record, err := readPendingServerUpdate(pendingPath, currentStagedUpdateOwner())
	if err != nil {
		return false, fmt.Errorf("read pending server update: %w", err)
	}
	if record.InstallPath != currentPath || record.AttemptedVersion != runningVersion || record.AttemptedVersion != record.Attempt {
		return false, errors.New("pending server update does not match the running executable")
	}
	if matchingServerUpdateAttempt(attempt, runningVersion) {
		return false, nil
	}
	if auditLogger == nil {
		return false, errors.New("pending server update recovery requires an available audit log")
	}
	ready, err := matchingServerUpdateReadyMarker(dataDirectory, record.AttemptedVersion, stagedOwner)
	if err != nil {
		return false, fmt.Errorf("check pending server update readiness: %w", err)
	}
	if ready {
		if err := appendPendingServerUpdateAudit(auditLogger, "update.installed", "success", "info", record, nil); err != nil {
			return false, err
		}
		if err := finalizePendingServerUpdate(currentPath, dataDirectory, record, stagedOwner); err != nil {
			return false, fmt.Errorf("finalize pending server update: %w", err)
		}
		return false, nil
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rollback_started", "started", "warning", record, map[string]any{
		"failure_stage": "readiness", "reason": "candidate did not publish a matching readiness marker",
	}); err != nil {
		return false, err
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, record.AttemptedVersion, stagedOwner); err != nil {
		return false, fmt.Errorf("remove consumed update attempt markers: %w", err)
	}
	previousPath := currentPath + ".previous"
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		logErr := appendPendingServerUpdateAudit(auditLogger, "update.rollback_failed", "failure", "critical", record, map[string]any{
			"failure_stage": "restore", "reason": "previous server binary could not be restored",
		})
		return false, errors.Join(fmt.Errorf("restore previous server: %w", err), logErr)
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rolled_back", "success", "warning", record, map[string]any{
		"failure_stage": "readiness", "reason": "candidate did not publish a matching readiness marker",
	}); err != nil {
		return false, err
	}
	if err := restartPreviousServer(currentPath); err != nil {
		return false, fmt.Errorf("restart restored server: %w", err)
	}
	return true, nil
}

func finalizeOwnedServerUpdate(currentPath, dataDirectory, version string, startedElevated bool, auditLogger *auditlog.Logger) error {
	if startedElevated || validateManualServerInstall(currentPath) != nil {
		return nil
	}
	pendingPath := currentPath + ".update-pending.json"
	if _, err := os.Lstat(pendingPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect per-user pending update: %w", err)
	}
	record, err := readPendingServerUpdate(pendingPath, currentStagedUpdateOwner())
	if err != nil {
		return fmt.Errorf("read per-user pending update: %w", err)
	}
	if record.InstallPath != currentPath || record.AttemptedVersion != version || record.Attempt != version {
		return errors.New("per-user pending update does not match the ready candidate")
	}
	ready, err := matchingServerUpdateReadyMarker(dataDirectory, version, currentStagedUpdateOwner())
	if err != nil {
		return fmt.Errorf("check per-user update readiness: %w", err)
	}
	if !ready {
		return errors.New("per-user update cannot finalize before readiness")
	}
	if auditLogger == nil {
		return errors.New("per-user update finalization requires an available audit log")
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.installed", "success", "info", record, nil); err != nil {
		return err
	}
	if err := finalizePendingServerUpdate(currentPath, dataDirectory, record, currentStagedUpdateOwner()); err != nil {
		return fmt.Errorf("remove per-user pending update state: %w", err)
	}
	return nil
}

func appendPendingServerUpdateAudit(logger *auditlog.Logger, name, result, severity string, record pendingServerUpdate, extra map[string]any) error {
	details := map[string]any{"previous_version": record.PreviousVersion, "attempted_version": record.AttemptedVersion}
	for key, value := range extra {
		details[key] = value
	}
	if _, err := logger.Append(auditlog.Event{
		Name: name, Category: "update", Severity: severity,
		Actor: auditlog.Actor{Type: "system"}, Source: "startup", Result: result,
		Details: details,
	}); err != nil {
		return fmt.Errorf("append %s audit event: %w", name, err)
	}
	return nil
}

func maintenanceTokenMatches(presented, configured string) bool {
	if presented == "" || configured == "" || len(presented) != len(configured) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(configured)) == 1
}

func maintenanceAuthorizationError(command string, isRoot, serverTokenValid, tokenMatches bool) error {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return nil
	}
	var message string
	switch parts[0] {
	case "mode":
		message = "mode maintenance requires the server token or root privileges"
	case "security":
		message = "security maintenance requires the server token or root privileges"
	case "scheduler":
		message = "scheduler maintenance requires the server token or root privileges"
	case "token", "data", "compliance", "secret", "pgp":
		message = "sensitive maintenance requires the server token or root privileges"
	case "email":
		if len(parts) < 2 || parts[1] != "test" {
			return nil
		}
		message = "email maintenance requires the server token or root privileges"
	default:
		return nil
	}
	if isRoot || serverTokenValid && tokenMatches {
		return nil
	}
	return errors.New(message)
}

func runSecurityMaintenance(command string, store *database.Store, output io.Writer, auditLogger *auditlog.Logger, securityLoggers ...*securitylog.Logger) error {
	var securityLogger *securitylog.Logger
	if len(securityLoggers) > 0 {
		securityLogger = securityLoggers[0]
	}
	return runSecurityMaintenanceArgs(strings.Fields(command), store, output, auditLogger, securityLogger, nil)
}

func runSecurityMaintenanceArgs(parts []string, store *database.Store, output io.Writer, auditLogger *auditlog.Logger, securityLogger *securitylog.Logger, notifier *securityReportNotifier) error {
	if len(parts) < 2 || parts[0] != "security" {
		return errors.New("usage: --maintenance security {list [--status STATUS]|show TRACKING_ID|export TRACKING_ID [--output FILE]}")
	}
	ctx := context.Background()
	switch parts[1] {
	case "list":
		status := ""
		if len(parts) == 4 && parts[2] == "--status" {
			status = parts[3]
		} else if len(parts) != 2 {
			return errors.New("usage: --maintenance security list [--status STATUS]")
		}
		reports, err := store.ListSecurityReports(ctx, status)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(output, "TRACKING ID\tSTATUS\tSEVERITY\tCOMPONENT\tCREATED\tUPDATED"); err != nil {
			return err
		}
		for _, report := range reports {
			if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%s\n", report.TrackingID, report.Status, report.Severity, report.Component, report.CreatedAt, report.UpdatedAt); err != nil {
				return err
			}
		}
		return nil
	case "show":
		if len(parts) != 3 {
			return errors.New("usage: --maintenance security show TRACKING_ID")
		}
		report, err := store.GetSecurityReport(ctx, parts[2])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "Tracking ID: %s\nStatus: %s\nSeverity: %s\nComponent: %s\nCreated: %s\nUpdated: %s\nResearcher comment: %s\nDisclosure date: %s\nCVE: %s\n", report.TrackingID, report.Status, report.Severity, report.Component, report.CreatedAt, report.UpdatedAt, report.ResearcherComment, report.DisclosureDate, report.CVEID)
		return err
	case "export":
		if len(parts) != 3 && (len(parts) != 5 || parts[3] != "--output") {
			return errors.New("usage: --maintenance security export TRACKING_ID [--output FILE]")
		}
		trackingID := parts[2]
		path := trackingID + ".asc"
		if len(parts) == 5 {
			path = parts[4]
		}
		report, err := store.ReadSecurityReportEncrypted(ctx, trackingID)
		if err != nil {
			return err
		}
		if path == "-" {
			if _, err := output.Write(report.Body); err != nil {
				return err
			}
		} else {
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return fmt.Errorf("create encrypted report export: %w", err)
			}
			writeErr := file.Chmod(0o600)
			if writeErr == nil {
				_, writeErr = file.Write(report.Body)
			}
			closeErr := file.Close()
			if writeErr != nil {
				return fmt.Errorf("write encrypted report export: %w", writeErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close encrypted report export: %w", closeErr)
			}
		}
		if auditLogger != nil {
			if _, err := auditLogger.Append(auditlog.Event{
				Name: "security.report_exported", Category: "security", Severity: "info",
				Actor: auditlog.Actor{Type: "operator"}, Source: "cli", Result: "success",
				Details: map[string]any{"tracking_id": trackingID},
			}); err != nil {
				return fmt.Errorf("log security report export: %w", err)
			}
		}
		if securityLogger != nil {
			if err := securityLogger.Append(securitylog.Event{
				Name: "security.report_exported", Level: "INFO", Message: "Security report exported",
				Source: "cli", Result: "success", Details: map[string]any{"tracking_id": trackingID},
			}); err != nil {
				return fmt.Errorf("log security report export: %w", err)
			}
		}
		return nil
	case "update":
		if len(parts) < 4 {
			return errors.New("usage: --maintenance security update TRACKING_ID [--status STATUS] [--comment TEXT] [--disclosure-date YYYY-MM-DD] [--severity LEVEL] [--cve CVE-ID]")
		}
		update := database.SecurityReportUpdate{TrackingID: parts[2]}
		seen := make(map[string]bool)
		for index := 3; index < len(parts); index += 2 {
			if index+1 >= len(parts) {
				return errors.New("security update option requires a value")
			}
			option, value := parts[index], parts[index+1]
			if seen[option] {
				return fmt.Errorf("security update option %q was repeated", option)
			}
			seen[option] = true
			switch option {
			case "--status":
				update.Status = &value
			case "--comment":
				update.Comment = &value
			case "--disclosure-date":
				update.DisclosureDate = &value
			case "--severity":
				update.Severity = &value
			case "--cve":
				update.CVEID = &value
			default:
				return fmt.Errorf("unknown security update option %q", option)
			}
		}
		result, err := store.UpdateSecurityReport(ctx, update)
		if err != nil {
			return err
		}
		if auditLogger != nil {
			details := map[string]any{"tracking_id": update.TrackingID, "old_status": result.PreviousStatus, "new_status": result.Status}
			if _, err := auditLogger.Append(auditlog.Event{
				Name: "security.report_updated", Category: "security", Severity: "info",
				Actor: auditlog.Actor{Type: "operator"}, Source: "cli", Result: "success", Details: details,
			}); err != nil {
				return fmt.Errorf("log security report update: %w", err)
			}
		}
		if securityLogger != nil {
			if err := securityLogger.Append(securitylog.Event{
				Name: "security.report_updated", Level: "INFO", Message: "Security report status updated",
				Source: "cli", Result: "success",
				Details: map[string]any{"tracking_id": update.TrackingID, "old_status": result.PreviousStatus, "new_status": result.Status},
			}); err != nil {
				return fmt.Errorf("log security report update: %w", err)
			}
		}
		if notifier != nil && notifier.sender != nil && (result.PreviousStatus != result.Status || result.CVEChanged) {
			contact, contactErr := store.ReadSecurityReportContactEncrypted(ctx, update.TrackingID)
			if contactErr != nil {
				log.Printf("WARN: security report researcher notification was skipped")
			} else {
				metadata, metadataErr := store.GetSecurityReport(ctx, update.TrackingID)
				if metadataErr != nil {
					log.Printf("WARN: security report researcher notification was skipped")
				} else if notifyErr := server.SendSecurityReportStatusEmail(ctx, notifier.sender, notifier.configDirectory, notifier.encryptionKey, contact, update.TrackingID, result.Status, result.CVEID, metadata.ResearcherLanguage, notifier.appName, notifier.appURL); notifyErr != nil {
					log.Printf("WARN: security report researcher notification failed: %v", notifyErr)
				}
			}
		}
		_, err = fmt.Fprintf(output, "Security report %s updated: %s\n", update.TrackingID, result.Status)
		return err
	default:
		return errors.New("usage: --maintenance security {list [--status STATUS]|show TRACKING_ID|export TRACKING_ID [--output FILE]|update TRACKING_ID [options]}")
	}
}

func runMaintenance(command string, store *database.Store, manager *config.Manager, settings config.Values, dataDirectory string, output io.Writer, auditLoggers ...*auditlog.Logger) error {
	language := serverCLIStatusLanguage(settings.String("i18n.default_language", "en"), "config", "")
	var auditLogger *auditlog.Logger
	if len(auditLoggers) > 0 {
		auditLogger = auditLoggers[0]
	}
	parts := strings.Fields(command)
	if len(parts) > 0 && parts[0] == "email" {
		return runEmailMaintenance(parts, store, manager, settings, output, auditLogger)
	}
	if len(parts) > 0 && parts[0] == "token" {
		return runTokenMaintenance(parts, store, settings, output, auditLogger)
	}
	if len(parts) > 0 && parts[0] == "data" {
		return runDataMaintenance(parts, store, output, auditLogger)
	}
	if len(parts) > 0 && parts[0] == "compliance" {
		return runComplianceMaintenance(parts, store, settings, output, auditLogger)
	}
	if len(parts) > 0 && parts[0] == "update" {
		language := serverCLIStatusLanguage(settings.String("i18n.default_language", "en"), "config", "")
		return runServerUpdateCommand(context.Background(), strings.Join(parts[1:], " "), store, manager, settings, dataDirectory, language, output, auditLogger)
	}
	if len(parts) > 0 && parts[0] == "pgp" {
		return runPGPMaintenance(parts, store, manager, settings, output)
	}
	if len(parts) < 2 || parts[0] != "scheduler" {
		return errors.New("usage: --maintenance scheduler {list|show <id>|run <id>|enable <id>|disable <id>|history <id>}")
	}
	domains, _, _ := normalizeDomainEntriesForMode(os.Getenv("DOMAIN"), false, projectNameFromExecutable(os.Args[0]))
	if len(domains) == 0 {
		if hostname, hostnameErr := os.Hostname(); hostnameErr == nil && hostname != "" {
			domains = []string{hostname}
		}
	}
	resolvedPaths, pathErr := config.ResolvePaths(config.PathOptions{Config: manager.Directory(), Data: dataDirectory, Cache: settings.String("cache.dir", ""), Backup: settings.String("backup.dir", "")})
	if pathErr != nil {
		return fmt.Errorf("resolve scheduler paths: %w", pathErr)
	}
	definitions := schedulerTaskDefinitions(store, settings, nil, dataDirectory, schedulerACMERuntime{
		configDirectory: manager.Directory(), dataDirectory: resolvedPaths.Data,
		cacheDirectory: resolvedPaths.Cache, backupDirectory: resolvedPaths.Backup,
		domains: domains, auditLogger: auditLogger,
		sslEnabled: configuredSSLEnabled(settings, manager.Directory(), domains),
	})
	rows := make([]database.SchedulerTask, 0, len(definitions))
	for _, definition := range definitions {
		rows = append(rows, database.SchedulerTask{ID: definition.ID, Name: definition.Name, Enabled: definition.Enabled, Schedule: definition.Expression})
	}
	if err := store.SyncSchedulerTasks(context.Background(), rows); err != nil {
		return fmt.Errorf("load scheduler configuration: %w", err)
	}
	tasks, err := store.LoadSchedulerTasks(context.Background())
	if err != nil {
		return fmt.Errorf("load scheduler state: %w", err)
	}
	if parts[1] == "list" && len(parts) == 2 {
		if _, err := fmt.Fprintln(output, "TASK\tENABLED\tSCHEDULE\tLAST RUN\tSTATUS\tNEXT RUN"); err != nil {
			return err
		}
		for _, task := range tasks {
			lastRun := formatSchedulerTime(task.LastRun, language)
			nextRun := formatSchedulerTime(task.NextRun, language)
			if _, err := fmt.Fprintf(output, "%s\t%t\t%s\t%s\t%s\t%s\n", task.ID, task.Enabled, task.Schedule, lastRun, valueOr(task.LastStatus, "pending"), nextRun); err != nil {
				return err
			}
		}
		return nil
	}
	if (parts[1] == "show" || parts[1] == "history" || parts[1] == "run" || parts[1] == "enable" || parts[1] == "disable") && len(parts) == 3 {
		var found *database.SchedulerTask
		for i := range tasks {
			if tasks[i].ID == parts[2] {
				found = &tasks[i]
				break
			}
		}
		if found == nil {
			return fmt.Errorf("unknown scheduler task %q", parts[2])
		}
		if parts[1] == "run" {
			for _, definition := range definitions {
				if definition.ID != found.ID {
					continue
				}
				holder := fmt.Sprintf("cli:%d", os.Getpid())
				if err := scheduler.RunManualTask(context.Background(), store, definition, holder); err != nil {
					return err
				}
				_, err := fmt.Fprintf(output, "Task %s completed successfully.\n", found.ID)
				return err
			}
			return fmt.Errorf("scheduler task %q has no handler", found.ID)
		}
		if parts[1] == "enable" || parts[1] == "disable" {
			if manager == nil {
				return errors.New("scheduler enable and disable require a configuration manager")
			}
			enabled := parts[1] == "enable"
			for _, definition := range definitions {
				if definition.ID == found.ID && !definition.Skippable {
					if !enabled {
						return fmt.Errorf("scheduler task %q cannot be disabled", found.ID)
					}
					_, err := fmt.Fprintf(output, "Task %s is already enabled.\n", found.ID)
					return err
				}
			}
			if err := manager.SetSchedulerEnabled(found.ID, enabled); err != nil {
				return fmt.Errorf("write scheduler task configuration: %w", err)
			}
			if err := store.SetSchedulerTaskEnabled(context.Background(), found.ID, enabled); err != nil {
				return fmt.Errorf("update scheduler task state: %w", err)
			}
			eventName := "scheduler.task_enabled"
			if !enabled {
				eventName = "scheduler.task_disabled"
			}
			recordSchedulerAudit(store, schedulerACMERuntime{auditLogger: auditLogger}, eventName, "info", "success", found.ID, found.Name, "cli", nil, map[string]any{"old_enabled": found.Enabled, "new_enabled": enabled})
			state := "enabled"
			if !enabled {
				state = "disabled"
			}
			_, err := fmt.Fprintf(output, "Task %s %s.\n", found.ID, state)
			return err
		}
		if parts[1] == "show" {
			_, err := fmt.Fprintf(output, "Task: %s\nEnabled: %t\nSchedule: %s\nLast run: %s\nStatus: %s\nNext run: %s\nRuns: %d successful, %d failed\n", found.Name, found.Enabled, found.Schedule, formatSchedulerTime(found.LastRun, language), valueOr(found.LastStatus, "pending"), formatSchedulerTime(found.NextRun, language), found.RunCount, found.FailCount)
			return err
		}
		history, err := store.LoadSchedulerHistory(context.Background(), found.ID, 100)
		if err != nil {
			return fmt.Errorf("load scheduler history: %w", err)
		}
		for _, entry := range history {
			finished := "running"
			if entry.FinishedAt != nil {
				finished = i18n.FormatTimeInZone(time.Unix(*entry.FinishedAt, 0), language, cliTimeLocation())
			}
			if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\n", i18n.FormatTimeInZone(time.Unix(entry.StartedAt, 0), language, cliTimeLocation()), finished, entry.Status, entry.Error); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New("usage: --maintenance scheduler {list|show <id>|run <id>|enable <id>|disable <id>|history <id>}")
}

func parseEmailTestCommand(command string) (string, bool, bool, error) {
	parts := strings.Fields(command)
	if len(parts) == 0 || parts[0] != "email" {
		return "", false, false, nil
	}
	if len(parts) < 2 || parts[1] != "test" {
		return "", false, true, errors.New("usage: --maintenance email test [--to ADDRESS] [--dry-run]")
	}
	var recipient string
	dryRun := false
	for index := 2; index < len(parts); index++ {
		switch {
		case parts[index] == "--dry-run":
			if dryRun {
				return recipient, true, true, errors.New("email test option --dry-run was repeated")
			}
			dryRun = true
		case parts[index] == "--to":
			if recipient != "" || index+1 >= len(parts) || strings.HasPrefix(parts[index+1], "--") {
				return recipient, dryRun, true, errors.New("email test --to requires one recipient address")
			}
			index++
			recipient = parts[index]
		case strings.HasPrefix(parts[index], "--to="):
			if recipient != "" || strings.TrimSpace(strings.TrimPrefix(parts[index], "--to=")) == "" {
				return recipient, dryRun, true, errors.New("email test --to requires one recipient address")
			}
			recipient = strings.TrimSpace(strings.TrimPrefix(parts[index], "--to="))
		default:
			return recipient, dryRun, true, fmt.Errorf("unknown email test option %q", parts[index])
		}
	}
	return recipient, dryRun, true, nil
}

func runEmailMaintenance(parts []string, store *database.Store, manager *config.Manager, settings config.Values, output io.Writer, auditLogger *auditlog.Logger) error {
	command := strings.Join(parts, " ")
	recipient, dryRun, recognized, err := parseEmailTestCommand(command)
	if !recognized {
		return errors.New("usage: --maintenance email test [--to ADDRESS] [--dry-run]")
	}
	if err != nil {
		return err
	}
	if dryRun {
		return runEmailTemplateDryRun(manager.Directory(), settings, settings.String("i18n.default_language", "en"), output)
	}
	if auditLogger == nil {
		return errors.New("audit logging is unavailable; test email was not sent")
	}
	if recipient == "" {
		recipient = strings.TrimSpace(settings.String("notify.email.reply_to", ""))
	}
	if recipient == "" {
		return errors.New("email test recipient is required; set notify.email.reply_to or pass --to ADDRESS")
	}
	fqdn, _ := displayHostnameForMode(false, projectNameFromExecutable(os.Args[0]))
	domains := []string(nil)
	if fqdn != "" {
		domains = []string{fqdn}
	}
	mailContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sender, err := contactEmailSender(mailContext, settings, domains)
	if err != nil {
		return fmt.Errorf("initialize SMTP: %w", err)
	}
	if sender == nil {
		return errors.New("SMTP is unavailable; configure notify.email.smtp_host and related settings")
	}
	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = projectNameFromExecutable(os.Args[0])
	}
	appURL := ""
	if fqdn != "" {
		appURL = "https://" + fqdn
	}
	language := settings.String("i18n.default_language", "en")
	replyTo := strings.TrimSpace(settings.String("notify.email.reply_to", ""))
	return sendEmailTest(mailContext, sender, manager.Directory(), language, recipient, replyTo, appName, appURL, fqdn, store, auditLogger, output)
}

func sendEmailTest(ctx context.Context, sender server.ContactMailSender, configDirectory, language, recipient, replyTo, appName, appURL, fqdn string, store *database.Store, auditLogger *auditlog.Logger, output io.Writer) error {
	if auditLogger == nil {
		return errors.New("audit logging is unavailable; test email was not sent")
	}
	subject, err := server.SendTestOperatorEmail(ctx, sender, configDirectory, language, recipient, replyTo, map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": fqdn,
		"ip": "192.168.1.100", "notification_reply_to": replyTo,
	})
	if err != nil {
		return fmt.Errorf("send test email: %w", err)
	}
	event := auditlog.Event{
		Name: "email.test_sent", Category: "notification", Severity: "info",
		Actor: auditlog.Actor{Type: "operator"}, Source: "cli", Result: "success",
		Target:  map[string]any{"type": "email_template", "id": "test"},
		Details: map[string]any{"template": "test"},
	}
	entry, err := auditLogger.Append(event)
	if err != nil {
		return fmt.Errorf("record test email audit event: %w", err)
	}
	if store != nil {
		rawDetails, marshalErr := json.Marshal(event.Details)
		if marshalErr != nil {
			return fmt.Errorf("encode test email audit details: %w", marshalErr)
		}
		if err := store.RecordAuditMirror(context.Background(), entry.ID, event.Category, event.Name, event.Severity, "", event.Target["type"].(string), event.Target["id"].(string), rawDetails, true); err != nil {
			return fmt.Errorf("mirror test email audit event: %w", err)
		}
	}
	_, err = fmt.Fprintf(output, "Sent test email to %s using template test. Subject: %s\n", recipient, subject)
	return err
}

func runEmailTemplateDryRun(configDirectory string, settings config.Values, language string, output io.Writer) error {
	if language == "" {
		language = settings.String("i18n.default_language", "en")
	}
	if language == "" {
		language = "en"
	}
	fqdn, _ := displayHostnameForMode(false, projectNameFromExecutable(os.Args[0]))
	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = projectNameFromExecutable(os.Args[0])
	}
	appURL := ""
	if fqdn != "" {
		appURL = "https://" + fqdn
	}
	previews := server.PreviewEmailTemplates(configDirectory, language, map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": fqdn, "ip": "192.168.1.100",
		"notification_reply_to": settings.String("notify.email.reply_to", ""), "version": Version,
		"filename": projectNameFromExecutable(os.Args[0]) + "_backup_2026-12-29.tar.gz", "size": "23 megabytes", "error": "insufficient free space",
	})
	var validationErrors int
	for _, preview := range previews {
		if preview.Err != nil {
			validationErrors++
			if _, err := fmt.Fprintf(output, "Template: %s\nERROR: %v\n\n", preview.Name, preview.Err); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(output, "Template: %s\nSubject: %s\nBody:\n%s\n\n", preview.Name, preview.Subject, preview.Body); err != nil {
			return err
		}
	}
	if validationErrors > 0 {
		return exitError{code: 65, err: fmt.Errorf("%d email template validation error(s)", validationErrors)}
	}
	return nil
}

func runConfigShow(output io.Writer, manager *config.Manager, settings config.Values, paths config.Paths, pathFlags config.PathOptions, visited map[string]bool, port any, address, baseURL, modeValue, colorMode, dictAddress string, dictPort int, language string) error {
	if manager == nil {
		return errors.New("configuration manager is unavailable")
	}
	entries := manager.Report(settings)
	for index := range entries {
		entry := &entries[index]
		switch entry.Key {
		case "server.port":
			if visited["port"] {
				entry.Value = fmt.Sprint(port)
				entry.Source = "flag"
			} else if value := os.Getenv("PORT"); value != "" {
				if _, _, err := config.ListenerPorts(value); err == nil {
					entry.Value = strings.TrimSpace(value)
					entry.Source = "PORT"
				}
			}
		case "server.address":
			if visited["address"] {
				entry.Value = strconv.Quote(address)
				entry.Source = "flag"
			} else if value := os.Getenv("LISTEN"); value != "" {
				entry.Value = strconv.Quote(listenAddressFromEnvironment(value))
				entry.Source = "LISTEN"
			}
		case "server.base_path":
			if visited["baseurl"] && config.ValidBaseURL(baseURL) {
				entry.Value = strconv.Quote(baseURL)
				entry.Source = "flag"
			}
		case "dictd.address":
			if visited["dict-address"] {
				entry.Value = strconv.Quote(dictAddress)
				entry.Source = "flag"
			}
		case "dictd.port":
			if visited["dict-port"] && validPort(dictPort) {
				entry.Value = strconv.Itoa(dictPort)
				entry.Source = "flag"
			} else if port, ok := dictPortFromEnvironment(); ok {
				entry.Value = strconv.Itoa(port)
				entry.Source = "DICT_PORT"
			}
		case "data.dir":
			entry.Value = strconv.Quote(paths.Data)
			entry.Source = effectivePathSource(pathFlags.Data, "DATA_DIR", entry.Source)
		case "cache.dir":
			entry.Value = strconv.Quote(paths.Cache)
			entry.Source = effectivePathSource(pathFlags.Cache, "CACHE_DIR", entry.Source)
		case "logging.dir":
			entry.Value = strconv.Quote(paths.Log)
			entry.Source = effectivePathSource(pathFlags.Log, "LOG_DIR", entry.Source)
		case "backup.dir":
			entry.Value = strconv.Quote(paths.Backup)
			entry.Source = effectivePathSource(pathFlags.Backup, "BACKUP_DIR", entry.Source)
		case "server.mode":
			if modeValue != "" {
				parsed, err := mode.Parse(modeValue)
				if err != nil {
					return err
				}
				entry.Value = strconv.Quote(string(parsed))
				entry.Source = "flag"
			} else if value := os.Getenv("MODE"); value != "" {
				if parsed, err := mode.Parse(value); err == nil {
					entry.Value = strconv.Quote(string(parsed))
					entry.Source = "MODE"
				}
			}
		case "i18n.default_language":
			value, source := resolveOutputLanguage(settings.String(entry.Key, "en"), entry.Source, language)
			entry.Value = strconv.Quote(value)
			entry.Source = source
		case "terminal.color":
			if visited["color"] && terminal.ValidateColorMode(colorMode) {
				entry.Value = strconv.Quote(strings.ToLower(strings.TrimSpace(colorMode)))
				entry.Source = "flag"
			} else if value := os.Getenv("DICT_OUTPUT_COLOR"); value != "" {
				if parsed, err := config.ParseBool(value, false); err == nil {
					entry.Value = strconv.FormatBool(parsed)
					entry.Source = "DICT_OUTPUT_COLOR"
				}
			}
		case "terminal.emoji":
			if value := os.Getenv("DICT_OUTPUT_EMOJI"); value != "" {
				if parsed, err := config.ParseBool(value, false); err == nil {
					entry.Value = strconv.FormatBool(parsed)
					entry.Source = "DICT_OUTPUT_EMOJI"
				}
			}
		}
	}
	if value := os.Getenv("DICT_OUTPUT_EMOJI"); value != "" {
		if parsed, err := config.ParseBool(value, false); err == nil {
			found := false
			for index := range entries {
				if entries[index].Key == "terminal.emoji" {
					entries[index].Value = strconv.FormatBool(parsed)
					entries[index].Source = "DICT_OUTPUT_EMOJI"
					found = true
					break
				}
			}
			if !found {
				entries = append(entries, config.ReportEntry{Key: "terminal.emoji", Value: strconv.FormatBool(parsed), Source: "DICT_OUTPUT_EMOJI"})
				sort.Slice(entries, func(left, right int) bool { return entries[left].Key < entries[right].Key })
			}
		}
	}
	if _, err := fmt.Fprintln(output, "KEY\tVALUE\tSOURCE"); err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(output, "%s\t%s\t%s\n", entry.Key, entry.Value, entry.Source); err != nil {
			return err
		}
	}
	configSource := effectivePathSource(pathFlags.Config, "CONFIG_DIR", "default")
	if _, err := fmt.Fprintf(output, "environment.CONFIG_DIR\t%s\t%s\n", strconv.Quote(paths.Config), configSource); err != nil {
		return err
	}
	if value := strings.TrimSpace(os.Getenv("DATABASE_DIR")); value != "" {
		resolved := filepath.Join(paths.Data, "db")
		source := "environment"
		if normalized, err := config.SafeDirPath(value); err == nil {
			resolved = normalized
		} else {
			source = "default"
		}
		if _, err := fmt.Fprintf(output, "environment.DATABASE_DIR\t%s\t%s\n", strconv.Quote(resolved), source); err != nil {
			return err
		}
	}
	for _, name := range []string{"DOMAIN", "HOSTNAME", "TZ", "NO_COLOR", "TERM"} {
		if value := os.Getenv(name); value != "" {
			if _, err := fmt.Fprintf(output, "environment.%s\t%s\tenvironment\n", name, strconv.Quote(value)); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolveOutputLanguage(configured, configuredSource, flagLanguage string) (string, string) {
	if !supportedLanguage(configured) {
		configured = "en"
	}
	if flagLanguage != "" {
		if supportedLanguage(flagLanguage) {
			return flagLanguage, "flag"
		}
		return configured, configuredSource
	}
	if configuredSource != "default" {
		return configured, configuredSource
	}
	for _, name := range []string{"LC_ALL", "LANG"} {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			continue
		}
		if strings.EqualFold(value, "C") || strings.EqualFold(value, "POSIX") {
			return "en", name
		}
		value = strings.SplitN(value, "@", 2)[0]
		value = strings.SplitN(value, ".", 2)[0]
		value = strings.ReplaceAll(value, "_", "-")
		if index := strings.IndexByte(value, '-'); index >= 0 {
			value = value[:index]
		}
		if supportedLanguage(value) {
			return value, name
		}
		return "en", name
	}
	return configured, configuredSource
}

func effectivePathSource(flagValue, environmentName, configuredSource string) string {
	if flagValue != "" {
		return "flag"
	}
	if os.Getenv(environmentName) != "" {
		return environmentName
	}
	return configuredSource
}

func formatSchedulerTime(value *int64, language string) string {
	if value == nil {
		return "-"
	}
	return i18n.FormatTimeInZone(time.Unix(*value, 0), language, cliTimeLocation())
}

func cliTimeLocation() *time.Location {
	if name := strings.TrimSpace(os.Getenv("TZ")); name != "" {
		if location, err := time.LoadLocation(name); err == nil {
			return location
		}
		log.Printf("WARN: invalid TZ value; using the operating-system timezone for CLI output")
	}
	if time.Local != nil {
		return time.Local
	}
	return time.UTC
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func schedulerNodeID() string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return fmt.Sprintf("node-%d", os.Getpid())
	}
	return hostname
}

func pageSettings(values config.Values, dataDirectory string) server.PageSettings {
	contactEmail := values.String("contact.general.email", "")
	footerByLanguage := values.StringMap("branding.content.footer.body")
	operatorContent := make(map[string]server.OperatorContent, 5)
	for _, name := range []string{"header", "about", "privacy", "terms", "footer"} {
		prefix := "branding.content." + name
		defaultFormat := "md"
		if name == "header" || name == "footer" {
			defaultFormat = "html"
		}
		operatorContent[name] = server.OperatorContent{
			Format:         values.String(prefix+".format", defaultFormat),
			Body:           values.String(prefix+".body", ""),
			BodyByLanguage: values.StringMap(prefix + ".body"),
		}
	}
	return server.PageSettings{
		SitemapMaxURLs:            50000,
		BrandingLogo:              values.String("branding.logo", ""),
		BrandingFavicon:           values.String("branding.favicon", ""),
		BrandingAssetDir:          filepath.Join(dataDirectory, "assets"),
		BrandingCacheDir:          filepath.Join(dataDirectory, "cache", "branding"),
		BrandingTagline:           values.String("branding.tagline", ""),
		BrandingTaglineByLanguage: values.StringMap("branding.tagline"),
		SEODescription:            values.String("branding.description", "Search read-only dictionaries and lexical references hosted on this server."),
		SEODescriptionByLanguage:  values.StringMap("branding.description"),
		SEOKeywords:               values.Strings("seo.keywords", nil),
		SEOAuthor:                 values.String("seo.author", ""),
		SEOImage:                  values.String("seo.opengraph.image", ""),
		SEOFeedMaxItems:           50,
		SEOFeedTitle:              values.String("seo.feed.title", ""),
		SEOExtraMeta:              values.StringMap("seo.meta_tags"),
		SEOVerification: map[string]string{
			"google": values.String("seo.verification.google", ""), "bing": values.String("seo.verification.bing", ""),
			"yandex": values.String("seo.verification.yandex", ""), "baidu": values.String("seo.verification.baidu", ""),
			"pinterest": values.String("seo.verification.pinterest", ""), "facebook": values.String("seo.verification.facebook", ""),
		},
		SEOVerificationCustom:            seoVerificationCustom(values),
		SEOCanonical:                     values.String("seo.canonical_url", ""),
		SEOForceNoIndex:                  values.Bool("seo.noindex", false),
		SEOOpenGraphEnabled:              values.Bool("seo.opengraph.enabled", true),
		SEOOpenGraphType:                 "website",
		SEOOpenGraphSiteName:             values.String("seo.opengraph.site_name", ""),
		SEOTwitterEnabled:                values.Bool("seo.twitter.enabled", true),
		SEOTwitterCard:                   values.String("seo.twitter.card", "summary_large_image"),
		SEOTwitterHandle:                 values.String("seo.twitter.site", ""),
		SEOTwitterCreator:                values.String("seo.twitter.creator", ""),
		SEOTitleSeparator:                values.String("seo.title_separator", " - "),
		ContactDisabled:                  !values.Bool("page.contact.enabled", true),
		HelpContent:                      values.String("page.help.content", ""),
		ContactCaptcha:                   values.String("page.contact.captcha.provider", "simple"),
		ContactCaptchaSiteKey:            values.String("page.contact.captcha.site_key", ""),
		ContactCaptchaSecretKey:          values.String("page.contact.captcha.secret_key", ""),
		ContactSuccessMessage:            values.String("page.contact.success_message", "Thank you for your message. We'll respond soon."),
		ClearSiteDataOnTokenRevocation:   true,
		ClearSiteDataOnConsentWithdrawal: true,
		Theme:                            values.String("branding.theme", "dark"),
		Accent:                           values.String("branding.accent", ""),
		ToastDuration:                    3,
		ToastWarning:                     5,
		PrivacyContent:                   values.String("branding.content.privacy.body", ""),
		TermsContent:                     values.String("branding.content.terms.body", ""),
		FooterContent:                    values.String("branding.content.footer.body", ""),
		FooterContentByLanguage:          footerByLanguage,
		FooterFormat:                     values.String("branding.content.footer.format", "html"),
		OperatorContent:                  operatorContent,
		ContactName:                      "",
		ContactEmail:                     contactEmail,
		ContactAbuseEmail:                values.String("contact.abuse.email", ""),
		ContactDPOName:                   values.String("contact.dpo.name", ""),
		ContactSecurityEmail:             values.String("contact.security.email", ""),
		ContactDPOEmail:                  values.String("contact.dpo.email", ""),
		ContactAdminEmail:                values.String("contact.admin.email", ""),
		SecurityReportURL:                values.String("web.security_txt.report_url", "https://github.com/apimgr/dict/security/advisories/new"),
		SecurityPolicy:                   values.String("web.security_txt.policy", ""),
		DataSold:                         values.Bool("privacy.data.sold", false),
		StoredOnServer:                   values.Bool("privacy.data.stored_on_server", true),
		Retention:                        values.String("privacy.retention.period", ""),
		Sharing:                          privacySharingEntries(values),
		ThirdParty:                       privacyThirdPartyEntries(values),
		ConsentShowUntilAcknowledged:     true,
		ConsentMessage:                   values.String("privacy.consent.message", ""),
		ConsentMessageIfSold:             values.String("privacy.consent.message_sold", ""),
		ConsentPolicyURL:                 values.String("privacy.consent.policy_url", "/server/privacy"),
		ConsentPolicyVersion:             values.String("privacy.consent.policy_version", "1"),
		PreferencesCookiesEnabled:        values.Bool("privacy.cookies.preferences_enabled", true),
		AnalyticsCookiesEnabled:          values.Bool("privacy.cookies.analytics_enabled", true),
		TrackingType:                     values.String("analytics.provider", ""),
		TrackingID:                       values.String("analytics.id", ""),
		TrackingURL:                      values.String("analytics.url", ""),
	}
}

func seoVerificationCustom(values config.Values) []server.SEOVerificationTag {
	seo, ok := values["seo"].(map[string]any)
	if !ok {
		return nil
	}
	verification, ok := seo["verification"].(map[string]any)
	if !ok {
		return nil
	}
	items, ok := verification["custom"].([]any)
	if !ok {
		return nil
	}
	tags := make([]server.SEOVerificationTag, 0, len(items))
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tags = append(tags, server.SEOVerificationTag{
			Name: fmt.Sprint(fields["name"]), Property: fmt.Sprint(fields["property"]), Content: fmt.Sprint(fields["content"]),
		})
	}
	return tags
}

func contactEmailSender(ctx context.Context, values config.Values, domains []string) (*notify.EmailSender, error) {
	fqdn := ""
	if len(domains) > 0 {
		fqdn = strings.TrimSpace(domains[0])
	}
	if fqdn == "" {
		fqdn = strings.TrimSpace(systemHostname())
	}
	fromEmail := strings.TrimSpace(values.String("notify.email.from.address", ""))
	if fromEmail == "" && fqdn != "" {
		fromEmail = "no-reply@" + fqdn
	}
	return notify.NewEmailSender(ctx, notify.EmailConfig{
		Host: values.String("notify.email.smtp.host", ""), Port: values.Int("notify.email.smtp.port", 587),
		Username: values.String("notify.email.smtp.user", ""), Password: values.String("notify.email.smtp.password", ""),
		TLSMode: values.String("notify.email.smtp.tls.mode", "auto"), FromName: values.String("notify.email.from.name", "dict"),
		FromEmail: fromEmail, FQDN: fqdn,
	})
}

func llmsSettings(values config.Values) server.LLMSSettings {
	return server.LLMSSettings{
		IncludeEndpoints: true,
		IncludeSchemas:   false,
		SecurityEmail:    values.String("contact.security.email", ""),
	}
}

func corsSettings(values config.Values, listenAddress string, listenPort, httpsPort int, sslEnabled bool, publicDomains []string, development bool) server.CORSSettings {
	honorSecGPC := values.Bool("web.headers.honor_gpc", true)
	hstsMaxAge := hstsMaxAgeSeconds(values.String("web.hsts.max_age", "2y"))
	settings := server.CORSSettings{
		Policy: values.String("web.cors", "*"), ListenAddress: listenAddress,
		ListenPort: listenPort, HTTPSListenPort: httpsPort, BaseURL: values.String("server.base_path", "/"),
		TLSOnly:       httpsPort == 0 && (sslEnabled || listenPort == 443),
		PublicDomains: append([]string(nil), publicDomains...),
		HSTSEnabled:   hstsMaxAge > 0, HSTSMaxAge: hstsMaxAge,
		HSTSSubdomains: values.Bool("web.hsts.include_subdomains", true), HSTSPreload: values.Bool("web.hsts.preload", true),
		ReportsEnabled: true, ReportsSampleRate: 1,
		ReportsPerMinute: 60, ReportsBurst: 10,
		CSPEnabled: true, CSPMode: values.String("web.csp.mode", "enforce"), Development: development,
		NELEnabled: true, NELMaxAge: 30 * 24 * 60 * 60,
		NELSubdomains: true, NELSampleRate: 1,
		HonorSecGPC: &honorSecGPC, HonorDNT: values.Bool("web.headers.honor_dnt", false),
		Learning: true, MinSamples: 3, IPHeader: values.String("proxy.ip_header", "auto"),
		LogChanges: true, LiveReload: true, SampleWindow: 5 * time.Minute,
	}
	proxy, _ := values["proxy"].(map[string]any)
	trusted, _ := proxy["trusted"].([]any)
	for _, entry := range trusted {
		if value, ok := entry.(string); ok {
			settings.TrustedProxies = append(settings.TrustedProxies, value)
		}
	}
	return settings
}

func hstsMaxAgeSeconds(value string) int {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "0" {
		return 0
	}
	if len(value) < 2 {
		return 2 * 365 * 24 * 60 * 60
	}
	amount, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || amount < 0 {
		return 2 * 365 * 24 * 60 * 60
	}
	switch value[len(value)-1] {
	case 's':
		return amount
	case 'm':
		return amount * 60
	case 'h':
		return amount * 60 * 60
	case 'd':
		return amount * 24 * 60 * 60
	case 'y':
		return amount * 365 * 24 * 60 * 60
	default:
		return 2 * 365 * 24 * 60 * 60
	}
}

func privacyRecords(values config.Values, path string) []map[string]string {
	var current any = map[string]any(values)
	for _, part := range strings.Split(path, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = mapping[part]
	}
	entries, ok := current.([]any)
	if !ok {
		return nil
	}
	result := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		mapping, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		record := make(map[string]string, len(mapping))
		for key, raw := range mapping {
			if value, ok := raw.(string); ok {
				record[key] = strings.TrimSpace(value)
			}
		}
		result = append(result, record)
	}
	return result
}

func privacySharingEntries(values config.Values) []server.PrivacySharing {
	records := privacyRecords(values, "privacy.data.sharing")
	result := make([]server.PrivacySharing, 0, len(records))
	for _, record := range records {
		result = append(result, server.PrivacySharing{Condition: record["condition"], When: record["when"], Data: record["data"]})
	}
	return result
}

func privacyThirdPartyEntries(values config.Values) []server.PrivacyThirdPartyService {
	records := privacyRecords(values, "privacy.third_party.services")
	result := make([]server.PrivacyThirdPartyService, 0, len(records))
	for _, record := range records {
		result = append(result, server.PrivacyThirdPartyService{
			Name: record["name"], Purpose: record["purpose"], DataSent: record["data_sent"], PolicyURL: record["policy_url"],
		})
	}
	return result
}

func supportedLanguage(language string) bool {
	for _, locale := range i18n.Supported() {
		if locale.Language == language {
			return true
		}
	}
	return false
}

func writeCompletion(w io.Writer, shell, command string) error {
	var script string
	switch shell {
	case "bash":
		script = "complete -W '--help --version --mode --config --data --cache --log --backup --pid --address --port --dict-address --dict-port --status --maintenance --update --color --lang' " + command + "\n"
	case "zsh":
		script = "#compdef " + command + "\n_arguments '*: :(--help --version --mode --config --data --cache --log --backup --pid --address --port --dict-address --dict-port --status --maintenance --update --color --lang)'\n"
	case "fish":
		script = "complete -c " + command + " -l help -l version -l mode -l config -l data -l cache -l log -l backup -l pid -l address -l port -l dict-address -l dict-port -l status -l maintenance -l update -l color -l lang\n"
	default:
		return errors.New("--shell must be bash, zsh, or fish")
	}
	_, err := io.WriteString(w, script)
	return err
}

func listenerAddress(host string, port int) string {
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func loadServerTLSConfig(settings config.Values, configDirectory string, domains []string, challengeStores ...*acme.Challenges) (*tls.Config, error) {
	var challengeStore *acme.Challenges
	if len(challengeStores) > 0 {
		challengeStore = challengeStores[0]
	}
	return loadServerTLSConfigWithStore(settings, configDirectory, domains, challengeStore, nil, false, false)
}

func loadServerTLSConfigWithStore(settings config.Values, configDirectory string, domains []string, challengeStore *acme.Challenges, databaseStore *database.Store, http01Available, tlsALPNAvailable bool) (*tls.Config, error) {
	host := ""
	if len(domains) > 0 {
		host = domains[0]
		if parsed, err := url.Parse(host); err == nil && parsed.Host != "" {
			host = parsed.Hostname()
		}
		if parsed, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			host = parsed.String()
		} else if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	if host == "" || strings.ContainsAny(host, "/\\\x00") || host == "." || host == ".." {
		return nil, errors.New("HTTPS is enabled but no valid certificate host is available")
	}
	if settings.Bool("ssl.letsencrypt.enabled", false) && settings.String("ssl.letsencrypt.challenge", "http-01") == "dns-01" {
		providerName := settings.String("ssl.letsencrypt.dns.provider", "")
		if _, err := acme.NewDNSProvider(providerName, dnsProviderCredentials(settings)); err != nil {
			log.Printf("ERROR: Let's Encrypt DNS provider validation failed for %s", providerName)
		}
	}
	minimumVersion := uint16(tls.VersionTLS12)
	if strings.EqualFold(strings.TrimSpace(settings.String("ssl.min_version", "TLS1.2")), "TLS1.3") {
		minimumVersion = tls.VersionTLS13
	}
	certificateName := strings.TrimSpace(settings.String("ssl.cert", ""))
	keyName := strings.TrimSpace(settings.String("ssl.key", ""))
	if certificateName == "" && keyName != "" {
		log.Printf("WARN: ssl.key is ignored because ssl.cert is empty")
	}
	if certificateName != "" {
		certificatePath, certificateErr := serverTLSPath(configDirectory, certificateName)
		keyPath := certificatePath
		if keyName != "" {
			keyPath, certificateErr = serverTLSPath(configDirectory, keyName)
		}
		if certificateErr == nil {
			pair, pairErr := tls.LoadX509KeyPair(certificatePath, keyPath)
			if pairErr == nil && validServerCertificate(&pair, host) {
				return serverTLSConfig(minimumVersion, pair, []*acme.Challenges{challengeStore}), nil
			}
		}
		log.Printf("WARN: configured ssl.cert and ssl.key could not be loaded for the resolved host; trying automatic certificate lookup")
	}
	paths := [][2]string{
		{"/etc/letsencrypt/live/domain/fullchain.pem", "/etc/letsencrypt/live/domain/privkey.pem"},
		{filepath.Join("/etc/letsencrypt/live", host, "fullchain.pem"), filepath.Join("/etc/letsencrypt/live", host, "privkey.pem")},
		{filepath.Join(configDirectory, "ssl", "letsencrypt", host, "fullchain.pem"), filepath.Join(configDirectory, "ssl", "letsencrypt", host, "privkey.pem")},
		{filepath.Join(configDirectory, "ssl", "local", host, "cert.pem"), filepath.Join(configDirectory, "ssl", "local", host, "key.pem")},
	}
	for _, candidate := range paths {
		pair, err := tls.LoadX509KeyPair(candidate[0], candidate[1])
		if err != nil {
			continue
		}
		if !validServerCertificate(&pair, host) {
			continue
		}
		return serverTLSConfig(minimumVersion, pair, []*acme.Challenges{challengeStore}), nil
	}
	if settings.Bool("ssl.letsencrypt.enabled", false) {
		challengeType := strings.ToLower(strings.TrimSpace(settings.String("ssl.letsencrypt.challenge", "http-01")))
		options := acme.ObtainOptions{
			ConfigDirectory: configDirectory,
			Email:           settings.String("ssl.letsencrypt.email", ""),
			Domains:         letsEncryptDomains(settings, host),
			UserAgent:       projectNameFromExecutable(os.Args[0]) + "/" + Version,
			Staging:         settings.Bool("ssl.letsencrypt.staging", false),
			Challenge:       challengeType,
		}
		switch challengeType {
		case "http-01":
			if !http01Available || challengeStore == nil {
				return nil, errors.New("HTTP-01 requires an active plain HTTP listener; use DNS-01 or enable a dual HTTP,HTTPS listener")
			}
			options.HTTPProvider = challengeStore.HTTP01()
		case "dns-01":
			options.DNSProvider = settings.String("ssl.letsencrypt.dns.provider", "")
			options.DNSCredentials = dnsProviderCredentials(settings)
		case "tls-alpn-01":
			if !tlsALPNAvailable || challengeStore == nil {
				return nil, errors.New("TLS-ALPN-01 requires an active HTTPS listener")
			}
			options.TLSALPNProvider = challengeStore.TLSALPN01()
		default:
			return nil, errors.New("unsupported Let's Encrypt challenge type")
		}
		requestContext, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		pair, issueErr := acme.Obtain(requestContext, options)
		if issueErr != nil {
			return nil, fmt.Errorf("HTTPS is enabled but no valid certificate for %s was found and Let's Encrypt issuance failed: %w", host, issueErr)
		}
		if challengeType == "dns-01" && databaseStore != nil {
			if err := databaseStore.SetSecret(context.Background(), "dns_validated_at", time.Now().UTC().Format(time.RFC3339)); err != nil {
				log.Printf("ERROR: record DNS certificate validation time: %v", err)
			}
		}
		return serverTLSConfig(minimumVersion, pair, []*acme.Challenges{challengeStore}), nil
	}
	return nil, fmt.Errorf("HTTPS is enabled but no valid certificate for %s was found", host)
}

func letsEncryptDomains(settings config.Values, defaultDomain string) []string {
	result := []string{defaultDomain}
	ssl, ok := settings["ssl"].(map[string]any)
	if !ok {
		return result
	}
	letsencrypt, ok := ssl["letsencrypt"].(map[string]any)
	if !ok {
		return result
	}
	domains, ok := letsencrypt["domains"].([]any)
	if !ok {
		return result
	}
	for _, raw := range domains {
		if domain, ok := raw.(string); ok {
			result = append(result, domain)
		}
	}
	return result
}

func serverTLSConfig(minimumVersion uint16, certificate tls.Certificate, challengeStores []*acme.Challenges) *tls.Config {
	result := &tls.Config{MinVersion: minimumVersion, Certificates: []tls.Certificate{certificate}}
	if len(challengeStores) == 0 || challengeStores[0] == nil {
		return result
	}
	result.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return challengeStores[0].TLSCertificate(hello, nil)
	}
	return result
}

func dnsProviderCredentials(settings config.Values) map[string]string {
	ssl, ok := settings["ssl"].(map[string]any)
	if !ok {
		return nil
	}
	letsencrypt, ok := ssl["letsencrypt"].(map[string]any)
	if !ok {
		return nil
	}
	dns, ok := letsencrypt["dns"].(map[string]any)
	if !ok {
		return nil
	}
	credentials, ok := dns["credentials"].(map[string]any)
	if !ok {
		return nil
	}
	result := make(map[string]string, len(credentials))
	for name, raw := range credentials {
		value, ok := raw.(string)
		if ok && name != "DNSUPDATE_TSIG_FILE" {
			result[name] = value
		}
	}
	return result
}

func dnsProviderSettings(settings config.Values) struct {
	Provider    string
	KeyFile     string
	Credentials map[string]string
} {
	return struct {
		Provider    string
		KeyFile     string
		Credentials map[string]string
	}{
		Provider:    settings.String("ssl.letsencrypt.dns.provider", ""),
		KeyFile:     settings.String("ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE", ""),
		Credentials: dnsProviderCredentials(settings),
	}
}

func syncDNSValidationState(ctx context.Context, store *database.Store, settings config.Values) error {
	encoded, err := json.Marshal(dnsProviderSettings(settings))
	if err != nil {
		return errors.New("cannot encode DNS provider settings")
	}
	digest := sha256.Sum256(encoded)
	fingerprint := hex.EncodeToString(digest[:])
	previous, exists, err := store.GetSecret(ctx, "dns_provider_fingerprint")
	if err != nil {
		return err
	}
	if exists && previous != fingerprint {
		if err := store.DeleteSecret(ctx, "dns_validated_at"); err != nil {
			return err
		}
	}
	if !exists || previous != fingerprint {
		return store.SetSecret(ctx, "dns_provider_fingerprint", fingerprint)
	}
	return nil
}

func serverTLSPath(configDirectory, name string) (string, error) {
	if filepath.IsAbs(name) {
		return filepath.Clean(name), nil
	}
	return config.SafeFilePath(filepath.Join(configDirectory, "ssl"), name)
}

func validServerCertificate(pair *tls.Certificate, host string) bool {
	if pair == nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf := pair.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return false
		}
	}
	if time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) || leaf.VerifyHostname(host) != nil {
		return false
	}
	pair.Leaf = leaf
	return true
}

func listenAddressFromEnvironment(fallback string) string {
	if value := os.Getenv("LISTEN"); value != "" {
		return value
	}
	return fallback
}

func configShadowedKeys(cfg config.ServerConfig) []string {
	shadowed := make(map[string]struct{})
	add := func(key string) { shadowed[key] = struct{}{} }
	validAddress := func(value string) bool {
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
			value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		}
		return net.ParseIP(value) != nil
	}
	if cfg.Visited["port"] {
		if _, _, err := config.ListenerPorts(cfg.HTTPPort); err == nil {
			add("server.port")
		}
	} else if value := os.Getenv("PORT"); value != "" {
		if _, _, err := config.ListenerPorts(value); err == nil {
			add("server.port")
		}
	}
	if cfg.Visited["address"] {
		if validAddress(cfg.HTTPAddress) {
			add("server.address")
		}
	} else if validAddress(os.Getenv("LISTEN")) {
		add("server.address")
	}
	if cfg.Visited["dict-address"] && validAddress(cfg.DICTAddress) {
		add("dictd.address")
	}
	if cfg.Visited["dict-port"] && validPort(cfg.DICTPort) {
		add("dictd.port")
	} else if _, ok := dictPortFromEnvironment(); ok {
		add("dictd.port")
	}
	if cfg.Visited["mode"] {
		if _, err := mode.Parse(cfg.Mode); err == nil {
			add("server.mode")
		}
	} else if value := strings.TrimSpace(os.Getenv("MODE")); value != "" {
		if _, err := mode.Parse(value); err == nil {
			add("server.mode")
		}
	}
	if cfg.Visited["daemon"] {
		add("server.daemonize")
	}
	if cfg.Visited["baseurl"] && config.ValidBaseURL(cfg.BaseURL) {
		add("server.base_path")
	}
	if cfg.Visited["color"] && terminal.ValidateColorMode(cfg.Color) {
		add("terminal.color")
	} else if value := strings.TrimSpace(os.Getenv("DICT_OUTPUT_COLOR")); value != "" && terminal.ValidateColorMode(value) {
		add("terminal.color")
	}
	if cfg.Visited["lang"] && supportedLanguage(cfg.Language) {
		add("i18n.default_language")
	}
	if value := strings.TrimSpace(os.Getenv("DICT_OUTPUT_EMOJI")); value != "" {
		if _, err := config.ParseBool(value, false); err == nil {
			add("terminal.emoji")
		}
	}
	if cfg.PathOptions.Data != "" || os.Getenv("DATA_DIR") != "" {
		add("data.dir")
	}
	if cfg.PathOptions.Cache != "" || os.Getenv("CACHE_DIR") != "" {
		add("cache.dir")
	}
	if cfg.PathOptions.Log != "" || os.Getenv("LOG_DIR") != "" {
		add("logging.dir")
	}
	if cfg.PathOptions.Backup != "" || os.Getenv("BACKUP_DIR") != "" {
		add("backup.dir")
	}
	keys := make([]string, 0, len(shadowed))
	for key := range shadowed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func httpPortFromEnvironment(fallback int) int {
	value := os.Getenv("PORT")
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || !validPort(parsed) {
		log.Printf("WARN: invalid PORT value; using the configured port")
		return fallback
	}
	return parsed
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func dictListenerDefaults(settings config.Values, address string, port int, addressSet, portSet bool) (string, int) {
	if !addressSet {
		address = settings.String("dictd.address", "[::]")
	}
	if !portSet {
		if environmentPort, ok := dictPortFromEnvironment(); ok {
			port = environmentPort
		} else {
			port = settings.Int("dictd.port", 2628)
		}
	}
	return address, port
}

func dictPortFromEnvironment() (int, bool) {
	value := strings.TrimSpace(os.Getenv("DICT_PORT"))
	if value == "" {
		return 0, false
	}
	port, err := strconv.Atoi(value)
	return port, err == nil && validPort(port)
}

func checkStatus(httpPort, dictPort int, stdout io.Writer, languages ...string) error {
	return checkStatusWithTLS(httpPort, dictPort, false, stdout, languages...)
}

func checkStatusWithTLS(httpPort, _ int, useTLS bool, stdout io.Writer, languages ...string) error {
	return checkStatusWithStore(httpPort, 0, useTLS, stdout, nil, languages...)
}

func checkStatusWithStore(httpPort, _ int, useTLS bool, stdout io.Writer, store *database.Store, languages ...string) error {
	return checkStatusWithDetails(httpPort, 0, useTLS, stdout, store, nil, languages...)
}

func checkStatusWithDetails(httpPort, _ int, useTLS bool, stdout io.Writer, store *database.Store, serviceStatus *svcmgr.ServiceStatus, languages ...string) error {
	return checkStatusWithDisplay(httpPort, 0, useTLS, stdout, store, serviceStatus, statusDisplayFor(stdout, "auto", nil, nil), languages...)
}

func checkStatusWithDisplay(httpPort, _ int, useTLS bool, stdout io.Writer, store *database.Store, serviceStatus *svcmgr.ServiceStatus, display statusDisplaySettings, languages ...string) error {
	language := serverStatusLanguage(languages)
	baseURL := "/"
	dataDirectory := ""
	if len(languages) > 1 {
		baseURL = languages[1]
	}
	if len(languages) > 2 {
		dataDirectory = languages[2]
	}
	scheme := "http"
	client := http.Client{Timeout: 3 * time.Second}
	if useTLS {
		scheme = "https"
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	}
	request, err := http.NewRequest(http.MethodGet, (&url.URL{Scheme: scheme, Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)), Path: serverStatusHealthPath(baseURL)}).String(), nil)
	if err != nil {
		return serverStatusError(language, "request_failed")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", language)
	request.Header.Set("User-Agent", filepath.Base(os.Args[0])+"/status")
	response, err := client.Do(request)
	if err != nil {
		return serverStatusError(language, "http_unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if readErr != nil {
		return serverStatusError(language, "response_read")
	}
	if closeErr != nil {
		return serverStatusError(language, "response_close")
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		return serverStatusError(language, "unexpected_status", "{status}", response.Status)
	}
	var healthReport map[string]json.RawMessage
	if err := json.Unmarshal(body, &healthReport); err != nil {
		return serverStatusError(language, "invalid_report")
	}
	var healthStatus string
	if err := json.Unmarshal(healthReport["status"], &healthStatus); err != nil || healthStatus == "" {
		return serverStatusError(language, "invalid_report")
	}
	if dataDirectory != "" {
		var features map[string]json.RawMessage
		if json.Unmarshal(healthReport["features"], &features) == nil {
			var i2pFeature map[string]json.RawMessage
			if json.Unmarshal(features["i2p"], &i2pFeature) == nil {
				var running bool
				_ = json.Unmarshal(i2pFeature["running"], &running)
				if running && statusReportString(i2pFeature, "hostname") == "" {
					if address, readErr := os.ReadFile(filepath.Join(dataDirectory, "i2p", "site", "hostname")); readErr == nil {
						value := strings.TrimSpace(string(address))
						if i2pAddressPattern.MatchString(value) {
							i2pFeature["hostname"], _ = json.Marshal(value)
							features["i2p"], _ = json.Marshal(i2pFeature)
							healthReport["features"], _ = json.Marshal(features)
						}
					}
				}
			}
		}
	}
	var updateResult *database.UpdateCheckResult
	if store != nil {
		updateResult, err = store.LoadUpdateCheckResult(context.Background())
		if err != nil {
			updateResult = nil
		}
	}
	if healthStatus != "healthy" && healthStatus != "restart_required" {
		return writeStatusReportWithDisplay(stdout, healthReport, serverStatusError(language, "health_state", "{status}", healthStatus), updateResult, serviceStatus, Version, time.Now(), display, language)
	}
	return writeStatusReportWithDisplay(stdout, healthReport, nil, updateResult, serviceStatus, Version, time.Now(), display, language)
}

func serverStatusHealthPath(baseURL string) string {
	baseURL = strings.Trim(baseURL, "/")
	if baseURL == "" {
		return "/api/v1/server/healthz"
	}
	return "/" + baseURL + "/api/v1/server/healthz"
}

type statusDisplaySettings struct {
	color bool
	emoji bool
}

func statusDisplayFor(stdout io.Writer, colorMode string, configuredColor, configuredEmoji *bool) statusDisplaySettings {
	return statusDisplaySettings{
		color: terminal.ColorEnabled(colorMode, stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), configuredColor),
		emoji: terminal.EmojiEnabled(stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), configuredEmoji),
	}
}

func decorateStatusValue(value, state string, display statusDisplaySettings) string {
	role := statusSemanticRole(state)
	if role == "" {
		return value
	}
	marker := ""
	color := theme.TerminalPaletteDark.Success
	switch role {
	case "success":
		if display.emoji {
			marker = "✅ "
		}
		color = theme.TerminalPaletteDark.Success
	case "warning":
		if display.emoji {
			marker = "⚠️ "
		}
		color = theme.TerminalPaletteDark.Warning
	case "error":
		if display.emoji {
			marker = "❌ "
		}
		color = theme.TerminalPaletteDark.Error
	}
	if !display.color {
		return marker + value
	}
	return "\x1b[38;5;" + color + "m" + marker + value + "\x1b[0m"
}

func statusSemanticRole(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "healthy", "current", "running", "active", "enabled", "ok", "success":
		return "success"
	case "degraded", "starting", "available", "unknown", "pending", "warning", "unavailable", "restart_required":
		return "warning"
	case "unhealthy", "failed", "failure", "error", "critical", "stopped":
		return "error"
	default:
		return ""
	}
}

func writePIDStatus(stdout io.Writer, pidPath, binaryName, language string) error {
	return writePIDStatusWithDisplay(stdout, pidPath, binaryName, language, statusDisplayFor(stdout, "auto", nil, nil))
}

func writePIDStatusWithDisplay(stdout io.Writer, pidPath, binaryName, language string, display statusDisplaySettings) error {
	running, processID, err := pid.Check(pidPath)
	if err != nil {
		return serverStatusError(language, "pid_check")
	}
	message := i18n.Text(language, "cli.server.status.pid_not_running")
	if running {
		message = i18n.Text(language, "cli.server.status.pid_running")
		message = strings.ReplaceAll(message, "{name}", binaryName)
		message = strings.ReplaceAll(message, "{pid}", strconv.Itoa(processID))
	} else {
		message = strings.ReplaceAll(message, "{name}", binaryName)
	}
	state := "stopped"
	if running {
		state = "running"
	}
	message = decorateStatusValue(message, state, display)
	if _, err := fmt.Fprintln(stdout, message); err != nil {
		return serverStatusError(language, "report_write")
	}
	return nil
}

func writeStatusReport(stdout io.Writer, healthReport map[string]json.RawMessage, statusErr error, languages ...string) error {
	return writeStatusReportWithUpdate(stdout, healthReport, statusErr, nil, Version, time.Now(), languages...)
}

func writeStatusReportWithUpdate(stdout io.Writer, healthReport map[string]json.RawMessage, statusErr error, updateResult *database.UpdateCheckResult, currentVersion string, now time.Time, languages ...string) error {
	return writeStatusReportWithDetails(stdout, healthReport, statusErr, updateResult, nil, currentVersion, now, languages...)
}

func writeStatusReportWithDetails(stdout io.Writer, healthReport map[string]json.RawMessage, statusErr error, updateResult *database.UpdateCheckResult, serviceStatus *svcmgr.ServiceStatus, currentVersion string, now time.Time, languages ...string) error {
	return writeStatusReportWithDisplay(stdout, healthReport, statusErr, updateResult, serviceStatus, currentVersion, now, statusDisplayFor(stdout, "auto", nil, nil), languages...)
}

func writeStatusReportWithDisplay(stdout io.Writer, healthReport map[string]json.RawMessage, statusErr error, updateResult *database.UpdateCheckResult, serviceStatus *svcmgr.ServiceStatus, currentVersion string, now time.Time, display statusDisplaySettings, languages ...string) error {
	language := serverStatusLanguage(languages)
	var project struct {
		Name        string `json:"name"`
		Tagline     string `json:"tagline"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(healthReport["project"], &project)
	var build struct {
		Commit string `json:"commit"`
		Date   string `json:"date"`
	}
	_ = json.Unmarshal(healthReport["build"], &build)
	var features map[string]json.RawMessage
	_ = json.Unmarshal(healthReport["features"], &features)
	var checks map[string]json.RawMessage
	_ = json.Unmarshal(healthReport["checks"], &checks)
	var stats map[string]json.RawMessage
	_ = json.Unmarshal(healthReport["stats"], &stats)

	var report strings.Builder
	if project.Name != "" {
		_, _ = fmt.Fprintf(&report, "%s", project.Name)
		if project.Tagline != "" {
			_, _ = fmt.Fprintf(&report, " — %s", project.Tagline)
		}
		_, _ = fmt.Fprintln(&report)
		if project.Description != "" {
			_, _ = fmt.Fprintln(&report, project.Description)
		}
		_, _ = fmt.Fprintln(&report)
	}
	status := statusReportString(healthReport, "status")
	statusText := statusReportLabel(language, "health.status.", status)
	_, _ = fmt.Fprintf(&report, "%s: %s\n", i18n.Text(language, "health.status"), decorateStatusValue(statusText, status, display))
	for _, field := range []struct{ key, label string }{
		{"version", "health.version"},
		{"go_version", "health.go_version"},
		{"uptime", "health.uptime"},
		{"mode", "health.mode"},
		{"db_type", "health.db_type"},
		{"db_locality", "health.db_locality"},
		{"timestamp", "health.checked"},
	} {
		if value := statusReportString(healthReport, field.key); value != "" {
			if field.key == "mode" {
				value = statusReportLabel(language, "health.mode.", value)
			}
			_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, field.label), value)
		}
	}
	if build.Commit != "" || build.Date != "" {
		_, _ = fmt.Fprintf(&report, "%-22s %s", i18n.Text(language, "health.build_commit"), build.Commit)
		if build.Date != "" {
			buildDate := build.Date
			if parsed, err := time.Parse(time.RFC3339, build.Date); err == nil {
				buildDate = i18n.FormatTimeInZone(parsed, language, cliTimeLocation())
			}
			_, _ = fmt.Fprintf(&report, " (%s)", buildDate)
		}
		_, _ = fmt.Fprintln(&report)
	}
	var degradedReasons []string
	_ = json.Unmarshal(healthReport["degraded_reasons"], &degradedReasons)
	for _, reason := range degradedReasons {
		_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.reason"), decorateStatusValue(statusReportLabel(language, "health.degraded_reasons.", reason), "warning", display))
	}
	updateStatus := "unknown"
	updateChecked := ""
	if updateResult != nil {
		updateChecked = i18n.FormatTimeInZone(time.Unix(updateResult.CheckedAt, 0), language, cliTimeLocation())
		age := now.Sub(time.Unix(updateResult.CheckedAt, 0))
		if age >= 0 && age <= 48*time.Hour && updateResult.CurrentVersion == currentVersion {
			updateStatus = "current"
			if updateResult.Available {
				updateStatus = "available"
			}
		}
	}
	_, _ = fmt.Fprintf(&report, "%-22s %s", i18n.Text(language, "cli.server.status.update"), decorateStatusValue(statusReportLabel(language, "cli.server.status.update_", updateStatus), updateStatus, display))
	if updateChecked != "" {
		_, _ = fmt.Fprintf(&report, " (%s: %s)", i18n.Text(language, "cli.server.status.update_checked"), updateChecked)
	}
	_, _ = fmt.Fprintln(&report)
	if updateResult != nil && updateResult.TaskStatus == "failed" {
		_, _ = fmt.Fprintln(&report, i18n.Text(language, "cli.server.status.update_task_failed"))
	}
	if serviceStatus != nil {
		state := serviceStatus.State
		if state == "" {
			state = "unknown"
		}
		_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "cli.server.status.service"), decorateStatusValue(state, state, display))
		if serviceStatus.FailureClass != "" {
			_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "cli.server.status.service_failure_class"), decorateStatusValue(serviceStatus.FailureClass, "error", display))
		}
	}
	var maintenance map[string]json.RawMessage
	_ = json.Unmarshal(healthReport["maintenance"], &maintenance)
	if len(maintenance) > 0 {
		_, _ = fmt.Fprintf(&report, "\n%s\n", i18n.Text(language, "health.maintenance.title"))
		for _, field := range []struct{ key, label string }{{"message", "health.maintenance.message"}, {"reason", "health.maintenance.reason"}, {"since", "health.maintenance.since"}} {
			if value := statusReportString(maintenance, field.key); value != "" {
				if field.key == "message" {
					_, _ = fmt.Fprintf(&report, "%s\n", value)
					continue
				}
				if field.key == "reason" {
					value = statusReportLabel(language, "health.degraded_reasons.", value)
				}
				_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, field.label), value)
			}
		}
		var recovery map[string]json.RawMessage
		_ = json.Unmarshal(maintenance["self_healing"], &recovery)
		if len(recovery) > 0 {
			recoveryLabel := i18n.Text(language, "health.maintenance.retrying")
			if statusReportString(recovery, "exhausted") == "true" {
				recoveryLabel = i18n.Text(language, "health.maintenance.exhausted")
			}
			_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.maintenance.recovery"), recoveryLabel)
			if attempts := statusReportString(recovery, "attempts"); attempts != "" {
				_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.maintenance.attempts"), attempts)
			}
			if nextAttempt := statusReportString(recovery, "next_attempt"); nextAttempt != "" && nextAttempt != "null" {
				_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.maintenance.next_attempt"), nextAttempt)
			}
		}
	}
	if pending := statusReportString(healthReport, "pending_restart"); pending == "true" {
		_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.restart.title"), i18n.Text(language, "health.restart.settings"))
		var reasons []string
		_ = json.Unmarshal(healthReport["restart_reason"], &reasons)
		for _, reason := range reasons {
			_, _ = fmt.Fprintf(&report, "%-22s %s\n", i18n.Text(language, "health.restart.settings"), statusReportLabel(language, "health.restart.reason.", reason))
		}
	}
	writeStatusReportSection(&report, i18n.Text(language, "health.section.features"), features, language, "feature", display)
	writeStatusReportSection(&report, i18n.Text(language, "health.section.checks"), checks, language, "check_status", display)
	writeStatusReportSection(&report, i18n.Text(language, "health.section.stats"), stats, language, "stat", display)

	if _, err := io.WriteString(stdout, report.String()); err != nil {
		return serverStatusError(serverStatusLanguage(languages), "report_write")
	}
	return statusErr
}

func writeStatusReportSection(report *strings.Builder, heading string, values map[string]json.RawMessage, language, category string, display statusDisplaySettings) {
	if len(values) == 0 {
		return
	}
	_, _ = fmt.Fprintf(report, "\n%s\n", heading)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if category == "feature" && key == "i2p" {
			var overlay map[string]json.RawMessage
			if json.Unmarshal(values[key], &overlay) == nil {
				state := statusReportString(overlay, "state")
				if state == "" {
					state = statusReportString(overlay, "status")
				}
				provider := statusReportString(overlay, "provider")
				semanticState := state
				if state == "running" && provider != "" && provider != "none" {
					state += " (" + provider + ")"
				}
				_, _ = fmt.Fprintf(report, "%-22s %s\n", i18n.Text(language, "health.i2p.eepsite"), decorateStatusValue(state, semanticState, display))
				if statusReportString(overlay, "state") == "running" {
					if address := statusReportString(overlay, "hostname"); i2pAddressPattern.MatchString(address) {
						_, _ = fmt.Fprintf(report, "%-22s %s\n", i18n.Text(language, "health.i2p.address"), address)
					}
				}
				continue
			}
		}
		var value string
		if err := json.Unmarshal(values[key], &value); err != nil {
			var object map[string]json.RawMessage
			if json.Unmarshal(values[key], &object) == nil {
				value = statusReportString(object, "status")
				if hostname := statusReportString(object, "hostname"); hostname != "" {
					value += " — " + hostname
				}
			} else {
				value = statusReportString(values, key)
			}
		}
		semanticStatus := value
		labelPrefix := "health." + category + "."
		if category == "feature" {
			labelPrefix = "health."
			value = statusReportLabel(language, "health.feature.status.", value)
		}
		label := statusReportLabel(language, labelPrefix, key)
		if category == "stat" {
			label = statusReportLabel(language, "health.", key)
		}
		if category == "check_status" {
			label = statusReportLabel(language, "health.check.", key)
			value = statusReportLabel(language, "health.check_status.", value)
		}
		if value != "" {
			if category != "stat" {
				value = decorateStatusValue(value, semanticStatus, display)
			}
			_, _ = fmt.Fprintf(report, "  %-24s %s\n", label, value)
		}
	}
}

func statusReportString(values map[string]json.RawMessage, key string) string {
	var value string
	if err := json.Unmarshal(values[key], &value); err == nil {
		return value
	}
	var number json.Number
	if err := json.Unmarshal(values[key], &number); err == nil {
		return number.String()
	}
	var boolean bool
	if err := json.Unmarshal(values[key], &boolean); err == nil {
		return strconv.FormatBool(boolean)
	}
	raw := strings.TrimSpace(string(values[key]))
	if raw != "" && raw != "null" && raw[0] != '{' && raw[0] != '[' {
		return raw
	}
	return ""
}

func statusReportLabel(language, prefix, key string) string {
	if key == "" {
		return ""
	}
	label := i18n.Text(language, prefix+key)
	if label == "" || label == prefix+key {
		return key
	}
	return label
}

func serverStatusLanguage(languages []string) string {
	if len(languages) > 0 && supportedLanguage(languages[0]) {
		return languages[0]
	}
	return "en"
}

func serverCLIStatusLanguage(configured, source, requested string) string {
	if requested != "" && !supportedLanguage(requested) {
		return "en"
	}
	language, _ := resolveOutputLanguage(configured, source, requested)
	return language
}

func serverStatusError(language, key string, replacements ...string) error {
	message := i18n.Text(language, "cli.server.status."+key)
	for index := 0; index+1 < len(replacements); index += 2 {
		message = strings.ReplaceAll(message, replacements[index], replacements[index+1])
	}
	return errors.New(message)
}
