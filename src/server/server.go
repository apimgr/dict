// Package server serves the read-only web interface and JSON API.
package server

import (
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/blocklist"
	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/geoip"
	"github.com/apimgr/dict/src/i2p"
	"github.com/apimgr/dict/src/notify"
	"github.com/apimgr/dict/src/securitylog"
	servermetrics "github.com/apimgr/dict/src/server/metrics"
	"github.com/apimgr/dict/src/tor"
)

const apiVersion = "v1"

var seoMetaNamePattern = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
var seoVerificationMetaPattern = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)

// Server exposes the same catalog through HTML, JSON, and source archive routes.
type Server struct {
	Catalog                       *dictionary.Catalog
	DICT                          dictd.Catalog
	DebugEnabled                  bool
	Language                      string
	TimeZone                      *time.Location
	AssetStamp                    string
	Version                       string
	AppName                       string
	AppDescription                string
	BuildCommit                   string
	BuildEpoch                    string
	Mode                          string
	DBType                        string
	DBLocality                    string
	HealthzRootEnabled            bool
	PublicDomains                 []string
	Pages                         PageSettings
	csrfTokenSecretMu             sync.RWMutex
	csrfTokenSecret               []byte
	LLMS                          LLMSSettings
	metricsMu                     sync.RWMutex
	metricsSettings               MetricsSettings
	metricsService                *servermetrics.Service
	healthDegradedReasons         []string
	restartReasons                []string
	maintenance                   *healthMaintenance
	databaseHealthMu              sync.RWMutex
	databaseHealthProbe           func(context.Context) error
	databaseMirrorStatusProbe     func(context.Context) (database.MirrorStatus, error)
	databaseFallback              bool
	databaseStats                 func() database.PoolStats
	schedulerStatus               func(context.Context) ([]database.SchedulerTask, error)
	schedulerHealthProbe          func() bool
	globalIP                      string
	torHealth                     healthOverlay
	torAddress                    string
	torConfig                     tor.Config
	torService                    *tor.Service
	torRuntime                    *tor.Runtime
	i2pHealth                     healthOverlay
	i2pAddress                    string
	i2pExpose                     bool
	i2pRuntime                    *i2p.Runtime
	databaseHealthStatus          string
	diskHealthStatus              string
	cacheProbe                    func(context.Context) error
	cacheHealthEnabled            bool
	cacheHealthStatus             string
	responseCacheMu               sync.RWMutex
	responseCache                 cache.Backend
	responseCachePrefix           string
	responseCacheGeneration       atomic.Uint64
	responseCacheHits             atomic.Uint64
	responseCacheMisses           atomic.Uint64
	responseCacheWrites           atomic.Uint64
	responseCacheErrors           atomic.Uint64
	cacheStatsRefresh             atomic.Int64
	cacheEvictionsObserved        atomic.Bool
	cacheEvictionsPrevious        atomic.Int64
	statsMu                       sync.Mutex
	requestsTotal                 uint64
	requestBuckets                [24]requestBucket
	healthStatsLoaded             bool
	activeConnections             uint64
	activeRequestCount            atomic.Int64
	transferMu                    sync.Mutex
	activeTransfers               map[string]int
	shuttingDown                  atomic.Bool
	rateMu                        sync.RWMutex
	rateSettings                  RateLimitSettings
	rateLimiter                   rateLimiter
	abuseMu                       sync.RWMutex
	geoIPMu                       sync.RWMutex
	geoIPManager                  *geoip.Manager
	geoIPPolicy                   GeoIPPolicySettings
	abuseWindows                  map[string]abuseWindow
	abuseLRU                      *list.List
	abusePruneAt                  time.Time
	abuseAlerts                   map[string]time.Time
	ipBlockStore                  *database.Store
	blocklistManager              *blocklist.Manager
	blocklistEnabled              bool
	blocklistAction               string
	blocklistRejectMessage        string
	blocklistLogBlocked           bool
	temporaryIPBlocks             map[string]database.IPBlock
	permanentIPBlocks             []SecurityIPEntry
	allowlistPrefixes             []netip.Prefix
	abuseNotify                   func(context.Context, string, map[string]string) error
	feedTimeOnce                  sync.Once
	feedUpdatedAt                 time.Time
	languageMu                    sync.RWMutex
	language                      string
	pagesMu                       sync.RWMutex
	llmsMu                        sync.RWMutex
	corsMu                        sync.RWMutex
	corsSettings                  CORSSettings
	originMu                      sync.Mutex
	originSamples                 map[string][]time.Time
	learnedHosts                  map[string]struct{}
	hostOrigins                   map[string]map[string]struct{}
	learnedOrigins                map[string]struct{}
	routesMu                      sync.RWMutex
	routes                        *RouteRegistry
	robotsMu                      sync.RWMutex
	robotsSettings                RobotsSettings
	debugConfigMu                 sync.RWMutex
	debugConfig                   map[string]any
	accentWarn                    sync.Once
	submissionGuardMu             sync.Mutex
	submissionGuard               *submissionGuard
	contactSpamMu                 sync.Mutex
	contactSpam                   contactSpamState
	contactMailMu                 sync.RWMutex
	contactMailSender             ContactMailSender
	contactDeliveryMu             sync.Mutex
	operatorTokenMu               sync.RWMutex
	operatorToken                 string
	operatorTokenValid            bool
	ownerTokenStore               *database.Store
	securityReportStore           *database.Store
	auditLogger                   *auditlog.Logger
	securityLogger                *securitylog.Logger
	remoteAccessMu                sync.RWMutex
	remoteAccessWriter            io.Writer
	accessLoggerMu                sync.RWMutex
	accessLogger                  *AccessLogger
	logRotationMu                 sync.RWMutex
	mainLogRotator                func(time.Time) error
	protocolLogRotator            func(time.Time) error
	securityPGPPublicKeyPath      string
	ownerTokenKey                 []byte
	ownerTokenMaxLinked           int
	ownerTokenCookieMaxAge        int
	ownerTokenCookieKey           []byte
	ownerTokenCookiePreviousKey   []byte
	ownerTokenCookiePreviousUntil time.Time
	reportMu                      sync.Mutex
	reportBuckets                 map[string]*reportBucket
	reportKeyOnce                 sync.Once
	reportKey                     [32]byte
	cliBinaryMu                   sync.RWMutex
	cliBinaryDir                  string
	cliBinaryRequireAuth          bool
	cliMinVersion                 string
	cliWarningMu                  sync.Mutex
	cliWarnings                   map[string]string
	cliScanMu                     sync.Mutex
	cliScanSignature              string
	cliScanVersions               map[string]map[string]string
	cliScanFiles                  map[string]cliBinary
	cliScanMinimumVersion         string
	brandingWarned                sync.Map
}

// SetBlocklistManager applies blocklist enforcement and its operator response.
func (s *Server) SetBlocklistManager(manager *blocklist.Manager, enabled bool, action, rejectMessage string, logBlocked bool) {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "drop" {
		action = "reject"
	}
	s.abuseMu.Lock()
	s.blocklistManager = manager
	s.blocklistEnabled = enabled
	s.blocklistAction = action
	s.blocklistRejectMessage = strings.TrimSpace(rejectMessage)
	s.blocklistLogBlocked = logBlocked
	s.abuseMu.Unlock()
}

func (s *Server) SetGlobalIP(address string) {
	s.databaseHealthMu.Lock()
	s.globalIP = strings.TrimSpace(address)
	s.databaseHealthMu.Unlock()
}

func (s *Server) GlobalIP() string {
	s.databaseHealthMu.RLock()
	defer s.databaseHealthMu.RUnlock()
	return s.globalIP
}

// MetricsSettings contains credentials and visibility controls for internal metrics routes.
type MetricsSettings struct {
	Enabled              bool
	RootEnabled          bool
	AllowUnauthenticated bool
	PrometheusToken      string
	GrafanaToken         string
	LokiToken            string
	LokiEnabled          bool
	IncludeRuntime       bool
	IncludeSystem        bool
	DataDir              string
	DurationBuckets      []float64
	SizeBuckets          []float64
}

// SetMetricsSettings applies the runtime metrics access settings.
func (s *Server) SetMetricsSettings(settings MetricsSettings) {
	s.metricsMu.Lock()
	s.metricsSettings = settings
	if s.metricsService == nil {
		buildDate := s.BuildEpoch
		if epoch, err := strconv.ParseInt(buildDate, 10, 64); err == nil && epoch > 0 {
			buildDate = time.Unix(epoch, 0).UTC().Format("2006-01-02")
		}
		s.metricsService = servermetrics.New(servermetrics.Settings{
			Version: s.Version, Commit: s.BuildCommit, BuildDate: buildDate,
			IncludeRuntime: settings.IncludeRuntime, IncludeSystem: settings.IncludeSystem,
			DataDir: settings.DataDir, DurationBuckets: settings.DurationBuckets,
			SizeBuckets: settings.SizeBuckets, LokiEnabled: settings.LokiEnabled,
		})
	} else {
		s.metricsService.ConfigureLokiEnabled(settings.LokiEnabled)
		s.metricsService.ConfigureRuntime(settings.IncludeRuntime)
		s.metricsService.ConfigureSystem(settings.IncludeSystem, settings.DataDir)
		s.metricsService.ConfigureBuckets(settings.DurationBuckets, settings.SizeBuckets)
	}
	s.metricsMu.Unlock()
	s.configureDatabaseMetrics()
	s.refreshOwnerTokenMetrics()
}

// UpdateLokiDelivery records asynchronous Loki delivery state for the status endpoint.
func (s *Server) UpdateLokiDelivery(state string, depth int, success *time.Time, failure *string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.SetLokiDeliveryStatus(state, depth, success, failure)
	}
}

// RecordRemoteLogDropped increments the remote sink queue overflow metric.
func (s *Server) RecordRemoteLogDropped(sink string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.RecordRemoteLogDropped(sink)
	}
}

func (s *Server) configureDatabaseMetrics() {
	s.operatorTokenMu.RLock()
	ownerStore, reportStore := s.ownerTokenStore, s.securityReportStore
	s.operatorTokenMu.RUnlock()
	_, service := s.metricsSnapshot()
	var observer database.WriteMetricsObserver
	if service != nil {
		observer = service
	}
	if ownerStore != nil {
		ownerStore.SetWriteMetricsObserver(observer)
	}
	if reportStore != nil && reportStore != ownerStore {
		reportStore.SetWriteMetricsObserver(observer)
	}
}

func (s *Server) SchedulerTaskStarted(task string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.SchedulerTaskStarted(task)
	}
}

func (s *Server) SchedulerTaskFinished(task, status string, elapsed time.Duration, finished time.Time) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.SchedulerTaskFinished(task, status, elapsed, finished)
	}
}

func (s *Server) metricsSnapshot() (MetricsSettings, *servermetrics.Service) {
	s.metricsMu.RLock()
	settings, service := s.metricsSettings, s.metricsService
	s.metricsMu.RUnlock()
	return settings, service
}

// SetAuditLogger installs the authoritative audit writer before requests are served.
func (s *Server) SetAuditLogger(logger *auditlog.Logger) {
	s.auditLogger = logger
}

func (s *Server) SetSecurityLogger(logger *securitylog.Logger) {
	s.securityLogger = logger
}

// SetRemoteAccessWriter attaches a nonblocking writer for privacy-safe access events.
func (s *Server) SetRemoteAccessWriter(writer io.Writer) {
	s.remoteAccessMu.Lock()
	s.remoteAccessWriter = writer
	s.remoteAccessMu.Unlock()
}

func (s *Server) remoteAccessWriterSnapshot() io.Writer {
	s.remoteAccessMu.RLock()
	defer s.remoteAccessMu.RUnlock()
	return s.remoteAccessWriter
}

// SetAccessLogger installs the local HTTP access and error log writers.
func (s *Server) SetAccessLogger(logger *AccessLogger) {
	s.accessLoggerMu.Lock()
	s.accessLogger = logger
	s.accessLoggerMu.Unlock()
}

// SetMainLogRotator installs rotation for the process-wide application log.
func (s *Server) SetMainLogRotator(rotator func(time.Time) error) {
	if s == nil {
		return
	}
	s.logRotationMu.Lock()
	s.mainLogRotator = rotator
	s.logRotationMu.Unlock()
}

// SetProtocolLogRotator installs rotation for non-HTTP protocol logs.
func (s *Server) SetProtocolLogRotator(rotator func(time.Time) error) {
	if s == nil {
		return
	}
	s.logRotationMu.Lock()
	s.protocolLogRotator = rotator
	s.logRotationMu.Unlock()
}

// RotateLogs applies configured rotation and retention to all active disk logs.
func (s *Server) RotateLogs(now time.Time) error {
	if s == nil {
		return nil
	}
	var rotateErrors []error
	if s.auditLogger != nil {
		if err := s.auditLogger.RotateIfNeeded(now); err != nil {
			rotateErrors = append(rotateErrors, err)
		}
	}
	if s.securityLogger != nil {
		if err := s.securityLogger.RotateIfNeeded(now); err != nil {
			rotateErrors = append(rotateErrors, err)
		}
	}
	if logger := s.accessLoggerSnapshot(); logger != nil {
		if err := logger.RotateIfNeeded(now); err != nil {
			rotateErrors = append(rotateErrors, err)
		}
	}
	s.logRotationMu.RLock()
	mainLogRotator, protocolLogRotator := s.mainLogRotator, s.protocolLogRotator
	s.logRotationMu.RUnlock()
	for _, rotator := range []func(time.Time) error{mainLogRotator, protocolLogRotator} {
		if rotator != nil {
			if err := rotator(now); err != nil {
				rotateErrors = append(rotateErrors, err)
			}
		}
	}
	return errors.Join(rotateErrors...)
}

func (s *Server) accessLoggerSnapshot() *AccessLogger {
	s.accessLoggerMu.RLock()
	defer s.accessLoggerMu.RUnlock()
	return s.accessLogger
}

func (s *Server) recordAccessLogEvent(request *http.Request, status int, size int64, duration time.Duration) {
	if request == nil || isHealthRequest(request.URL.Path) && status >= http.StatusOK && status < http.StatusMultipleChoices {
		return
	}
	logger := s.accessLoggerSnapshot()
	if logger == nil {
		return
	}
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	if err := logger.write(request, status, size, duration, requestID, requestClientIP(request, s.currentCORSSettings()), s.resolveRequestURL(request).fqdn); err != nil {
		log.Printf("ERROR: HTTP request log write failed")
	}
}

// SetSecurityPGPPublicKeyPath configures the public key used for report encryption.
func (s *Server) SetSecurityPGPPublicKeyPath(path string) {
	s.securityPGPPublicKeyPath = path
}

type requestBucket struct {
	hour  int64
	count uint64
}

type internalRequestContextKey struct{}

type requestIDContextKey struct{}

// SetOperatorToken updates the credential used by operator protected routes.
func (s *Server) SetOperatorToken(token string, valid bool) {
	s.operatorTokenMu.Lock()
	s.operatorToken = token
	s.operatorTokenValid = valid
	s.operatorTokenMu.Unlock()
}

// SetOwnerTokenStore configures persistence for owner-token API operations.
func (s *Server) SetOwnerTokenStore(store *database.Store, encryptionKey []byte, maxLinked int) {
	s.operatorTokenMu.Lock()
	s.ownerTokenStore = store
	s.ownerTokenKey = append([]byte(nil), encryptionKey...)
	if maxLinked < 1 {
		maxLinked = 25
	}
	s.ownerTokenMaxLinked = maxLinked
	if s.ownerTokenCookieMaxAge < 1 {
		s.ownerTokenCookieMaxAge = 365 * 24 * 60 * 60
	}
	s.operatorTokenMu.Unlock()
	s.setDatabaseMirrorStatusProbe(store)
	s.configureDatabaseMetrics()
	s.refreshOwnerTokenMetrics()
}

func (s *Server) refreshOwnerTokenMetrics() {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	_, service := s.metricsSnapshot()
	if service == nil || store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	counts, err := store.ActiveOwnerTokenCounts(ctx)
	cancel()
	if err == nil {
		service.SetActiveOwnerTokens(counts.Primary, counts.Linked)
	}
}

func (s *Server) recordAuthAttempt(method, status string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.AuthAttempt(method, status)
	}
}

func (s *Server) lookupOwnerTokenForAuth(ctx context.Context, store *database.Store, credential string) (database.OwnerToken, error) {
	token, err := store.LookupOwnerToken(ctx, credential)
	if credential != "" {
		status := "success"
		if err != nil {
			status = "failed"
		}
		s.recordAuthAttempt("owner_token", status)
	}
	return token, err
}

func (s *Server) validateOwnerTokenForAuth(ctx context.Context, store *database.Store, credential string) (database.OwnerToken, error) {
	token, err := store.ValidateOwnerToken(ctx, credential)
	if credential != "" {
		status := "success"
		if err != nil {
			status = "failed"
		}
		s.recordAuthAttempt("owner_token", status)
	}
	return token, err
}

func (s *Server) SetSecurityReportStore(store *database.Store) {
	s.operatorTokenMu.Lock()
	s.securityReportStore = store
	s.operatorTokenMu.Unlock()
	s.setDatabaseMirrorStatusProbe(store)
	s.configureDatabaseMetrics()
}

func (s *Server) setDatabaseMirrorStatusProbe(store *database.Store) {
	s.databaseHealthMu.Lock()
	if store == nil {
		s.databaseMirrorStatusProbe = nil
		s.databaseFallback = false
	} else {
		s.databaseMirrorStatusProbe = store.MirrorStatus
	}
	s.databaseHealthMu.Unlock()
}

func (s *Server) securityReportStoreSnapshot() *database.Store {
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	return s.securityReportStore
}

// SetOwnerTokenCookieMaxAge updates the sliding owner-cookie lifetime.
func (s *Server) SetOwnerTokenCookieMaxAge(value string) {
	seconds, ok := ownerCookieMaxAgeSeconds(value)
	if !ok {
		seconds = 365 * 24 * 60 * 60
	}
	s.operatorTokenMu.Lock()
	s.ownerTokenCookieMaxAge = seconds
	s.operatorTokenMu.Unlock()
}

// SetOwnerTokenCookieSigningKey configures signed one-use token-view cookies.
func (s *Server) SetOwnerTokenCookieSigningKey(key []byte) {
	s.SetOwnerTokenCookieSigningKeys(key, nil, time.Time{})
}

func (s *Server) SetOwnerTokenCookieSigningKeys(key, previous []byte, previousUntil time.Time) {
	s.operatorTokenMu.Lock()
	s.ownerTokenCookieKey = append([]byte(nil), key...)
	s.ownerTokenCookiePreviousKey = append([]byte(nil), previous...)
	s.ownerTokenCookiePreviousUntil = previousUntil.UTC()
	s.operatorTokenMu.Unlock()
}

// SetHealthDegradedReasons updates public-safe configuration health reasons.
func (s *Server) SetHealthDegradedReasons(reasons []string) {
	s.operatorTokenMu.Lock()
	s.healthDegradedReasons = append([]string(nil), reasons...)
	s.operatorTokenMu.Unlock()
}

// SetRestartRequiredSettings updates the public-safe list of settings that need a restart.
func (s *Server) SetRestartRequiredSettings(settings []string) {
	s.operatorTokenMu.Lock()
	s.restartReasons = append([]string(nil), settings...)
	s.operatorTokenMu.Unlock()
}

// SetMaintenanceReason sets the public-safe reason the server is in maintenance mode.
func (s *Server) SetMaintenanceReason(reason string) {
	s.operatorTokenMu.Lock()
	reason = strings.TrimSpace(reason)
	if reason == "" {
		s.maintenance = nil
	} else if s.maintenance == nil || s.maintenance.Reason != reason {
		s.maintenance = &healthMaintenance{
			Reason: reason, Since: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
			SelfHealing: healthSelfHealing{Enabled: true},
		}
	}
	s.operatorTokenMu.Unlock()
}

// SetDatabaseHealthProbe installs the probe used by the periodic health check.
func (s *Server) SetDatabaseHealthProbe(probe func(context.Context) error) {
	s.databaseHealthMu.Lock()
	s.databaseHealthProbe = probe
	if probe == nil {
		s.databaseHealthStatus = "error"
		s.databaseFallback = false
	} else {
		s.databaseHealthStatus = "ok"
	}
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetDatabaseStats(stats func() database.PoolStats) {
	s.databaseHealthMu.Lock()
	s.databaseStats = stats
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetSchedulerStatus(status func(context.Context) ([]database.SchedulerTask, error)) {
	s.databaseHealthMu.Lock()
	s.schedulerStatus = status
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetSchedulerHealthProbe(probe func() bool) {
	s.databaseHealthMu.Lock()
	s.schedulerHealthProbe = probe
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetTorHealth(enabled, running bool, status, hostname string, expose bool) {
	if !enabled {
		s.databaseHealthMu.Lock()
		s.torHealth = disabledOverlay()
		s.torAddress = ""
		s.databaseHealthMu.Unlock()
		return
	}
	if status != "starting" && status != "healthy" && status != "unavailable" {
		status = "unavailable"
	}
	s.databaseHealthMu.Lock()
	s.torHealth = healthOverlay{Enabled: true, Running: running, State: status, Status: status, Provider: "tor"}
	if running {
		s.torAddress = strings.ToLower(strings.TrimSpace(hostname))
	} else {
		s.torAddress = ""
	}
	if running && expose {
		s.torHealth.Hostname = hostname
	}
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetTorConfiguration(config tor.Config) {
	s.databaseHealthMu.Lock()
	s.torConfig = config
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetTorService(service *tor.Service) {
	s.databaseHealthMu.Lock()
	s.torService = service
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetTorRuntime(runtime *tor.Runtime) {
	s.databaseHealthMu.Lock()
	s.torRuntime = runtime
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetI2PHealth(enabled, running bool, state, hostname, provider string, expose bool) {
	if state == "no_provider" {
		s.databaseHealthMu.Lock()
		s.i2pHealth = healthOverlay{Enabled: false, Running: false, State: state, Status: "disabled", Provider: "none"}
		s.i2pAddress = ""
		s.i2pExpose = false
		s.databaseHealthMu.Unlock()
		return
	}
	if !enabled {
		s.databaseHealthMu.Lock()
		s.i2pHealth = disabledOverlay()
		s.i2pAddress = ""
		s.i2pExpose = false
		s.databaseHealthMu.Unlock()
		return
	}
	if state != "no_provider" && state != "starting" && state != "building" && state != "running" && state != "error" && state != "unavailable" {
		state = "error"
	}
	status := state
	switch status {
	case "error", "no_provider":
		status = "unavailable"
	case "running":
		status = "healthy"
	case "building":
		status = "starting"
	}
	s.databaseHealthMu.Lock()
	s.i2pExpose = expose
	s.i2pHealth = healthOverlay{Enabled: true, Running: running, State: state, Status: status, Provider: provider}
	if running {
		s.i2pAddress = strings.ToLower(strings.TrimSpace(hostname))
		if expose {
			s.i2pHealth.Hostname = hostname
		}
	} else {
		s.i2pAddress = ""
	}
	s.databaseHealthMu.Unlock()
}

func (s *Server) SetI2PRuntime(runtime *i2p.Runtime) {
	s.databaseHealthMu.Lock()
	s.i2pRuntime = runtime
	s.databaseHealthMu.Unlock()
}

// StartDatabaseHealthChecks refreshes database readiness outside request handling.
func (s *Server) StartDatabaseHealthChecks(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			if err := s.checkDatabaseHealth(ctx); err != nil {
				log.Printf("WARN: database health refresh failed: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}

// StartDiskHealthChecks refreshes the data-volume check outside request handling.
func (s *Server) StartDiskHealthChecks(ctx context.Context, dataDirectory string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			_ = s.RefreshDiskHealth(dataDirectory)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}

// RefreshDiskHealth updates the cached data-volume health result.
func (s *Server) RefreshDiskHealth(dataDirectory string) error {
	err := checkDisk(dataDirectory)
	s.databaseHealthMu.Lock()
	defer s.databaseHealthMu.Unlock()
	if err != nil {
		s.diskHealthStatus = "error"
		return err
	}
	s.diskHealthStatus = "ok"
	return nil
}

// SetCacheHealthProbe configures the optional cache probe without exposing its backend.
func (s *Server) SetCacheHealthProbe(enabled bool, probe func(context.Context) error) {
	s.databaseHealthMu.Lock()
	s.cacheHealthEnabled = enabled
	s.cacheProbe = probe
	if enabled {
		s.cacheHealthStatus = "error"
	} else {
		s.cacheHealthStatus = ""
	}
	s.databaseHealthMu.Unlock()
}

// StartCacheHealthChecks refreshes cache readiness outside request handling.
func (s *Server) StartCacheHealthChecks(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			s.databaseHealthMu.RLock()
			probe, enabled := s.cacheProbe, s.cacheHealthEnabled
			s.databaseHealthMu.RUnlock()
			if enabled && probe != nil {
				probeContext, cancel := context.WithTimeout(ctx, time.Second)
				err := probe(probeContext)
				cancel()
				s.databaseHealthMu.Lock()
				if err != nil {
					s.cacheHealthStatus = "error"
				} else {
					s.cacheHealthStatus = "ok"
				}
				s.databaseHealthMu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}

// RefreshCoreHealth runs the cached database, cache, and disk probes.
func (s *Server) RefreshCoreHealth(ctx context.Context, dataDirectory string) error {
	if s == nil {
		return errors.New("health server is unavailable")
	}
	if ctx == nil {
		return errors.New("health probe context is required")
	}
	var probeErrors []error
	if err := s.checkDatabaseHealth(ctx); err != nil {
		probeErrors = append(probeErrors, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.databaseHealthMu.RLock()
	cacheProbe, cacheEnabled := s.cacheProbe, s.cacheHealthEnabled
	s.databaseHealthMu.RUnlock()
	if cacheEnabled && cacheProbe != nil {
		probeContext, cancel := context.WithTimeout(ctx, time.Second)
		err := cacheProbe(probeContext)
		cancel()
		s.databaseHealthMu.Lock()
		if err != nil {
			s.cacheHealthStatus = "error"
			probeErrors = append(probeErrors, errors.New("cache health probe failed"))
		} else {
			s.cacheHealthStatus = "ok"
		}
		s.databaseHealthMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.RefreshDiskHealth(dataDirectory); err != nil {
		probeErrors = append(probeErrors, errors.New("disk health probe failed"))
	}
	return errors.Join(probeErrors...)
}

func (s *Server) checkDatabaseHealth(ctx context.Context) error {
	s.databaseHealthMu.RLock()
	probe := s.databaseHealthProbe
	mirrorStatusProbe := s.databaseMirrorStatusProbe
	s.databaseHealthMu.RUnlock()
	if probe == nil {
		return nil
	}
	probeContext, cancel := context.WithTimeout(ctx, 4*time.Second)
	err := probe(probeContext)
	var mirrorStatus database.MirrorStatus
	var mirrorStatusErr error
	if mirrorStatusProbe != nil {
		mirrorStatus, mirrorStatusErr = mirrorStatusProbe(probeContext)
	}
	cancel()
	s.databaseHealthMu.Lock()
	s.databaseFallback = mirrorStatusErr == nil && mirrorStatus.Ready && mirrorStatus.Mode == database.MirrorDegraded
	if s.databaseFallback {
		s.databaseHealthStatus = "degraded"
	} else if err != nil {
		s.databaseHealthStatus = "error"
	} else {
		s.databaseHealthStatus = "ok"
	}
	fallback := s.databaseFallback
	s.databaseHealthMu.Unlock()
	if err != nil && !fallback {
		return errors.New("database health probe failed")
	}
	return nil
}

// SetMaintenanceProgress publishes public-safe self-healing attempt times.
func (s *Server) SetMaintenanceProgress(attempts int, lastAttempt, nextAttempt *time.Time, exhausted bool) {
	s.operatorTokenMu.Lock()
	defer s.operatorTokenMu.Unlock()
	if s.maintenance == nil {
		return
	}
	s.maintenance.SelfHealing = healthSelfHealing{
		Enabled: !exhausted, Exhausted: exhausted, Attempts: attempts,
		LastAttempt: healthTimeString(lastAttempt), NextAttempt: healthTimeString(nextAttempt),
	}
}

func healthTimeString(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := value.UTC().Truncate(time.Second).Format(time.RFC3339)
	return &formatted
}

func (s *Server) operatorTokenSnapshot() (string, bool) {
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	return s.operatorToken, s.operatorTokenValid
}

func (s *Server) validOperatorBearerToken(r *http.Request) bool {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	scheme, credential, found := strings.Cut(header, " ")
	if found {
		credential = strings.TrimSpace(credential)
	}
	return found && strings.EqualFold(scheme, "Bearer") && s.validOperatorTokenValue(credential)
}

func (s *Server) validOperatorTokenValue(credential string) bool {
	configured, valid := s.operatorTokenSnapshot()
	expected := sha256.Sum256([]byte(configured))
	provided := sha256.Sum256([]byte(credential))
	return credential != "" && valid && subtle.ConstantTimeCompare(provided[:], expected[:]) == 1
}

// PageSettings contains operator-provided legal and public contact text.
type RobotsSettings struct {
	Allow []string
	Deny  []string
}

// PrivacySharing describes a configured condition under which data is shared.
type PrivacySharing struct {
	Condition string `json:"condition"`
	When      string `json:"when"`
	Data      string `json:"data"`
}

// PrivacyThirdPartyService describes an external service and the data it receives.
type PrivacyThirdPartyService struct {
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	DataSent  string `json:"data_sent"`
	PolicyURL string `json:"policy_url"`
}

type PageSettings struct {
	SitemapMaxURLs                   int
	SitemapIncludeImages             bool
	BrandingLogo                     string
	BrandingFavicon                  string
	BrandingAssetDir                 string
	BrandingCacheDir                 string
	BrandingTagline                  string
	BrandingTaglineByLanguage        map[string]string
	SEODescription                   string
	SEODescriptionByLanguage         map[string]string
	SEOImage                         string
	SEOFeedMaxItems                  int
	SEOFeedTitle                     string
	SEOExtraMeta                     map[string]string
	SEOVerification                  map[string]string
	SEOVerificationCustom            []SEOVerificationTag
	SEOKeywords                      []string
	SEOAuthor                        string
	SEOCanonical                     string
	SEOForceNoIndex                  bool
	SEOOpenGraphEnabled              bool
	SEOOpenGraphType                 string
	SEOOpenGraphSiteName             string
	SEOTwitterEnabled                bool
	SEOTwitterCard                   string
	SEOTwitterHandle                 string
	SEOTwitterCreator                string
	SEOTitleSeparator                string
	ContactDisabled                  bool
	HelpContent                      string
	MCPHelpContent                   string
	ContactSecurityEmail             string
	ContactCaptcha                   string
	ContactCaptchaSiteKey            string
	ContactCaptchaSecretKey          string
	ContactSuccessMessage            string
	ClearSiteDataOnTokenRevocation   bool
	ClearSiteDataOnConsentWithdrawal bool
	ClearSiteDataExecutionContexts   bool
	Theme                            string
	Accent                           string
	FooterContent                    string
	FooterContentByLanguage          map[string]string
	FooterFormat                     string
	OperatorContent                  map[string]OperatorContent
	ToastDuration                    int
	ToastWarning                     int
	ToastDurationConfigured          bool
	ToastWarningConfigured           bool
	ContactName                      string
	ContactEmail                     string
	ContactAbuseEmail                string
	ContactDPOName                   string
	ContactDPOEmail                  string
	ContactAdminEmail                string
	SecurityReportURL                string
	SecurityPolicy                   string
	SecurityExpires                  string
	DataSold                         bool
	StoredOnServer                   bool
	Retention                        string
	Sharing                          []PrivacySharing
	ThirdParty                       []PrivacyThirdPartyService
	ConsentShowUntilAcknowledged     bool
	ConsentMessage                   string
	ConsentMessageIfSold             string
	ConsentPolicyText                string
	ConsentPolicyURL                 string
	ConsentPolicyVersion             string
	ConsentButtonsDecline            string
	ConsentButtonsAccept             string
	ConsentShowPreferences           bool
	ConsentPreferencesText           string
	PreferencesCookiesEnabled        bool
	AnalyticsCookiesEnabled          bool
	TrackingType                     string
	TrackingID                       string
	TrackingURL                      string
}

type SEOVerificationTag struct {
	Name     string
	Property string
	Content  string
}

type ContactMailSender interface {
	Send(context.Context, notify.EmailMessage) error
}

func (s *Server) SetContactMailSender(sender ContactMailSender) {
	s.contactMailMu.Lock()
	s.contactMailSender = sender
	s.contactMailMu.Unlock()
}

func (s *Server) contactMailSenderSnapshot() ContactMailSender {
	s.contactMailMu.RLock()
	defer s.contactMailMu.RUnlock()
	return s.contactMailSender
}

type pageData struct {
	Page                string
	TextBrowser         bool
	OpenAPIOperations   []openAPIOperationSummary
	ContainerClass      string
	StatusCode          int
	ErrorHeading        string
	StatusText          string
	ErrorReturnURL      string
	AppName             string
	BrandingLogoURL     string
	BrandingFaviconURL  string
	BrandingFaviconType string
	seoMetadata
	Title                        string
	Lang                         string
	LanguageName                 string
	LanguageExplicit             bool
	Dir                          string
	T                            map[string]string
	Term                         string
	Database                     string
	Strategy                     string
	LanguageFilter               string
	ContentFilter                string
	LanguageOptions              []languageOption
	HeaderContent                template.HTML
	FooterContent                template.HTML
	Version                      string
	BuildDate                    string
	TorEnabled                   bool
	TorRunning                   bool
	OnionAddress                 string
	I2PEnabled                   bool
	I2PRunning                   bool
	I2PAddress                   string
	I2PExpose                    bool
	Dictionaries                 []dictionary.Source
	Entries                      []lookupEntry
	ResultPage                   int
	ResultLimit                  int
	ResultTotal                  int
	ResultPages                  int
	ResultPrevious               int
	ResultNext                   int
	ResultPageLinks              []int
	ResultLeadingGap             bool
	ResultTrailingGap            bool
	Source                       dictionary.Source
	Pages                        PageSettings
	Error                        string
	NoResults                    bool
	Homepage                     homepageData
	PublicPage                   pageContent
	ContactForm                  *contactFormView
	MCPHelp                      *mcpHelpView
	OwnerTokensHTML              template.HTML
	PreferencesSync              preferencesSyncData
	PreferenceRedirect           string
	Theme                        string
	ThemeClass                   string
	NextTheme                    string
	CSRFToken                    string
	ReturnTo                     string
	OfflineVariant               string
	AssetStamp                   string
	RuntimeStamp                 string
	BaseURL                      string
	OpenAPISpecURL               string
	GraphQLEndpointURL           string
	SourceArchiveURL             string
	HasConsentCookie             bool
	HasBannerDock                bool
	ConsentShowUntilAcknowledged bool
	ConsentMessage               string
	PolicyURL                    string
	PolicyText                   string
	DeclineText                  string
	AcceptText                   string
	ShowPreferences              bool
	PreferencesText              string
	ConsentRequired              bool
	ConsentPreferences           bool
	ConsentAnalytics             bool
	CCPAOptOut                   bool
	PrivacySignal                string
	PrivacySignalMessage         string
	TrackingHTML                 template.HTML
	TrackingNoscript             template.HTML
}

type openAPIOperationSummary struct {
	Method  string
	Path    string
	Summary string
}

func (s *Server) openAPIOperationSummaries(language string) []openAPIOperationSummary {
	document, err := s.servedOpenAPIDocument(language)
	if err != nil {
		return nil
	}
	paths, _ := document["paths"].(map[string]interface{})
	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		pathNames = append(pathNames, path)
	}
	sort.Strings(pathNames)
	methods := []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}
	operations := make([]openAPIOperationSummary, 0)
	for _, path := range pathNames {
		pathOperations, _ := paths[path].(map[string]interface{})
		for _, method := range methods {
			operation, _ := pathOperations[method].(map[string]interface{})
			if operation == nil {
				continue
			}
			summary, _ := operation["summary"].(string)
			if summary == "" {
				summary, _ = operation["operationId"].(string)
			}
			operations = append(operations, openAPIOperationSummary{
				Method: strings.ToUpper(method), Path: path, Summary: summary,
			})
		}
	}
	return operations
}

type seoMetadata struct {
	OGImage          string
	MetaTitle        string
	MetaDescription  string
	MetaKeywords     string
	MetaAuthor       string
	CanonicalURL     string
	Robots           string
	OGType           string
	OGSiteName       string
	TwitterCard      string
	TwitterSite      string
	TwitterCreator   string
	OpenGraphEnabled bool
	TwitterEnabled   bool
	StructuredData   template.JS
	ExtraMeta        template.HTML
	VerificationMeta template.HTML
}

type contactFormView struct {
	Type         string
	TypeLabel    string
	Types        []contactTypeChoice
	SecurityMode bool
	SecurityID   string
	FQDN         string
	AbuseEmail   string
	Step         string
	FormToken    string
	ReviewToken  string
	Confirmed    bool
	Fields       []contactFormField
	ReviewFields []contactFormField
	Captcha      contactCaptchaView
	Notice       string
	Error        string
	Success      string
	FieldErrors  map[string]string
}

type contactTypeChoice struct {
	Value string
	Label string
	URL   string
}

type contactFormField struct {
	Name          string
	Label         string
	Type          string
	Value         string
	Help          string
	Required      bool
	Checked       bool
	MaxLength     int
	RequiredWhen  *contactRequiredWhen
	MaxLengthWhen []contactMaxLengthWhen
	Options       []contactFormOption
}

type contactFormOption struct {
	Value string
	Label string
}

type contactCaptchaView struct {
	Provider         string
	SiteKey          string
	ScriptURL        string
	Question         string
	ID               string
	ResponseName     string
	FallbackQuestion string
	FallbackID       string
}

type homepageData struct {
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Badge         *homepageBadge    `json:"badge"`
	LeadComponent *string           `json:"lead_component"`
	Actions       []homepageAction  `json:"actions"`
	Stats         []homepageStat    `json:"stats"`
	Sections      []homepageSection `json:"sections"`
}

type homepageResponse struct {
	OK   bool         `json:"ok"`
	Data homepageData `json:"data"`
}

type homepageBadge struct {
	Label  string `json:"label"`
	Status string `json:"status"`
}

type mcpHelpToolView struct {
	Name        string
	Description template.HTML
}

type mcpHelpView struct {
	Endpoint    string
	AliasAPI    string
	AliasRoot   string
	Tools       []mcpHelpToolView
	Project     string
	ProjectHTML template.HTML
}

type homepageStat struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Value string `json:"value"`
}

type dictionaryResponse struct {
	Key           string   `json:"key"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	Languages     []string `json:"languages"`
	ContentTypes  []string `json:"content_types"`
	Publisher     string   `json:"publisher"`
	Attribution   string   `json:"attribution"`
	Version       string   `json:"version"`
	License       string   `json:"license"`
	LicenseURL    string   `json:"license_url"`
	Origin        string   `json:"origin"`
	Retrieved     string   `json:"retrieved"`
	Modifications string   `json:"modifications"`
	ArchiveURL    string   `json:"archive_url"`
}

type dictionaryListRequest struct {
	Language    string `json:"language,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Page        int    `json:"page,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Sort        string `json:"sort,omitempty"`
	Order       string `json:"order,omitempty"`
}

type definitionListRequest struct {
	Term     string `json:"term"`
	Database string `json:"database,omitempty"`
	Page     int    `json:"page,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Sort     string `json:"sort,omitempty"`
	Order    string `json:"order,omitempty"`
}

type matchListRequest struct {
	Term     string `json:"term"`
	Database string `json:"database,omitempty"`
	Strategy string `json:"strategy,omitempty"`
	Page     int    `json:"page,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Sort     string `json:"sort,omitempty"`
	Order    string `json:"order,omitempty"`
}

type entryListRequest struct {
	Database string `json:"database"`
	Headword string `json:"headword"`
	Page     int    `json:"page,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Sort     string `json:"sort,omitempty"`
	Order    string `json:"order,omitempty"`
}

type listPagination struct {
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

type dictionaryListResponse struct {
	OK         bool                 `json:"ok"`
	Data       []dictionaryResponse `json:"data"`
	Pagination listPagination       `json:"pagination"`
}

type definitionListResponse struct {
	OK         bool           `json:"ok"`
	Data       []lookupEntry  `json:"data"`
	Pagination listPagination `json:"pagination"`
}

type matchGroup struct {
	Database string   `json:"database"`
	Matches  []string `json:"matches"`
}

type matchListResponse struct {
	OK         bool           `json:"ok"`
	Data       []matchGroup   `json:"data"`
	Pagination listPagination `json:"pagination"`
}

type homepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

type homepageSection struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Items       []homepageItem `json:"items,omitempty"`
}

type homepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

type languageOption struct {
	Code       string
	NativeName string
	Tag        string
	URL        string
	Selected   bool
}

type lookupEntry struct {
	Database    string `json:"database"`
	Word        string `json:"headword"`
	Text        string `json:"text"`
	Source      string `json:"source"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
}

func acceptsExplicit(accept, mediaType string) bool {
	for _, item := range strings.Split(accept, ",") {
		parsedType, parameters, err := mime.ParseMediaType(strings.TrimSpace(item))
		if err != nil || !strings.EqualFold(parsedType, mediaType) {
			continue
		}
		if rawQuality, ok := parameters["q"]; ok {
			quality, err := strconv.ParseFloat(rawQuality, 64)
			if err != nil || quality <= 0 || quality > 1 {
				continue
			}
		}
		return true
	}
	return false
}

func isHTTPTool(r *http.Request) bool {
	userAgent := strings.ToLower(r.UserAgent())
	return strings.HasPrefix(userAgent, "curl/") || strings.HasPrefix(userAgent, "wget/") || strings.HasPrefix(userAgent, "httpie/")
}

func isTextBrowser(r *http.Request) bool {
	userAgent := strings.ToLower(r.UserAgent())
	return strings.Contains(userAgent, "lynx") || strings.Contains(userAgent, "w3m") || strings.Contains(userAgent, "links")
}

func isOurCLI(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.UserAgent()), "dict-cli/")
}

func preferredFrontendHealthFormat(r *http.Request) string {
	accept := r.Header.Get("Accept")
	if acceptsExplicit(accept, "application/json") {
		return "json"
	}
	if acceptsExplicit(accept, "text/html") {
		return "html"
	}
	if acceptsExplicit(accept, "text/plain") {
		return "text"
	}
	if isOurCLI(r) {
		return "json"
	}
	if isTextBrowser(r) {
		return "html"
	}
	if isHTTPTool(r) {
		return "text"
	}
	return "html"
}

func (s *Server) healthTextAPI(w http.ResponseWriter, r *http.Request) {
	s.writeHealthTextAPI(w, s.healthSnapshot(r), s.resolveRequestURL(r).fqdn, s.overlayAddressForRequest(r))
}

func (s *Server) writeHealthTextAPI(w http.ResponseWriter, result healthResponse, requestHost, overlayAddress string) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(healthHTTPStatus(result.Status))
	_, _ = fmt.Fprintf(w, "project.name: %s\n", result.Project.Name)
	_, _ = fmt.Fprintf(w, "project.tagline: %s\n", result.Project.Tagline)
	_, _ = fmt.Fprintf(w, "project.description: %s\n", result.Project.Description)
	_, _ = fmt.Fprintf(w, "status: %s\n", result.Status)
	if len(result.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(result.DegradedReasons, ", "))
	}
	if result.Maintenance != nil {
		_, _ = fmt.Fprintf(w, "maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\n", result.Maintenance.Reason, result.Maintenance.Message, result.Maintenance.Since)
		selfHealing := result.Maintenance.SelfHealing
		_, _ = fmt.Fprintf(w, "maintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\nmaintenance.self_healing.last_attempt: %s\nmaintenance.self_healing.next_attempt: %s\n", selfHealing.Enabled, selfHealing.Exhausted, selfHealing.Attempts, nullableHealthTime(selfHealing.LastAttempt), nullableHealthTime(selfHealing.NextAttempt))
	}
	if result.PendingRestart {
		_, _ = fmt.Fprintf(w, "pending_restart: true\nrestart_reason: %s\n", strings.Join(result.RestartReason, ", "))
	}
	_, _ = fmt.Fprintf(w, "version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ndb_type: %s\ndb_locality: %s\ntimestamp: %s\n", result.Version, result.GoVersion, result.Build.Commit, result.Build.Date, result.Uptime, result.Mode, result.DBType, result.DBLocality, result.Timestamp)
	_, _ = fmt.Fprintf(w, "features.geoip: %s\n", result.Features.GeoIP)
	if result.Features.Database != nil {
		_, _ = fmt.Fprintf(w, "features.database.fallback: %t\n", result.Features.Database.Fallback)
	}
	_, _ = fmt.Fprintf(w, "features.tor: %s\nfeatures.i2p: %s\n", result.Features.Tor.Status, result.Features.I2P.Status)
	checkNames := make([]string, 0, len(result.Checks))
	for name := range result.Checks {
		checkNames = append(checkNames, name)
	}
	sort.Strings(checkNames)
	for _, name := range checkNames {
		check := result.Checks[name]
		_, _ = fmt.Fprintf(w, "checks.%s: %s\n", name, check)
	}
	_, _ = fmt.Fprintf(w, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", result.Stats.RequestsTotal, result.Stats.Requests24h, result.Stats.ActiveConnections)
}

func nullableHealthTime(value *string) string {
	if value == nil {
		return "null"
	}
	return *value
}

func (s *Server) healthSnapshot(r *http.Request) healthResponse {
	s.operatorTokenMu.RLock()
	reasons := append([]string(nil), s.healthDegradedReasons...)
	restartReasons := append([]string(nil), s.restartReasons...)
	var maintenance *healthMaintenance
	if s.maintenance != nil {
		copy := *s.maintenance
		maintenance = &copy
	}
	s.operatorTokenMu.RUnlock()
	s.databaseHealthMu.RLock()
	databaseHealthStatus := s.databaseHealthStatus
	databaseFallback := s.databaseFallback
	diskHealthStatus := s.diskHealthStatus
	cacheHealthStatus, cacheHealthEnabled := s.cacheHealthStatus, s.cacheHealthEnabled
	schedulerHealthProbe := s.schedulerHealthProbe
	torHealth := s.torHealth
	i2pHealth := s.i2pHealth
	s.databaseHealthMu.RUnlock()
	s.abuseMu.RLock()
	blocklistManager, blocklistsEnabled := s.blocklistManager, s.blocklistEnabled
	s.abuseMu.RUnlock()
	if torHealth.Status == "" {
		torHealth = disabledOverlay()
	}
	if i2pHealth.Status == "" {
		i2pHealth = disabledOverlay()
	}
	schedulerHealthStatus := "error"
	if schedulerHealthProbe != nil && schedulerHealthProbe() {
		schedulerHealthStatus = "ok"
	}
	locale := i18n.Resolve(r)
	version := strings.TrimSpace(s.Version)
	if version == "" {
		version = "devel"
	}
	commit := strings.TrimSpace(s.BuildCommit)
	if commit == "unknown" || commit == "" {
		commit = "devel"
	}
	if version == "devel" && commit != "devel" {
		version = commit
	}
	buildDate := ""
	if epoch, err := strconv.ParseInt(s.BuildEpoch, 10, 64); err == nil && epoch > 0 {
		buildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	} else {
		buildDate = serverProcessStart.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	mode := strings.TrimSpace(s.Mode)
	if mode == "" {
		mode = "production"
	}
	dbType := strings.TrimSpace(s.DBType)
	if dbType == "" {
		dbType = "sqlite"
	}
	dbLocality := strings.TrimSpace(s.DBLocality)
	if dbLocality == "" {
		dbLocality = "local"
	}
	checkStatus := "ok"
	if s.Catalog == nil || len(s.Catalog.Sources()) == 0 {
		checkStatus = "error"
	}
	if databaseHealthStatus == "" {
		databaseHealthStatus = "ok"
	}
	if diskHealthStatus == "" {
		diskHealthStatus = "ok"
	}
	if cacheHealthEnabled && cacheHealthStatus == "" {
		cacheHealthStatus = "error"
	}
	if maintenance != nil && databaseHealthStatus == "ok" {
		databaseHealthStatus = "error"
	}
	blocklistsDegraded := false
	if blocklistsEnabled && blocklistManager != nil {
		for _, source := range blocklistManager.Sources() {
			if blocklistManager.Check(source.ID) != "ok" {
				blocklistsDegraded = true
			}
		}
	}
	s.geoIPMu.RLock()
	geoIPManager := s.geoIPManager
	s.geoIPMu.RUnlock()
	geoIPChecks := geoIPHealthChecks(geoIPManager)
	status := "healthy"
	if s.shuttingDown.Load() {
		status = "shutting_down"
	} else if maintenance != nil {
		status = "maintenance"
	} else if checkStatus == "error" || databaseHealthStatus == "error" || diskHealthStatus == "error" || schedulerHealthStatus == "error" {
		status = "unhealthy"
	} else if databaseHealthStatus == "degraded" || cacheHealthStatus == "error" || torHealth.Status == "unavailable" || i2pHealth.Status == "unavailable" || s.RateLimitCacheFallback() || len(reasons) > 0 || blocklistsDegraded {
		status = "degraded"
	} else if len(restartReasons) > 0 {
		status = "restart_required"
	}
	response := healthResponse{
		Project: healthProject{Name: "dict", Tagline: locale.Messages["home.tagline"], Description: locale.Messages["homepage.description"]},
		Status:  status, PendingRestart: len(restartReasons) > 0, RestartReason: restartReasons, DegradedReasons: reasons, Version: version, GoVersion: runtime.Version(),
		Build: healthBuild{Commit: commit, Date: buildDate}, Uptime: compactUptime(time.Since(serverProcessStart)), UptimeDuration: time.Since(serverProcessStart), Mode: mode,
		DBType: dbType, DBLocality: dbLocality, Timestamp: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		Features:    healthFeatures{GeoIP: "active", Tor: torHealth, I2P: i2pHealth, Cache: healthCacheFeature{Fallback: s.RateLimitCacheFallback()}},
		Maintenance: maintenance,
		Checks: map[string]healthCheck{
			"data_dictionaries": healthCheck(checkStatus),
			"database":          healthCheck(databaseHealthStatus),
			"disk":              healthCheck(diskHealthStatus),
			"scheduler":         healthCheck(schedulerHealthStatus),
		},
		Stats: s.healthStatsSnapshot(time.Now()),
	}
	for key, check := range geoIPChecks {
		response.Checks[key] = healthCheck(check)
	}
	if blocklistsEnabled && blocklistManager != nil {
		for _, source := range blocklistManager.Sources() {
			response.Checks["blocklist_"+source.ID] = healthCheck(blocklistManager.Check(source.ID))
		}
	}
	if isRemotePrimaryDriver(dbType) {
		response.Features.Database = &healthDatabaseFeature{Fallback: databaseFallback}
	}
	if torHealth.Enabled {
		check := "ok"
		if torHealth.Status == "unavailable" {
			check = "degraded"
		}
		response.Checks["tor"] = healthCheck(check)
	}
	if i2pHealth.Enabled {
		check := "ok"
		if i2pHealth.Status == "unavailable" {
			check = "degraded"
		}
		response.Checks["i2p"] = healthCheck(check)
	}
	if cacheHealthEnabled {
		response.Checks["cache"] = healthCheck(cacheHealthStatus)
	}
	if response.Maintenance != nil {
		response.Maintenance.Message = locale.Messages["health.maintenance.message."+response.Maintenance.Reason]
	}
	if status != "degraded" {
		response.DegradedReasons = nil
	}
	return response
}

// SetShuttingDown makes readiness checks fail while graceful shutdown drains requests.
func (s *Server) SetShuttingDown() {
	s.shuttingDown.Store(true)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func parsePagination(r *http.Request) (int, int, int, int, bool) {
	page, limit := 1, 250
	query := r.URL.Query()
	if raw := query.Get("page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return 0, 0, 0, 0, false
		}
		page = value
	}
	if raw := query.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 250 {
			return 0, 0, 0, 0, false
		}
		limit = value
	}
	maxInt := int(^uint(0) >> 1)
	if page-1 > (maxInt-limit)/limit {
		return 0, 0, 0, 0, false
	}
	start := (page - 1) * limit
	return page, limit, start, start + limit, true
}

func parseSort(r *http.Request, allowed ...string) (string, bool, bool) {
	field := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort")))
	order := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("order")))
	if field == "" && order == "" {
		return "", false, true
	}
	if field == "" || order != "" && order != "asc" && order != "desc" {
		return "", false, false
	}
	valid := false
	for _, candidate := range allowed {
		if field == candidate {
			valid = true
			break
		}
	}
	if !valid {
		return "", false, false
	}
	return field, order == "desc", true
}

func dictionarySortValue(item dictionaryResponse, field string) string {
	var value string
	switch field {
	case "key":
		value = item.Key
	case "name":
		value = item.Name
	case "version":
		value = item.Version
	case "license":
		value = item.License
	}
	return strings.ToLower(value)
}

func sortLookupEntries(entries []lookupEntry, field string, descending bool) {
	if field == "" {
		return
	}
	value := func(entry lookupEntry) string {
		switch field {
		case "database":
			return entry.Database
		case "headword":
			return entry.Word
		case "source":
			return entry.Source
		case "license":
			return entry.License
		default:
			return ""
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		left, right := strings.ToLower(value(entries[i])), strings.ToLower(value(entries[j]))
		if descending {
			return left > right
		}
		return left < right
	})
}

func paginationWindow(current, total int) ([]int, bool, bool) {
	pages := map[int]struct{}{1: {}, total: {}}
	for page := current - 2; page <= current+2; page++ {
		if page > 1 && page < total {
			pages[page] = struct{}{}
		}
	}
	links := make([]int, 0, len(pages))
	for page := 1; page <= total; page++ {
		if _, ok := pages[page]; ok {
			links = append(links, page)
		}
	}
	if len(links) > 7 {
		links = append(links[:6], links[len(links)-1])
	}
	return links, len(links) > 1 && links[1] > 2, len(links) > 1 && links[len(links)-2] < total-1
}

func pageItems[T any](items []T, start, end int) []T {
	if start >= len(items) {
		return []T{}
	}
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}

func writeListJSON(w http.ResponseWriter, data any, page, limit, total int) {
	pages := total / limit
	if total%limit != 0 {
		pages++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "data": data,
		"pagination": map[string]int{"page": page, "limit": limit, "total": total, "pages": pages},
	})
}

func writeListResponse(w http.ResponseWriter, r *http.Request, data any, page, limit, total int) {
	if apiResponseFormat(r) == "text" {
		writeTextList(w, data)
		return
	}
	writeListJSON(w, data, page, limit, total)
}

func apiResponseFormat(r *http.Request) string {
	if strings.HasSuffix(r.URL.Path, ".txt") {
		return "text"
	}
	if acceptsExplicit(r.Header.Get("Accept"), "application/json") {
		return "json"
	}
	if acceptsExplicit(r.Header.Get("Accept"), "text/plain") {
		return "text"
	}
	if isHTTPTool(r) || isTextBrowser(r) {
		return "text"
	}
	return "json"
}

func writeTextList(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	items := reflect.ValueOf(data)
	if items.Kind() != reflect.Slice && items.Kind() != reflect.Array {
		items = reflect.ValueOf([]any{data})
	}
	var body strings.Builder
	fmt.Fprintf(&body, "OK: %d items found\n", items.Len())
	scalarItems := items.Len() == 0 || isTextScalar(items.Index(0))
	for index := 0; index < items.Len(); index++ {
		if index > 0 && !scalarItems {
			body.WriteByte('\n')
		}
		if isTextScalar(items.Index(index)) {
			writeTextScalar(&body, items.Index(index))
			continue
		}
		writeTextValue(&body, "", items.Index(index))
	}
	_, _ = io.WriteString(w, body.String())
}

func writeTextValue(body *strings.Builder, prefix string, value reflect.Value) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return
	}
	switch value.Kind() {
	case reflect.Struct:
		typeOfValue := value.Type()
		for index := 0; index < value.NumField(); index++ {
			field := typeOfValue.Field(index)
			if !field.IsExported() {
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "" {
				name = field.Name
			}
			writeTextValue(body, joinTextPath(prefix, name), value.Field(index))
		}
	case reflect.Map:
		keys := value.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i].Interface()) < fmt.Sprint(keys[j].Interface()) })
		for _, key := range keys {
			writeTextValue(body, joinTextPath(prefix, fmt.Sprint(key.Interface())), value.MapIndex(key))
		}
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() == reflect.String {
			parts := make([]string, value.Len())
			for index := range parts {
				parts[index] = fmt.Sprint(value.Index(index).Interface())
			}
			fmt.Fprintf(body, "%s: %s\n", prefix, strings.Join(parts, ", "))
			return
		}
		for index := 0; index < value.Len(); index++ {
			if isTextScalar(value.Index(index)) {
				if index > 0 {
					body.WriteString(", ")
				}
				writeTextScalar(body, value.Index(index))
				continue
			}
			writeTextValue(body, fmt.Sprintf("%s.%d", prefix, index), value.Index(index))
		}
	default:
		if prefix == "" {
			writeTextScalar(body, value)
		} else {
			fmt.Fprintf(body, "%s: %v\n", prefix, value.Interface())
		}
	}
}

func isTextScalar(value reflect.Value) bool {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return true
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return true
	}
	switch value.Kind() {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return true
	default:
		return false
	}
}

func writeTextScalar(body *strings.Builder, value reflect.Value) {
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			body.WriteString("<nil>\n")
			return
		}
		value = value.Elem()
	}
	if value.IsValid() {
		fmt.Fprintf(body, "%v\n", value.Interface())
	}
}

func joinTextPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func apiError(w http.ResponseWriter, r *http.Request, status int, key string) {
	if status == http.StatusBadRequest && validationErrorKey(key) {
		status = http.StatusUnprocessableEntity
	}
	if status >= http.StatusInternalServerError {
		if isWriteRequest(r) {
			if server := serverFromRequest(r); server != nil && server.databaseSyncing(r.Context()) {
				writeDatabaseSyncError(w, r)
				return
			}
		}
	}
	message, ok := i18n.Resolve(r).Messages[key]
	if !ok {
		message = i18n.Resolve(r).Messages["error.unavailable"]
	}
	if apiResponseFormat(r) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "ERROR: %s: %s\n", apiErrorCode(status, key), message)
		return
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": apiErrorCode(status, key), "message": message})
}

func isWriteRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func writeDatabaseSyncError(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", "database_sync")
	w.Header().Set("Cache-Control", "no-store")
	if !isAPIPath(r.URL.Path) && apiResponseFormat(r) != "text" {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	message := i18n.Resolve(r).Messages["error.unavailable"]
	if message == "" {
		message = http.StatusText(http.StatusServiceUnavailable)
	}
	if apiResponseFormat(r) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "ERROR: MAINTENANCE: %s\n", message)
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"ok": false, "error": "MAINTENANCE", "message": message,
		"details": map[string]any{"reason": "database_sync"},
	})
}

func apiErrorCode(status int, key string) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnprocessableEntity:
		return "VALIDATION_FAILED"
	case http.StatusRequestTimeout:
		return "REQUEST_TIMEOUT"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusMethodNotAllowed:
		return "METHOD_NOT_ALLOWED"
	case http.StatusNotAcceptable:
		return "NOT_ACCEPTABLE"
	case http.StatusConflict:
		return "CONFLICT"
	case http.StatusRequestEntityTooLarge:
		return "CONTENT_TOO_LARGE"
	case http.StatusUnsupportedMediaType:
		return "UNSUPPORTED_MEDIA_TYPE"
	case http.StatusTooManyRequests:
		return "RATE_LIMITED"
	case http.StatusServiceUnavailable:
		return "MAINTENANCE"
	default:
		if status >= http.StatusInternalServerError {
			return "SERVER_ERROR"
		}
		return "BAD_REQUEST"
	}
}

func validationErrorKey(key string) bool {
	switch key {
	case "error.term_required", "error.invalid_matching", "error.entry_required", "error.invalid_pagination", "error.invalid_sort", "error.invalid_token_request":
		return true
	default:
		return false
	}
}

func securityHeaders(server *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		w.Header().Set("Origin-Agent-Cluster", "?1")
		settings := server.currentCORSSettings()
		headerValues := securityHeadersForProfile(settings.HeaderProfile)
		if settings.COOP != "" {
			headerValues.coop = settings.COOP
		}
		if settings.COEP != "" {
			headerValues.coep = settings.COEP
		}
		if settings.CORP != "" {
			headerValues.corp = settings.CORP
		}
		if settings.ReferrerPolicy != "" {
			headerValues.referrerPolicy = settings.ReferrerPolicy
		}
		w.Header().Set("Cross-Origin-Opener-Policy", headerValues.coop)
		w.Header().Set("Cross-Origin-Embedder-Policy", headerValues.coep)
		w.Header().Set("Cross-Origin-Resource-Policy", headerValues.corp)
		w.Header().Set("Permissions-Policy", "accelerometer=(), autoplay=(self), camera=(), display-capture=(), encrypted-media=(self), fullscreen=(self), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(self), picture-in-picture=(self), publickey-credentials-get=(self), screen-wake-lock=(), serial=(), storage-access=(self), usb=(), xr-spatial-tracking=()")
		w.Header().Set("Referrer-Policy", headerValues.referrerPolicy)
		setCSPHeader(w, r, server)
		setReportingHeaders(w, r, server)
		if settings.HSTSEnabled && server.httpsRequest(r) {
			hsts := "max-age=" + strconv.Itoa(settings.HSTSMaxAge)
			if settings.HSTSSubdomains {
				hsts += "; includeSubDomains"
			}
			if settings.HSTSPreload {
				hsts += "; preload"
			}
			w.Header().Set("Strict-Transport-Security", hsts)
		}
		next.ServeHTTP(w, r)
	})
}
