package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/go-chi/chi/v5"
)

type cliBinary struct {
	path    string
	hash    string
	version string
}

var cliBinaryNamePattern = regexp.MustCompile(`^dict-cli-(linux|darwin|windows|freebsd)-(amd64|arm64)(\.exe)?$`)
var cliStableVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var cliTimestampBetaPattern = regexp.MustCompile(`^[0-9]{14}-beta$`)
var cliSemverBetaPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
var cliDevelVersionPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,12}$`)

func (s *Server) SetCLIBinarySettings(directory string, requireAuth bool, minimumVersion string) {
	directory = strings.TrimSpace(directory)
	if !filepath.IsAbs(directory) {
		directory = ""
	}
	minimumVersion = strings.TrimSpace(minimumVersion)
	s.cliBinaryMu.Lock()
	s.cliBinaryDir = filepath.Clean(directory)
	s.cliBinaryRequireAuth = requireAuth
	s.cliMinVersion = minimumVersion
	s.cliBinaryMu.Unlock()
}

func (s *Server) cliBinarySettings() (string, bool, string) {
	s.cliBinaryMu.RLock()
	directory, requireAuth, minimumVersion := s.cliBinaryDir, s.cliBinaryRequireAuth, s.cliMinVersion
	s.cliBinaryMu.RUnlock()
	return directory, requireAuth, minimumVersion
}

func (s *Server) publishedCLIBinaries() (map[string]map[string]string, map[string]cliBinary, string) {
	directory, _, minimum := s.cliBinarySettings()
	signature := cliDirectorySignature(directory, minimum)
	s.cliScanMu.Lock()
	defer s.cliScanMu.Unlock()
	if signature == s.cliScanSignature && s.cliScanVersions != nil && s.cliScanFiles != nil {
		return s.cliScanVersions, s.cliScanFiles, s.cliScanMinimumVersion
	}
	versions, files, minimumVersion := s.scanCLIBinaries(directory)
	s.cliScanSignature = signature
	s.cliScanVersions = versions
	s.cliScanFiles = files
	s.cliScanMinimumVersion = minimumVersion
	return versions, files, minimumVersion
}

func cliDirectorySignature(directory, minimum string) string {
	hash := sha256.New()
	_, _ = fmt.Fprintf(hash, "%s\n%s\n", directory, minimum)
	if directory == "" {
		return hex.EncodeToString(hash.Sum(nil))
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		_, _ = fmt.Fprintf(hash, "error:%s", err.Error())
		return hex.EncodeToString(hash.Sum(nil))
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			_, _ = fmt.Fprintf(hash, "%s:error:%s\n", entry.Name(), err.Error())
			continue
		}
		_, _ = fmt.Fprintf(hash, "%s:%d:%d:%d\n", entry.Name(), info.Size(), info.ModTime().UnixNano(), info.Mode())
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func (s *Server) scanCLIBinaries(directory string) (map[string]map[string]string, map[string]cliBinary, string) {
	versions := make(map[string]map[string]string)
	files := make(map[string]cliBinary)
	if directory == "" {
		return versions, files, s.validatedCLIMinimum("")
	}
	versionBytes, err := readSmallCLIFile(filepath.Join(directory, "version.txt"), 128)
	if err != nil {
		return versions, files, s.validatedCLIMinimum("")
	}
	version := strings.TrimSpace(string(versionBytes))
	versionFormat := cliVersionFormat(version)
	if versionFormat == "" {
		return versions, files, s.validatedCLIMinimum("")
	}
	hashLines, err := os.Open(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		return versions, files, s.validatedCLIMinimum(versionFormat)
	}
	defer func() { _ = hashLines.Close() }()
	checksums := make(map[string]string)
	scanner := bufio.NewScanner(io.LimitReader(hashLines, 1<<20))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == name {
			checksums[name] = strings.ToLower(fields[0])
		}
	}
	if scanner.Err() != nil {
		return versions, files, s.validatedCLIMinimum(versionFormat)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return versions, files, s.validatedCLIMinimum(versionFormat)
	}
	for _, entry := range entries {
		name := entry.Name()
		match := cliBinaryNamePattern.FindStringSubmatch(name)
		if match == nil || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			continue
		}
		if match[1] == "windows" && match[3] != ".exe" || match[1] != "windows" && match[3] != "" {
			continue
		}
		path := filepath.Join(directory, name)
		actualHash, err := hashRegularCLIFile(path)
		if err != nil {
			continue
		}
		declaredHash := checksums[name]
		if declaredHash == "" || actualHash != declaredHash {
			s.warnCLIBinary(name, declaredHash+":"+actualHash, "CLI binary checksum mismatch; not publishing %s")
			continue
		}
		platform := match[1] + "-" + match[2]
		versions[platform] = map[string]string{"version": version, "sha256": actualHash}
		files[name] = cliBinary{path: path, hash: actualHash, version: version}
	}
	return versions, files, s.validatedCLIMinimum(versionFormat)
}

func (s *Server) validatedCLIMinimum(publishedFormat string) string {
	_, _, minimum := s.cliBinarySettings()
	minimum = strings.TrimSpace(minimum)
	minimumFormat := cliVersionFormat(minimum)
	if minimum == "" {
		return ""
	}
	if minimumFormat == "" || publishedFormat != "" && minimumFormat != publishedFormat {
		s.warnCLIBinary("update.min_version.cli", minimum+":"+publishedFormat, "invalid update.cli_min_version for published CLI version; omitting it (%s)")
		return ""
	}
	return minimum
}

func readSmallCLIFile(path string, limit int64) ([]byte, error) {
	pathInfo, err := os.Lstat(path)
	if err != nil || !pathInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid CLI metadata file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) || info.Size() > limit {
		return nil, fmt.Errorf("invalid CLI metadata file")
	}
	return io.ReadAll(io.LimitReader(file, limit+1))
}

func hashRegularCLIFile(path string) (string, error) {
	pathInfo, err := os.Lstat(path)
	if err != nil || !pathInfo.Mode().IsRegular() {
		return "", fmt.Errorf("CLI artifact is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) {
		return "", fmt.Errorf("CLI artifact is not a regular file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *Server) warnCLIBinary(key, signature, message string) {
	s.cliWarningMu.Lock()
	if s.cliWarnings == nil {
		s.cliWarnings = make(map[string]string)
	}
	if s.cliWarnings[key] != signature {
		s.cliWarnings[key] = signature
		log.Printf("WARN: "+message, key)
	}
	s.cliWarningMu.Unlock()
}

func cliVersionFormat(value string) string {
	switch {
	case cliStableVersionPattern.MatchString(value):
		return "stable"
	case cliTimestampBetaPattern.MatchString(value):
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err == nil {
			return "timestamp-beta"
		}
		return ""
	case cliSemverBetaPattern.MatchString(value):
		return "semver-beta"
	case cliDevelVersionPattern.MatchString(value):
		return "devel"
	default:
		return ""
	}
}

func (s *Server) downloadCLIBinary(w http.ResponseWriter, r *http.Request) {
	_, requireAuth, _ := s.cliBinarySettings()
	if requireAuth {
		if !s.validOperatorBearerToken(r) {
			s.recordAuthAttempt("operator_token", "failed")
			w.Header().Set("WWW-Authenticate", "Bearer")
			apiError(w, r, http.StatusUnauthorized, "error.authentication_required")
			return
		}
		s.recordAuthAttempt("operator_token", "success")
	}
	name := chi.URLParam(r, "filename")
	if cliBinaryNamePattern.FindStringSubmatch(name) == nil || filepath.Base(name) != name {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	_, files, _ := s.publishedCLIBinaries()
	artifact, exists := files[name]
	if !exists {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	pathInfo, err := os.Lstat(artifact.path)
	if err != nil || !pathInfo.Mode().IsRegular() {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	file, err := os.Open(artifact.path)
	if err != nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil || hex.EncodeToString(hash.Sum(nil)) != artifact.hash {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	platform := strings.TrimSuffix(strings.TrimPrefix(name, "dict-cli-"), ".exe")
	s.appendRequestAudit(r, auditlog.Event{
		Name: "cli.update_started", Category: "cli", Severity: "info", Result: "success",
		Details: map[string]any{"platform": platform, "version": artifact.version, "ip": auditClientIdentity(r, s.currentCORSSettings())},
	})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, info.ModTime(), file)
}
