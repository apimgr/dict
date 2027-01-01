package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type formattedLineAppender interface {
	AppendLine(string) error
}

type rotatableLog interface {
	RotateIfNeeded(time.Time) error
}

type AccessLogger struct {
	access      formattedLineAppender
	errors      formattedLineAppender
	format      string
	custom      string
	errorFormat string
}

type accessLogRecord struct {
	IP        string `json:"ip"`
	Time      string `json:"time"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Bytes     int64  `json:"size"`
	UserAgent string `json:"ua"`
	RequestID string `json:"request_id"`
}

// RotateIfNeeded applies rotation to both HTTP access and error logs.
func (logger *AccessLogger) RotateIfNeeded(now time.Time) error {
	if logger == nil {
		return nil
	}
	var rotateErrors []error
	for _, writer := range []formattedLineAppender{logger.access, logger.errors} {
		if rotating, ok := writer.(rotatableLog); ok {
			if err := rotating.RotateIfNeeded(now); err != nil {
				rotateErrors = append(rotateErrors, err)
			}
		}
	}
	return errors.Join(rotateErrors...)
}

func NewAccessLogger(access, errorWriter formattedLineAppender, format, custom, errorFormat string) (*AccessLogger, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "apache"
	}
	switch format {
	case "apache", "apache_common", "nginx", "json", "custom":
	default:
		return nil, fmt.Errorf("unsupported access log format %q", format)
	}
	if format == "custom" && strings.TrimSpace(custom) == "" {
		return nil, errors.New("custom access log format is empty")
	}
	errorFormat = strings.ToLower(strings.TrimSpace(errorFormat))
	if errorFormat == "" {
		errorFormat = "text"
	}
	if errorFormat != "text" && errorFormat != "json" {
		return nil, fmt.Errorf("unsupported error log format %q", errorFormat)
	}
	return &AccessLogger{access: access, errors: errorWriter, format: format, custom: custom, errorFormat: errorFormat}, nil
}

func (logger *AccessLogger) write(request *http.Request, status int, size int64, duration time.Duration, requestID, remoteIP, host string) error {
	if logger == nil || logger.access == nil {
		return nil
	}
	now := time.Now()
	remoteIP = asciiLogValue(remoteIP)
	if remoteIP == "" {
		remoteIP = "-"
	}
	record := accessLogRecord{IP: remoteIP, Time: now.UTC().Format(time.RFC3339), Method: "-", Path: "-", Status: status, Bytes: size, UserAgent: "-", RequestID: asciiLogValue(requestID)}
	if record.RequestID == "" {
		record.RequestID = "-"
	}
	if request != nil {
		record.Method = asciiLogValue(request.Method)
		record.Path = asciiLogValue(request.URL.Path)
		record.UserAgent = asciiLogValue(request.UserAgent())
	}
	if record.Method == "" {
		record.Method = "-"
	}
	if record.Path == "" {
		record.Path = "/"
	}
	var line string
	switch logger.format {
	case "json":
		encoded, err := json.Marshal(record)
		if err != nil {
			return fmt.Errorf("encode access log record: %w", err)
		}
		line = string(encoded) + "\n"
	case "apache", "nginx":
		line = fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\" \"%s\"\n", record.IP, now.Format("02/Jan/2006:15:04:05 -0700"), quoteLogValue(record.Method), quoteLogValue(record.Path), protocolVersion(request), status, size, quoteLogValue(refererValue(request)), quoteLogValue(record.UserAgent), quoteLogValue(record.RequestID))
	case "apache_common":
		line = fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\"\n", record.IP, now.Format("02/Jan/2006:15:04:05 -0700"), quoteLogValue(record.Method), quoteLogValue(record.Path), protocolVersion(request), status, size, quoteLogValue(record.RequestID))
	case "custom":
		line = logger.customLine(request, record, now, duration, host)
	}
	if err := logger.access.AppendLine(line); err != nil {
		return fmt.Errorf("write HTTP access log: %w", err)
	}
	if logger.errors != nil && (status >= http.StatusInternalServerError || isHealthRequest(record.Path) && (status < http.StatusOK || status >= http.StatusMultipleChoices)) {
		errorLine := fmt.Sprintf("%s [ERROR] HTTP request returned status %d path=%s\n", now.Format(time.RFC3339), status, quoteLogValue(record.Path))
		if logger.errorFormat == "json" {
			encoded, err := json.Marshal(struct {
				Time    string `json:"time"`
				Level   string `json:"level"`
				Message string `json:"msg"`
				Path    string `json:"path"`
				Status  int    `json:"status"`
			}{now.UTC().Format(time.RFC3339), "ERROR", "HTTP request returned an error status", record.Path, status})
			if err != nil {
				return fmt.Errorf("encode HTTP error log: %w", err)
			}
			errorLine = string(encoded) + "\n"
		}
		if err := logger.errors.AppendLine(errorLine); err != nil {
			return fmt.Errorf("write HTTP error log: %w", err)
		}
	}
	return nil
}

func (logger *AccessLogger) customLine(request *http.Request, record accessLogRecord, now time.Time, duration time.Duration, host string) string {
	query := ""
	protocol := "-"
	referer := "-"
	tlsVersionName := ""
	if request != nil {
		query = redactQuery(request.URL.RawQuery)
		protocol = request.Proto
		referer = redactReferer(request.Referer())
		if request.TLS != nil {
			tlsVersionName = tlsVersion(request.TLS.Version)
		}
	}
	values := map[string]string{
		"time": now.Format("15:04:05"), "date": now.Format("2006-01-02"), "datetime": now.Format(time.RFC3339),
		"remote_ip": record.IP, "method": record.Method, "path": record.Path, "query": query,
		"status": strconv.Itoa(record.Status), "bytes": strconv.FormatInt(record.Bytes, 10),
		"latency": duration.String(), "latency_ms": strconv.FormatFloat(float64(duration)/float64(time.Millisecond), 'f', 3, 64),
		"user_agent": record.UserAgent, "referer": referer, "request_id": record.RequestID,
		"fqdn": host, "protocol": protocol, "tls_version": tlsVersionName, "country": "", "asn": "",
	}
	return ensureRequestID(strings.NewReplacer(customReplacements(values)...).Replace(logger.custom), record.RequestID)
}

func customReplacements(values map[string]string) []string {
	keys := []string{"time", "date", "datetime", "remote_ip", "method", "path", "query", "status", "bytes", "latency", "latency_ms", "user_agent", "referer", "request_id", "fqdn", "protocol", "tls_version", "country", "asn"}
	replacements := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		replacements = append(replacements, "{"+key+"}", asciiLogValue(values[key]))
	}
	return replacements
}

func ensureRequestID(line, requestID string) string {
	if requestID != "" && requestID != "-" && strings.Contains(line, requestID) {
		return line + "\n"
	}
	return line + " request_id=" + requestID + "\n"
}

func protocolVersion(request *http.Request) string {
	if request == nil || request.Proto == "" {
		return "-"
	}
	return asciiLogValue(request.Proto)
}

func refererValue(request *http.Request) string {
	if request == nil {
		return "-"
	}
	return asciiLogValue(redactReferer(request.Referer()))
}

func quoteLogValue(value string) string {
	value = asciiLogValue(value)
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	return value
}

func asciiLogValue(value string) string {
	var result strings.Builder
	for _, character := range value {
		if character < 0x20 || character > 0x7e || unicode.IsControl(character) {
			result.WriteByte('?')
			continue
		}
		result.WriteRune(character)
	}
	return result.String()
}

func redactReferer(value string) string {
	if value == "" {
		return "-"
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "[invalid]"
	}
	parsed.User = nil
	parsed.Fragment = ""
	if parsed.RawQuery != "" {
		parsed.RawQuery = redactQuery(parsed.RawQuery)
	}
	return parsed.String()
}

func redactQuery(value string) string {
	parsed, err := url.ParseQuery(value)
	if err != nil {
		return "[invalid]"
	}
	for key := range parsed {
		if sensitiveQueryKey(key) {
			parsed[key] = []string{"xxxxx"}
		}
	}
	return asciiLogValue(parsed.Encode())
}

func sensitiveQueryKey(key string) bool {
	var normalized strings.Builder
	for _, character := range strings.ToLower(key) {
		if character > 0x7f {
			return true
		}
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			normalized.WriteRune(character)
		}
	}
	name := normalized.String()
	for _, sensitive := range []string{
		"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
		"authorization", "auth", "bearer", "jwt", "credential", "credentials", "securityid",
		"key", "privatekey", "clientkey", "signingkey", "encryptionkey",
	} {
		if name == sensitive || strings.HasSuffix(name, sensitive) {
			return true
		}
	}
	return false
}

func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return ""
	}
}
