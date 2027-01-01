package remotelog

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const syslogQueueCapacity = 10000

type SyslogOptions struct {
	Address, Transport, AppName, Facility          string
	TLSVerifyPeer                                  bool
	TLSVerifyPeerSet                               bool
	TLSCAFile, TLSClientCertFile, TLSClientKeyFile string
	ConfigDir                                      string
	ForwardDebug                                   bool
	Secrets                                        []string
	OnDropped                                      func()
	OnWarning                                      func(string)
}

type syslogEvent struct {
	time  time.Time
	level string
	line  string
}

type Syslog struct {
	options   SyslogOptions
	address   string
	facility  int
	tlsConfig *tls.Config
	queue     chan syslogEvent
	closing   chan struct{}
	done      chan struct{}
	once      sync.Once
	dropped   atomic.Uint64
	warnMu    sync.Mutex
	lastWarn  time.Time
}

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

func NewSyslog(options SyslogOptions) (*Syslog, error) {
	options.Transport = strings.ToLower(strings.TrimSpace(options.Transport))
	if options.Transport == "" {
		options.Transport = "udp"
	}
	if options.Transport != "udp" && options.Transport != "tcp" && options.Transport != "tls" {
		return nil, errors.New("syslog transport must be udp, tcp, or tls")
	}
	if !options.TLSVerifyPeerSet {
		options.TLSVerifyPeer = true
	}
	address, err := syslogAddress(options.Address, options.Transport)
	if err != nil {
		return nil, err
	}
	facility, err := syslogFacility(options.Facility)
	if err != nil {
		return nil, err
	}
	if options.AppName == "" {
		options.AppName = "dict"
	}
	options.AppName = syslogToken(options.AppName, 48)
	if options.AppName == "" {
		return nil, errors.New("syslog app_name has no valid RFC 5424 characters")
	}
	var tlsConfig *tls.Config
	if options.Transport == "tls" {
		tlsConfig, err = syslogTLSConfig(options)
		if err != nil {
			return nil, err
		}
	}
	sink := &Syslog{
		options: options, address: address, facility: facility, tlsConfig: tlsConfig,
		queue: make(chan syslogEvent, syslogQueueCapacity), closing: make(chan struct{}), done: make(chan struct{}),
	}
	go sink.run()
	return sink, nil
}

func syslogAddress(address, transport string) (string, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return "", errors.New("enabled syslog requires an address")
	}
	if strings.HasPrefix(address, "/") {
		if transport == "tls" {
			return "", errors.New("TLS syslog does not support Unix socket paths")
		}
		if filepath.Clean(address) != address {
			return "", errors.New("syslog Unix socket path is not clean")
		}
		return address, nil
	}
	defaultPort := "514"
	if transport == "tls" {
		defaultPort = "6514"
	}
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		if host == "" || !validPort(port) {
			return "", errors.New("syslog address has an invalid host or port")
		}
		return net.JoinHostPort(host, port), nil
	}
	if ip := net.ParseIP(address); ip != nil {
		return net.JoinHostPort(address, defaultPort), nil
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
		if net.ParseIP(host) == nil {
			return "", errors.New("syslog bracketed address is not an IP literal")
		}
		return net.JoinHostPort(host, defaultPort), nil
	}
	if strings.Contains(address, ":") || strings.ContainsAny(address, "/?#@ \t") {
		return "", errors.New("syslog address must be host, host:port, or an absolute Unix socket path")
	}
	return net.JoinHostPort(address, defaultPort), nil
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port >= 1 && port <= 65535
}

func syslogFacility(value string) (int, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		value = "user"
	}
	if facility, ok := syslogFacilities[value]; ok {
		return facility, nil
	}
	facility, err := strconv.Atoi(value)
	if err != nil || facility < 0 || facility > 23 {
		return 0, errors.New("syslog facility must be a standard name or integer from 0 through 23")
	}
	return facility, nil
}

func syslogTLSConfig(options SyslogOptions) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.Trim(options.Address, "[]")}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(options.Address)); err == nil {
		config.ServerName = host
	}
	config.InsecureSkipVerify = !options.TLSVerifyPeer // #nosec G402 -- explicit operator setting; verification defaults to enabled.
	if options.TLSVerifyPeer {
		config.RootCAs = x509.NewCertPool()
		if options.TLSCAFile != "" {
			path, err := syslogTLSFile(options.ConfigDir, options.TLSCAFile, false)
			if err != nil {
				return nil, err
			}
			pem, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read syslog TLS CA file: %w", err)
			}
			if !config.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("syslog TLS CA file contains no certificates")
			}
		} else {
			config.RootCAs = nil
		}
	}
	if (options.TLSClientCertFile == "") != (options.TLSClientKeyFile == "") {
		return nil, errors.New("syslog mutual TLS requires both client certificate and key files")
	}
	if options.TLSClientCertFile != "" {
		certPath, err := syslogTLSFile(options.ConfigDir, options.TLSClientCertFile, false)
		if err != nil {
			return nil, err
		}
		keyPath, err := syslogTLSFile(options.ConfigDir, options.TLSClientKeyFile, true)
		if err != nil {
			return nil, err
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load syslog mutual TLS certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

func syslogTLSFile(configDir, configured string, private bool) (string, error) {
	if filepath.IsAbs(configured) || !filepath.IsLocal(configured) {
		return "", errors.New("syslog TLS files must be relative paths inside config_dir/ssl")
	}
	root, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", errors.New("resolve syslog TLS directory")
	}
	path := filepath.Join(root, configured)
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve syslog TLS file: %w", err)
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || !filepath.IsLocal(relative) {
		return "", errors.New("syslog TLS file resolves outside config_dir/ssl")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("syslog TLS path must be a regular file")
	}
	if private {
		if err := os.Chmod(resolved, 0600); err != nil {
			return "", fmt.Errorf("set syslog client key mode: %w", err)
		}
	}
	return resolved, nil
}

func syslogToken(value string, limit int) string {
	var builder strings.Builder
	for _, character := range value {
		if len(builder.String()) >= limit {
			break
		}
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("-_.", character) {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func (sink *Syslog) Write(data []byte) (int, error) {
	length := len(data)
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		level := remoteLogLevel(line)
		if (level == "debug" || level == "trace") && !sink.options.ForwardDebug {
			continue
		}
		for _, secret := range sink.options.Secrets {
			if secret != "" {
				line = strings.ReplaceAll(line, secret, "[REDACTED]")
			}
		}
		item := syslogEvent{time: time.Now(), level: level, line: line}
		select {
		case sink.queue <- item:
		default:
			sink.dropped.Add(1)
			if sink.options.OnDropped != nil {
				sink.options.OnDropped()
			}
			sink.warnDropped()
		}
	}
	return length, nil
}

func remoteLogLevel(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "{") {
		var event struct {
			Level string `json:"level"`
		}
		if json.Unmarshal([]byte(line), &event) == nil {
			switch strings.ToLower(event.Level) {
			case "error", "warn", "debug", "trace", "info":
				return strings.ToLower(event.Level)
			}
		}
	}
	lower := strings.ToLower(line)
	for _, level := range []string{"error", "warn", "debug", "trace", "info"} {
		if strings.HasPrefix(lower, level+":") || strings.Contains(lower, " "+level+":") {
			return level
		}
	}
	return "info"
}

func (sink *Syslog) warnDropped() {
	sink.warnMu.Lock()
	defer sink.warnMu.Unlock()
	if time.Since(sink.lastWarn) < time.Minute {
		return
	}
	sink.lastWarn = time.Now()
	if sink.options.OnWarning != nil {
		sink.options.OnWarning("remote syslog queue full; newest log events were dropped")
	}
}

func (sink *Syslog) run() {
	defer close(sink.done)
	for {
		select {
		case item := <-sink.queue:
			sink.send(item)
		case <-sink.closing:
			for {
				select {
				case item := <-sink.queue:
					sink.send(item)
				default:
					return
				}
			}
		}
	}
}

func (sink *Syslog) send(item syslogEvent) {
	message := sink.format(item)
	network := sink.options.Transport
	if strings.HasPrefix(sink.address, "/") {
		if network == "udp" {
			network = "unixgram"
		} else {
			network = "unix"
		}
	}
	for attempt := 0; attempt < 4; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var connection net.Conn
		var err error
		if sink.options.Transport == "tls" {
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			connection, err = tls.DialWithDialer(dialer, "tcp", sink.address, sink.tlsConfig)
		} else {
			connection, err = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, sink.address)
		}
		if err == nil {
			_ = connection.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if network == "udp" || network == "unixgram" {
				_, err = connection.Write([]byte(message))
			} else {
				frame := strconv.Itoa(len(message)) + " " + message
				_, err = io.WriteString(connection, frame)
			}
			_ = connection.Close()
		}
		cancel()
		if err == nil || network == "udp" || network == "unixgram" {
			return
		}
		if attempt < 3 {
			time.Sleep(time.Duration(1<<attempt) * 250 * time.Millisecond)
		}
	}
}

func (sink *Syslog) format(item syslogEvent) string {
	severity := map[string]int{"error": 3, "warn": 4, "info": 6, "debug": 7, "trace": 7}[item.level]
	priority := sink.facility*8 + severity
	hostname, _ := os.Hostname()
	hostname = syslogToken(hostname, 255)
	if hostname == "" {
		hostname = "-"
	}
	messageID := "DICT"
	structuredData := "[dict@32473 level=\"" + item.level + "\"]"
	message := strings.Map(func(character rune) rune {
		if character == '\n' || character == '\r' || character == 0 {
			return ' '
		}
		if character < 0x20 || character == 0x7f {
			return -1
		}
		return character
	}, item.line)
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s", priority, item.time.UTC().Format(time.RFC3339Nano), hostname, sink.options.AppName, os.Getpid(), messageID, structuredData, message)
}

func (sink *Syslog) Dropped() uint64 { return sink.dropped.Load() }

func (sink *Syslog) Close() {
	sink.once.Do(func() { close(sink.closing) })
	<-sink.done
}

func readSyslogFrame(reader *bufio.Reader) (string, error) {
	lengthText, err := reader.ReadString(' ')
	if err != nil {
		return "", err
	}
	length, err := strconv.Atoi(strings.TrimSpace(lengthText))
	if err != nil || length < 1 || length > 1<<20 {
		return "", errors.New("invalid RFC 6587 octet count")
	}
	message := make([]byte, length)
	if _, err := io.ReadFull(reader, message); err != nil {
		return "", err
	}
	return string(message), nil
}
