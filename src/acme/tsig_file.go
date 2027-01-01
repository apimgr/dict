package acme

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var bindTSIGPattern = regexp.MustCompile(`(?is)^\s*key\s+"([^"]+)"\s*\{\s*algorithm\s+([^;]+);\s*secret\s+"([^"]+)";\s*\}\s*;?\s*$`)

// ImportTSIGFile reads an operator-owned BIND or certbot RFC 2136 key file.
func ImportTSIGFile(path string) (map[string]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("file unavailable")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("file is not regular")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("file unreadable")
	}
	if match := bindTSIGPattern.FindStringSubmatch(string(data)); len(match) == 4 {
		algorithm, err := normalizeTSIGAlgorithm(match[2])
		if err != nil {
			return nil, err
		}
		return map[string]string{
			"DNSUPDATE_TSIG_KEY":       match[1],
			"DNSUPDATE_TSIG_SECRET":    match[3],
			"DNSUPDATE_TSIG_ALGORITHM": algorithm,
		}, nil
	}
	values := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if strings.HasPrefix(key, "dns_rfc2136_") {
			values[key] = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("file unreadable")
	}
	name, nameOK := values["dns_rfc2136_name"]
	secret, secretOK := values["dns_rfc2136_secret"]
	server, serverOK := values["dns_rfc2136_server"]
	if !nameOK || !secretOK || !serverOK || name == "" || secret == "" || server == "" {
		return nil, errors.New("unknown format")
	}
	algorithm := values["dns_rfc2136_algorithm"]
	if algorithm == "" {
		return nil, errors.New("unsupported algorithm")
	}
	algorithm, err = normalizeTSIGAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	port := strings.TrimSpace(values["dns_rfc2136_port"])
	if port == "" {
		port = "53"
	}
	if number, parseErr := strconv.Atoi(port); parseErr != nil || number < 1 || number > 65535 {
		return nil, errors.New("invalid nameserver")
	}
	host := strings.Trim(strings.TrimSpace(server), "[]")
	if net.ParseIP(host) == nil && (strings.ContainsAny(host, " /\\\x00") || host == "") {
		return nil, errors.New("invalid nameserver")
	}
	nameserver := net.JoinHostPort(host, port)
	return map[string]string{
		"DNSUPDATE_TSIG_KEY":       name,
		"DNSUPDATE_TSIG_SECRET":    secret,
		"DNSUPDATE_TSIG_ALGORITHM": algorithm,
		"DNSUPDATE_NAMESERVER":     nameserver,
	}, nil
}

func normalizeTSIGAlgorithm(value string) (string, error) {
	algorithm := strings.ToLower(strings.TrimSpace(value))
	algorithm = strings.TrimSuffix(algorithm, ".")
	algorithm = strings.TrimPrefix(algorithm, "hmac-")
	switch algorithm {
	case "sha1", "sha224", "sha256", "sha384", "sha512":
		return "hmac-" + algorithm + ".", nil
	default:
		return "", fmt.Errorf("unsupported algorithm")
	}
}

// ResolveTSIGFilePath applies the configured relative ssl directory.
func ResolveTSIGFilePath(configDirectory, value string) string {
	if filepath.IsAbs(value) {
		return filepath.Clean(value)
	}
	return filepath.Join(configDirectory, "ssl", filepath.Clean(value))
}
