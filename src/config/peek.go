package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// StartupPeek contains only settings the startup sequence may read before the
// full configuration load.
type StartupPeek struct {
	Paths         PathOptions
	ServerPort    string
	ServerAddress string
	ServerPID     bool
	Daemonize     bool
	AuditGroup    string
	AuditFile     string
	DICTEnabled   bool
	DICTAddress   string
	DICTPort      int
	DNSKeyFile    string
	UpdateBranch  string
}

var startupPeekKeys = []string{
	"data.dir", "cache.dir", "logging.dir", "backup.dir",
	"server.port", "server.address", "server.pid_file", "server.daemonize",
	"logging.audit_log.group", "logging.audit_log.file",
	"dictd.enabled", "dictd.address", "dictd.port",
	"ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE",
	"update.branch",
}

// PeekStartup reads only the path, listener, PID, daemon, and audit keys
// permitted by PART 8 before normal configuration loading.
func PeekStartup(directory string, defaults Values) (StartupPeek, error) {
	return PeekStartupForMode(directory, defaults, true)
}

// PeekStartupForMode omits permission-only keys in user mode.
func PeekStartupForMode(directory string, defaults Values, systemMode bool) (StartupPeek, error) {
	result := StartupPeek{
		Paths: PathOptions{
			Data: defaults.String("data.dir", ""), Cache: defaults.String("cache.dir", ""),
			Log: defaults.String("logging.dir", ""), Backup: defaults.String("backup.dir", ""),
		},
		ServerPort:    defaults.String("server.port", "80"),
		ServerAddress: defaults.String("server.address", "[::]"),
		ServerPID:     defaults.Bool("server.pid_file", true),
		Daemonize:     defaults.Bool("server.daemonize", false),
		AuditGroup:    defaults.String("logging.audit_log.group", ""),
		AuditFile:     defaults.String("logging.audit_log.file", "audit.log"),
		DICTEnabled:   defaults.Bool("dictd.enabled", true),
		DICTAddress:   defaults.String("dictd.address", "[::]"),
		DICTPort:      defaults.Int("dictd.port", 2628),
		UpdateBranch:  defaults.String("update.branch", "stable"),
	}
	files, err := startupPeekFiles(directory)
	if err != nil {
		return StartupPeek{}, err
	}
	for _, path := range files {
		contents, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(contents, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			continue
		}
		for _, key := range startupPeekKeys {
			if !systemMode && (key == "logging.audit_log.group" || key == "logging.audit_log.file" || key == "ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE") {
				continue
			}
			node, err := peekNode(document.Content[0], key)
			if err != nil || node == nil || node.Tag == "!!null" || node.Kind != yaml.ScalarNode {
				continue
			}
			var value any
			if node.Decode(&value) != nil {
				continue
			}
			applyStartupPeek(&result, key, value)
		}
	}
	return result, nil
}

func startupPeekFiles(directory string) ([]string, error) {
	files := []string{filepath.Join(directory, "server.yml")}
	dropDirectory := filepath.Join(directory, "server.d")
	resolvedDirectory, err := filepath.EvalSymlinks(dropDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(resolvedDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml" {
			continue
		}
		files = append(files, filepath.Join(resolvedDirectory, name))
	}
	return files, nil
}

func peekNode(root *yaml.Node, dottedKey string) (*yaml.Node, error) {
	current := root
	for _, part := range strings.Split(dottedKey, ".") {
		if current.Kind != yaml.MappingNode {
			return nil, nil
		}
		var err error
		current, err = mappingValue(current, part)
		if err != nil || current == nil {
			return nil, err
		}
	}
	return current, nil
}

func applyStartupPeek(peek *StartupPeek, key string, value any) {
	switch key {
	case "data.dir", "cache.dir", "logging.dir", "backup.dir", "server.address", "logging.audit_log.group", "logging.audit_log.file", "dictd.address", "ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE", "update.branch":
		text, ok := value.(string)
		if !ok {
			return
		}
		switch key {
		case "data.dir":
			peek.Paths.Data = text
		case "cache.dir":
			peek.Paths.Cache = text
		case "logging.dir":
			peek.Paths.Log = text
		case "backup.dir":
			peek.Paths.Backup = text
		case "server.address":
			peek.ServerAddress = text
		case "logging.audit_log.group":
			peek.AuditGroup = text
		case "logging.audit_log.file":
			peek.AuditFile = text
		case "dictd.address":
			peek.DICTAddress = text
		case "ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE":
			peek.DNSKeyFile = text
		case "update.branch":
			branch := strings.ToLower(strings.TrimSpace(text))
			switch branch {
			case "stable", "beta", "devel", "daily", "rolling", "dev", "development":
				peek.UpdateBranch = branch
			}
		}
	case "server.port":
		text := strings.TrimSpace(fmt.Sprint(value))
		if _, _, err := ListenerPorts(text); err == nil {
			peek.ServerPort = text
		}
	case "server.pid_file", "server.daemonize", "dictd.enabled":
		fallback := false
		switch key {
		case "server.pid_file":
			fallback = peek.ServerPID
		case "dictd.enabled":
			fallback = peek.DICTEnabled
		}
		boolean, err := ParseBool(fmt.Sprint(value), fallback)
		if err != nil {
			return
		}
		switch key {
		case "server.pid_file":
			peek.ServerPID = boolean
		case "server.daemonize":
			peek.Daemonize = boolean
		case "dictd.enabled":
			peek.DICTEnabled = boolean
		}
	case "dictd.port":
		port, ok := value.(int)
		if !ok {
			if number, numberOK := value.(int64); numberOK {
				port, ok = int(number), true
			}
		}
		if ok && port >= 1 && port <= 65535 {
			peek.DICTPort = port
		}
	}
}
