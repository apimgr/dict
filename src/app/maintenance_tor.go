package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/tor"
)

func runTorMaintenance(command string, settings config.Values, configDirectory, dataDirectory, suppliedToken, language string, stdout, stderr io.Writer) (resultErr error) {
	parts := strings.Fields(command)
	if len(parts) < 2 || parts[0] != "tor" {
		return usageError{message: "usage: --maintenance tor {status|validate|restart|regenerate|vanity start|vanity stop|vanity apply|import-keys}"}
	}
	operation := strings.Join(parts[1:], " ")
	method, endpoint, body, mutating, err := parseTorMaintenance(parts[1:])
	if err != nil {
		return usageError{message: err.Error()}
	}
	port := settings.Int("server.port", 80)
	if port < 1 || port > 65535 {
		port = 80
	}
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" {
		if parsed, parseErr := strconv.Atoi(envPort); parseErr == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}
	client := &http.Client{Timeout: 8 * time.Second}
	if !torServerAvailable(client, port) {
		if method == http.MethodGet && endpoint == "/server/tor/status" {
			return printTorOfflineStatus(stdout, dataDirectory)
		}
		if method == http.MethodPost && endpoint == "/server/tor/validate" {
			return printTorOfflineValidation(stdout, configDirectory, settings.String("tor.binary", ""))
		}
		return exitError{code: 69, err: errors.New(i18n.Text(language, "cli.tor.no_server"))}
	}
	if mutating {
		confirmed := false
		for _, part := range parts[1:] {
			if part == "--yes" || part == "-y" {
				confirmed = true
			}
		}
		if !confirmed && (strings.HasPrefix(operation, "regenerate") || strings.Contains(operation, " apply") || strings.HasPrefix(operation, "import-keys")) {
			if !terminalInputAvailable() {
				return errors.New("confirmation requires an interactive terminal or --yes")
			}
			if _, err := fmt.Fprint(stderr, "This action may permanently replace Tor keys. Type yes to continue: "); err != nil {
				return err
			}
			answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
			confirmed = strings.EqualFold(strings.TrimSpace(answer), "yes")
		}
		if strings.Contains(operation, "regenerate") || strings.Contains(operation, " apply") || strings.HasPrefix(operation, "import-keys") {
			if !confirmed {
				return errors.New("tor operation was not confirmed")
			}
			if body == nil {
				body = map[string]any{}
			}
			body["confirm"] = true
		}
	}
	token := strings.TrimSpace(suppliedToken)
	if token == "" && processIsRoot() {
		token = settings.String("server.operator_token", "")
	}
	if token == "" {
		return exitError{code: 77, err: errors.New("operator token is required; pass --token")}
	}
	var response *http.Response
	var requestErr error
	for _, host := range []string{"127.0.0.1", "::1"} {
		var payload io.Reader
		if body != nil {
			encoded, marshalErr := json.Marshal(body)
			if marshalErr != nil {
				return marshalErr
			}
			payload = bytes.NewReader(encoded)
		}
		request, requestCreateErr := http.NewRequest(method, "http://"+net.JoinHostPort(host, strconv.Itoa(port))+endpoint, payload)
		if requestCreateErr != nil {
			return requestCreateErr
		}
		request.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, requestErr = client.Do(request)
		if requestErr == nil {
			break
		}
	}
	if requestErr != nil {
		return exitError{code: 69, err: errors.New(i18n.Text(language, "cli.tor.no_server"))}
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil && resultErr == nil {
			resultErr = closeErr
		}
	}()
	if response.StatusCode == http.StatusNotFound {
		return exitError{code: 77, err: errors.New(i18n.Text(language, "cli.tor.token_rejected"))}
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if readErr != nil {
		return readErr
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("tor operation failed (%s): %s", response.Status, strings.TrimSpace(string(responseBody)))
	}
	_, err = fmt.Fprintln(stdout, strings.TrimSpace(string(responseBody)))
	return err
}

func parseTorMaintenance(args []string) (string, string, map[string]any, bool, error) {
	if len(args) == 1 && (args[0] == "status" || args[0] == "validate") {
		if args[0] == "status" {
			return http.MethodGet, "/server/tor/status", nil, false, nil
		}
		return http.MethodPost, "/server/tor/validate", nil, false, nil
	}
	if len(args) == 1 && args[0] == "restart" {
		return http.MethodPost, "/server/tor/restart", nil, true, nil
	}
	if len(args) == 1 && args[0] == "regenerate" {
		return http.MethodPost, "/server/tor/regenerate", map[string]any{}, true, nil
	}
	if len(args) >= 3 && args[0] == "vanity" && args[1] == "start" {
		body := map[string]any{"prefix": args[2]}
		for index := 3; index < len(args); index++ {
			if args[index] == "--workers" && index+1 < len(args) {
				workers, err := strconv.Atoi(args[index+1])
				if err != nil {
					return "", "", nil, false, errors.New("--workers must be an integer")
				}
				body["workers"] = workers
				index++
			}
		}
		return http.MethodPost, "/server/tor/vanity/start", body, true, nil
	}
	if len(args) == 2 && args[0] == "vanity" && args[1] == "stop" {
		return http.MethodPost, "/server/tor/vanity/stop", nil, true, nil
	}
	if len(args) >= 2 && args[0] == "vanity" && args[1] == "apply" {
		body := map[string]any{}
		for _, arg := range args[2:] {
			if !strings.HasPrefix(arg, "-") {
				body["address"] = arg
			}
		}
		return http.MethodPost, "/server/tor/vanity/apply", body, true, nil
	}
	if len(args) >= 2 && args[0] == "import-keys" {
		return http.MethodPost, "/server/tor/import-keys", map[string]any{"path": args[1]}, true, nil
	}
	return "", "", nil, false, errors.New("usage: --maintenance tor {status|validate|restart|regenerate|vanity start PREFIX [--workers N]|vanity stop|vanity apply [ADDRESS]|import-keys PATH}")
}

func torServerAvailable(client *http.Client, port int) bool {
	for _, host := range []string{"127.0.0.1", "::1"} {
		request, err := http.NewRequest(http.MethodGet, "http://"+net.JoinHostPort(host, strconv.Itoa(port))+"/server/healthz", nil)
		if err != nil {
			continue
		}
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusServiceUnavailable {
			return true
		}
	}
	return false
}

func printTorOfflineStatus(output io.Writer, dataDirectory string) error {
	address := ""
	if contents, err := os.ReadFile(filepath.Join(dataDirectory, "tor", "site", "hostname")); err == nil {
		address = strings.TrimSpace(string(contents))
	}
	data := map[string]any{"running": false, "version": "", "bootstrap_percent": 0, "circuit_established": false, "vanity": map[string]any{"state": "idle"}}
	if address != "" {
		data["onion_address"] = address
	}
	encoded, err := json.Marshal(map[string]any{"ok": true, "data": data})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, string(encoded))
	return err
}

func printTorOfflineValidation(output io.Writer, configDirectory, binary string) error {
	failures := tor.ValidateConfig(context.Background(), tor.Config{Enabled: true, Binary: binary, ConfigDir: configDirectory, DataDir: filepath.Join(configDirectory, "..", "data")})
	encoded, err := json.Marshal(map[string]any{"ok": true, "data": map[string]any{"valid": len(failures) == 0, "errors": failures}})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, string(encoded))
	return err
}

func terminalInputAvailable() bool { return terminal.IsTerminal(os.Stdin) }

func processIsRoot() bool { return os.Geteuid() == 0 }
