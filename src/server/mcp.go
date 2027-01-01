package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const mcpProtocolVersion = "2026-07-28"

type mcpRequest struct {
	JSONRPC string                     `json:"jsonrpc"`
	ID      json.RawMessage            `json:"id"`
	Method  string                     `json:"method"`
	Params  map[string]json.RawMessage `json:"params"`
	Meta    map[string]string          `json:"_meta"`
}

type mcpTool struct {
	Name        string
	Description string
	Path        string
	Parameters  []map[string]interface{}
	InputSchema map[string]interface{}
}

func (s *Server) mcpHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "Method not allowed"})
		return
	}
	if !s.mcpOriginAllowed(r) {
		writeMCPError(w, http.StatusForbidden, nil, -32002, "Origin is not allowed")
		return
	}
	if !s.mcpAuthorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeMCPError(w, http.StatusUnauthorized, nil, -32001, "Authentication required")
		return
	}
	request, err := readMCPRequest(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "BAD_REQUEST", "message": "Invalid MCP request"})
		return
	}
	if request.JSONRPC != "2.0" || request.Method == "" {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32600, "Invalid Request")
		return
	}
	protocol := r.Header.Get("MCP-Protocol-Version")
	if request.Method == "initialize" || protocol != mcpProtocolVersion {
		s.writeUnsupportedMCPVersion(w, request.ID)
		return
	}
	if len(request.ID) == 0 {
		writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid Request")
		return
	}
	if protocol == "" || request.Meta["io.modelcontextprotocol/protocolVersion"] != protocol || r.Header.Get("Mcp-Method") != request.Method {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
		return
	}
	switch request.Method {
	case "tools/list":
		s.writeMCPResult(w, request.ID, map[string]interface{}{"tools": s.mcpTools()})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(request.Params["name"], &params.Name); err != nil || params.Name == "" {
			writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params")
			return
		}
		if raw := request.Params["arguments"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &params.Arguments); err != nil {
				writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params")
				return
			}
		}
		if r.Header.Get("Mcp-Name") == "" || decodeMCPHeader(r.Header.Get("Mcp-Name")) != params.Name {
			writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
			return
		}
		tool, ok := s.mcpTool(params.Name)
		if !ok {
			writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found")
			return
		}
		s.callMCPTool(w, r, request.ID, tool, params.Arguments)
	default:
		writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found")
	}
}

func readMCPRequest(w http.ResponseWriter, r *http.Request) (mcpRequest, error) {
	var request mcpRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&request); err != nil {
		return request, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return request, errors.New("MCP request must contain one JSON value")
	}
	if raw := request.Params["_meta"]; len(raw) > 0 {
		var meta map[string]string
		if err := json.Unmarshal(raw, &meta); err == nil {
			request.Meta = meta
		}
	}
	return request, nil
}

func (s *Server) mcpAuthorized(r *http.Request) bool {
	if s.validOperatorBearerToken(r) {
		s.recordAuthAttempt("operator_token", "success")
		return true
	}
	credential := bearerCredential(r)
	if credential == "" {
		s.recordAuthAttempt("owner_token", "failed")
		return false
	}
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	if store == nil {
		s.recordAuthAttempt("owner_token", "failed")
		return false
	}
	_, err := s.validateOwnerTokenForAuth(r.Context(), store, credential)
	return err == nil
}

func (s *Server) mcpOriginAllowed(r *http.Request) bool {
	value := strings.TrimSpace(r.Header.Get("Origin"))
	if value == "" {
		return true
	}
	canonical, ok := canonicalCORSOrigin(value)
	if !ok {
		return false
	}
	origin, err := url.Parse(canonical)
	if err != nil {
		return false
	}
	settings := s.currentCORSSettings()
	domains := settings.PublicDomains
	if len(domains) == 0 {
		domains = s.PublicDomains
	}
	allowedOrigins := make(map[string]struct{})
	listenScheme := listenerScheme(settings.ListenPort)
	if settings.TLSOnly {
		listenScheme = "https"
	}
	for _, configured := range domains {
		host := configuredDomainHost(configured)
		if host == "" {
			continue
		}
		for _, candidate := range []string{
			listenerOrigin("https", host, 443),
			listenerOrigin(listenScheme, host, settings.ListenPort),
			listenerOrigin("https", host, settings.HTTPSListenPort),
		} {
			if candidate == "" {
				continue
			}
			if normalized, valid := canonicalCORSOrigin(candidate); valid {
				allowedOrigins[normalized] = struct{}{}
			}
		}
	}
	if settings.Policy != "" && settings.Policy != "*" {
		for _, item := range strings.Split(settings.Policy, ",") {
			item = strings.TrimSpace(item)
			if item == "" || item == "fqdn" || item == "remote" {
				continue
			}
			if normalized, valid := canonicalCORSOrigin(item); valid {
				allowedOrigins[normalized] = struct{}{}
			}
		}
	}
	for _, learned := range s.learnedOriginSnapshot() {
		if normalized, valid := canonicalCORSOrigin(learned); valid {
			allowedOrigins[normalized] = struct{}{}
		}
	}
	if len(domains) == 0 && nodeIdentityHost(origin.Hostname()) {
		for _, candidate := range []string{
			listenerOrigin(listenScheme, origin.Hostname(), settings.ListenPort),
			listenerOrigin("https", origin.Hostname(), settings.HTTPSListenPort),
		} {
			if normalized, valid := canonicalCORSOrigin(candidate); valid {
				allowedOrigins[normalized] = struct{}{}
			}
		}
	}
	if _, allowed := allowedOrigins[canonical]; allowed {
		return true
	}
	wildcard := s.GetWildcardDomain()
	if wildcard == "" {
		return false
	}
	base := strings.TrimPrefix(wildcard, "*.")
	host := strings.ToLower(origin.Hostname())
	if !strings.HasSuffix(host, "."+base) {
		return false
	}
	for configured := range allowedOrigins {
		allowed, parseErr := url.Parse(configured)
		if parseErr != nil || !strings.EqualFold(allowed.Hostname(), base) && !strings.HasSuffix(strings.ToLower(allowed.Hostname()), "."+base) {
			continue
		}
		candidate := allowed.Scheme + "://" + host
		if allowed.Port() != "" {
			candidate = allowed.Scheme + "://" + net.JoinHostPort(host, allowed.Port())
		}
		if normalized, valid := canonicalCORSOrigin(candidate); valid && normalized == canonical {
			return true
		}
	}
	return false
}

func listenerOrigin(scheme, host string, port int) string {
	if scheme == "" || host == "" {
		return ""
	}
	host = strings.Trim(host, "[]")
	if port <= 0 {
		return ""
	}
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

func listenerScheme(port int) string {
	if port == 443 {
		return "https"
	}
	return "http"
}

func (s *Server) mcpTools() []map[string]interface{} {
	tools := make([]map[string]interface{}, 0)
	for _, tool := range s.mcpToolDefinitions() {
		tools = append(tools, map[string]interface{}{
			"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema,
			"annotations": map[string]interface{}{"readOnlyHint": true},
		})
	}
	return tools
}

func (s *Server) mcpTool(name string) (mcpTool, bool) {
	for _, tool := range s.mcpToolDefinitions() {
		if tool.Name == name {
			return tool, true
		}
	}
	return mcpTool{}, false
}

func (s *Server) mcpToolDefinitions() []mcpTool {
	document := s.openapiDocument()
	paths, _ := document["paths"].(map[string]interface{})
	tools := make([]mcpTool, 0)
	for path, raw := range paths {
		item, _ := raw.(map[string]interface{})
		operation, _ := item["get"].(map[string]interface{})
		name, _ := operation["operationId"].(string)
		if operation["x-mcp-eligible"] != true || name == "" {
			continue
		}
		parameters, _ := operation["parameters"].([]map[string]interface{})
		properties := map[string]interface{}{}
		required := make([]string, 0)
		for _, parameter := range parameters {
			paramName, _ := parameter["name"].(string)
			if paramName == "" {
				continue
			}
			properties[paramName] = parameter["schema"]
			if parameter["required"] == true {
				required = append(required, paramName)
			}
		}
		description, _ := operation["summary"].(string)
		tools = append(tools, mcpTool{Name: name, Description: description, Path: path, Parameters: parameters, InputSchema: map[string]interface{}{"type": "object", "properties": properties, "required": required, "additionalProperties": false}})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools
}

func (s *Server) callMCPTool(w http.ResponseWriter, r *http.Request, id json.RawMessage, tool mcpTool, arguments map[string]any) {
	query := url.Values{}
	allowed := map[string]bool{}
	for _, parameter := range tool.Parameters {
		name, _ := parameter["name"].(string)
		allowed[name] = true
	}
	for name, value := range arguments {
		if !allowed[name] {
			writeMCPError(w, http.StatusBadRequest, id, -32602, "Invalid params")
			return
		}
		query.Set(name, fmt.Sprint(value))
	}
	target := tool.Path
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request = request.WithContext(context.WithValue(request.Context(), internalRequestContextKey{}, true))
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", r.Header.Get("Authorization"))
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, request)
	body := bytes.TrimSpace(response.Body.Bytes())
	if response.Code >= http.StatusBadRequest {
		s.writeMCPResult(w, id, map[string]interface{}{"content": []map[string]string{{"type": "text", "text": string(body)}}, "isError": true})
		return
	}
	var payload any
	if err := json.Unmarshal(body, &payload); err != nil {
		payload = json.RawMessage(body)
	}
	if envelope, ok := payload.(map[string]interface{}); ok {
		if data, exists := envelope["data"]; exists {
			payload = data
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte("null")
	}
	s.writeMCPResult(w, id, map[string]interface{}{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "structuredContent": payload, "isError": false})
}

func decodeMCPHeader(value string) string {
	const prefix = "=?base64?"
	if strings.HasPrefix(value, prefix) && strings.HasSuffix(value, "?=") {
		encoded := strings.TrimSuffix(strings.TrimPrefix(value, prefix), "?=")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			return string(decoded)
		}
	}
	return value
}

func (s *Server) writeUnsupportedMCPVersion(w http.ResponseWriter, id json.RawMessage) {
	writeMCPError(w, http.StatusBadRequest, id, -32000, "Unsupported protocol version; supported version: "+mcpProtocolVersion)
}

func (s *Server) writeMCPResult(w http.ResponseWriter, id json.RawMessage, result interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": id, "error": map[string]interface{}{"code": code, "message": message}})
}
