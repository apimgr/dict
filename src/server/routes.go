package server

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/go-chi/chi/v5"
)

type Route struct {
	Method      string
	Kind        string
	Path        string
	PathParams  any
	OperationID string
	Summary     string
	Class       string
	Auth        string
	Listed      bool
	Internal    bool
	DebugOnly   bool
	Request     any
	Response    any
	Primary     string
	Message     string
	Binary      string
	Handler     http.HandlerFunc
}

type databaseRoutePathParams struct {
	Database string `json:"database"`
}

type sourceRoutePathParams struct {
	Source string `json:"source"`
}

type reportRoutePathParams struct {
	Name string `json:"name"`
}

type securityReportPathParams struct {
	TrackingID string `json:"tracking_id"`
}

type blocklistRoutePathParams struct {
	ID string `json:"id"`
}

type geoIPRoutePathParams struct {
	Database string `json:"database"`
}

type tokenRoutePathParams struct {
	TokenID string `json:"token_id"`
}

type RouteRegistry struct {
	routes       []Route
	keys         map[string]struct{}
	operationIDs map[string]struct{}
	debugEnabled bool
}

func NewRouteRegistry(debugEnabled ...bool) *RouteRegistry {
	registry := &RouteRegistry{keys: make(map[string]struct{}), operationIDs: make(map[string]struct{})}
	if len(debugEnabled) > 0 {
		registry.debugEnabled = debugEnabled[0]
	}
	return registry
}

func (registry *RouteRegistry) Add(router chi.Router, route Route) error {
	if registry == nil || router == nil {
		return fmt.Errorf("route registry and router are required")
	}
	if route.Method == "" || route.Path == "" || route.OperationID == "" || route.Summary == "" || route.Handler == nil {
		return fmt.Errorf("route method, path, operation ID, summary, and handler are required")
	}
	if strings.ContainsAny(route.Summary, "\r\n") {
		return fmt.Errorf("route summary must be one line: %s", route.Path)
	}
	if route.Method != http.MethodGet && route.Method != http.MethodPost && route.Method != http.MethodPut && route.Method != http.MethodPatch && route.Method != http.MethodDelete {
		return fmt.Errorf("unsupported route method: %s", route.Method)
	}
	if route.Class == "" {
		route.Class = "standard"
	}
	if route.Class != "standard" && route.Class != "upload" && route.Class != "download" && route.Class != "stream" && route.Class != "job" {
		return fmt.Errorf("unsupported route class: %s", route.Class)
	}
	if err := validateRoutePathParams(route.Path, route.PathParams); err != nil {
		return fmt.Errorf("invalid path parameters for %s: %w", route.Path, err)
	}
	if route.Auth != "none" && route.Auth != "owner" && route.Auth != "operator" && route.Auth != "token" && route.Auth != "service" && route.Auth != "signed" {
		return fmt.Errorf("unsupported route auth type: %s", route.Auth)
	}
	if route.Kind != expectedRouteKind(route.Path) || route.Internal != (route.Kind == "internal") {
		return fmt.Errorf("route kind contradicts path or internal visibility: %s %s", route.Method, route.Path)
	}
	if route.DebugOnly && !route.Internal {
		return fmt.Errorf("debug-only route must be internal: %s %s", route.Method, route.Path)
	}
	key := strings.ToUpper(route.Method) + " " + route.Path
	if _, exists := registry.keys[key]; exists {
		return fmt.Errorf("duplicate route: %s", key)
	}
	if _, exists := registry.operationIDs[route.OperationID]; exists {
		return fmt.Errorf("duplicate route operation ID: %s", route.OperationID)
	}
	if route.Listed && (route.Internal || route.Auth == "operator" || route.Auth == "service") {
		return fmt.Errorf("internal or privileged route cannot be listed: %s", key)
	}
	registry.keys[key] = struct{}{}
	registry.operationIDs[route.OperationID] = struct{}{}
	if !route.DebugOnly || registry.debugEnabled {
		registry.routes = append(registry.routes, route)
		router.Method(strings.ToUpper(route.Method), route.Path, route.Handler)
	}
	return nil
}

func (s *Server) currentRouteRegistry() *RouteRegistry {
	s.routesMu.RLock()
	registry := s.routes
	s.routesMu.RUnlock()
	return registry
}

func expectedRouteKind(path string) string {
	if isMetricsRoute(path) {
		return "internal"
	}
	if strings.HasPrefix(path, "/server/tor/") {
		return "internal"
	}
	if strings.HasPrefix(path, "/server/i2p/") {
		return "internal"
	}
	if path == "/debug" || strings.HasPrefix(path, "/debug/") {
		return "internal"
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" || path == "/server/auth/oidc/{provider}/backchannel-logout" {
		return "api"
	}
	return "page"
}

func validateRoutePathParams(path string, schema any) error {
	names := make([]string, 0)
	for remaining := path; ; {
		start := strings.IndexByte(remaining, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(remaining[start+1:], '}')
		if end < 0 {
			return fmt.Errorf("unclosed path parameter")
		}
		name := remaining[start+1 : start+1+end]
		if name == "" || strings.ContainsAny(name, "{}") {
			return fmt.Errorf("invalid path parameter name")
		}
		for _, existing := range names {
			if existing == name {
				return fmt.Errorf("duplicate path parameter %q", name)
			}
		}
		names = append(names, name)
		remaining = remaining[start+1+end+1:]
	}
	if len(names) == 0 {
		if schema != nil {
			return fmt.Errorf("path parameter schema provided for a path without placeholders")
		}
		return nil
	}
	if schema == nil {
		return fmt.Errorf("path parameter schema is required")
	}
	typeOfSchema := reflect.TypeOf(schema)
	for typeOfSchema.Kind() == reflect.Pointer {
		typeOfSchema = typeOfSchema.Elem()
	}
	if typeOfSchema.Kind() != reflect.Struct {
		return fmt.Errorf("path parameter schema must be a struct")
	}
	fields := make(map[string]struct{}, typeOfSchema.NumField())
	for index := 0; index < typeOfSchema.NumField(); index++ {
		field := typeOfSchema.Field(index)
		if !field.IsExported() {
			return fmt.Errorf("path parameter schema contains an unexported field")
		}
		if field.Type.Kind() == reflect.Pointer || strings.Contains(field.Tag.Get("json"), "omitempty") {
			return fmt.Errorf("path parameter %s must be required", field.Name)
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			name = field.Name
		}
		fields[name] = struct{}{}
	}
	if len(fields) != len(names) {
		return fmt.Errorf("path parameter fields do not match placeholders")
	}
	for _, name := range names {
		if _, exists := fields[name]; !exists {
			return fmt.Errorf("path parameter %q has no schema field", name)
		}
	}
	return nil
}

func isMetricsRoute(path string) bool {
	if path == "/metrics" || strings.HasPrefix(path, "/metrics/") || path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") || path == "/server/metrics" {
		return true
	}
	_, suffix, found := strings.Cut(path, "/server/metrics")
	return found && (suffix == "" || strings.HasPrefix(suffix, "/"))
}

func (registry *RouteRegistry) Routes() []Route {
	if registry == nil {
		return nil
	}
	return append([]Route(nil), registry.routes...)
}

func (registry *RouteRegistry) Find(method, path string) (Route, bool) {
	if registry == nil {
		return Route{}, false
	}
	key := strings.ToUpper(method) + " " + path
	for _, route := range registry.routes {
		if strings.ToUpper(route.Method)+" "+route.Path == key {
			return route, true
		}
	}
	return Route{}, false
}

func (registry *RouteRegistry) Match(method, path string) (Route, bool) {
	if registry == nil {
		return Route{}, false
	}
	for _, route := range registry.routes {
		if strings.EqualFold(route.Method, method) && routePathMatches(route.Path, path) {
			return route, true
		}
	}
	return Route{}, false
}

func routePathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, patternPart := range patternParts {
		if strings.HasPrefix(patternPart, "{") && strings.HasSuffix(patternPart, "}") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if patternPart != pathParts[index] {
			return false
		}
	}
	return true
}
