package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	commonhttputil "github.com/apimgr/dict/src/common/httputil"
)

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newBufferedResponse() *bufferedResponse {
	return &bufferedResponse{header: make(http.Header)}
}

func (w *bufferedResponse) Header() http.Header {
	return w.header
}

func (w *bufferedResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *bufferedResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func apiContentNegotiation(server *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAPIPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		originalPath := r.URL.Path
		request := r
		if strings.HasSuffix(originalPath, ".txt") {
			basePath := strings.TrimSuffix(originalPath, ".txt")
			if !textAliasAllowed(basePath) {
				apiError(w, r, http.StatusNotFound, "error.not_found")
				return
			}
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = basePath
			clone.URL = &urlCopy
			clone.Header = r.Header.Clone()
			clone.Header.Set("Accept", "text/plain")
			request = clone
		}
		if apiResponseFormat(request) != "text" || protocolAPIPath(request.URL.Path) {
			next.ServeHTTP(w, request)
			return
		}

		buffered := newBufferedResponse()
		next.ServeHTTP(buffered, request)
		if !strings.HasPrefix(strings.ToLower(buffered.header.Get("Content-Type")), "application/json") {
			copyBufferedResponse(w, buffered)
			return
		}
		var route Route
		if registry := server.currentRouteRegistry(); registry != nil {
			route, _ = registry.Find(request.Method, request.URL.Path)
		}
		body, err := serializeAPIText(buffered.body.Bytes(), route.Message, route.Primary, route.Method)
		if err != nil {
			copyBufferedResponse(w, buffered)
			return
		}
		copyHeaders(w.Header(), buffered.header)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(responseStatus(buffered.status))
		_, _ = io.WriteString(w, body)
	})
}

func frontendContentNegotiation(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || isAPIPath(r.URL.Path) || !frontendNegotiatedPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		switch frontendResponseFormat(r) {
		case "json":
			path, query, ok := frontendAPITwin(r.URL.Path, r.URL.Query())
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			clone := r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = path
			urlCopy.RawQuery = query.Encode()
			clone.URL = &urlCopy
			clone.Header = r.Header.Clone()
			clone.Header.Set("Accept", "application/json")
			next.ServeHTTP(w, clone)
			return
		case "text":
			buffered := newBufferedResponse()
			next.ServeHTTP(buffered, r)
			if !strings.HasPrefix(strings.ToLower(buffered.header.Get("Content-Type")), "text/html") {
				copyBufferedResponse(w, buffered)
				return
			}
			copyHeaders(w.Header(), buffered.header)
			w.Header().Del("Content-Length")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(responseStatus(buffered.status))
			_, _ = io.WriteString(w, commonhttputil.HTML2TextConverter(buffered.body.String(), 80))
			return
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func frontendNegotiatedPath(path string) bool {
	if path == "" || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/.well-known/") {
		return false
	}
	if strings.HasPrefix(path, "/dictionaries/") && strings.HasSuffix(path, "/source") {
		return true
	}
	switch path {
	case "/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml", "/favicon.ico", "/manifest.json", "/sw.js",
		"/server/tracking.js", "/server/security.txt", "/server/healthz.txt":
		return false
	}
	return !strings.Contains(path, ".")
}

func frontendResponseFormat(r *http.Request) string {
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

func frontendAPITwin(path string, query url.Values) (string, url.Values, bool) {
	if strings.HasPrefix(path, "/dictionaries/") && strings.HasSuffix(path, "/source") {
		source := strings.TrimSuffix(strings.TrimPrefix(path, "/dictionaries/"), "/source")
		query.Set("source", source)
		return "/api/" + apiVersion + "/sources", query, source != ""
	}
	apiPath := ""
	switch path {
	case "/":
		apiPath = "/api/" + apiVersion + "/homepage"
	case "/search":
		apiPath = "/api/" + apiVersion + "/definitions"
		if query.Get("strategy") != "" && query.Get("strategy") != "exact" {
			apiPath = "/api/" + apiVersion + "/matches"
		}
		if query.Get("q") != "" {
			query.Set("term", query.Get("q"))
			query.Del("q")
		}
	case "/dictionaries":
		apiPath = "/api/" + apiVersion + "/dictionaries"
	case "/entry":
		apiPath = "/api/" + apiVersion + "/entries"
	case "/server/about":
		apiPath = "/api/" + apiVersion + "/server/about"
	case "/server/contact":
		apiPath = "/api/" + apiVersion + "/server/contact"
	case "/server/help":
		apiPath = "/api/" + apiVersion + "/server/help"
	case "/server/help/mcp":
		apiPath = "/api/" + apiVersion + "/server/help/mcp"
	case "/server/privacy":
		apiPath = "/api/" + apiVersion + "/server/privacy"
	case "/server/dpo":
		apiPath = "/api/" + apiVersion + "/server/dpo"
	case "/server/terms":
		apiPath = "/api/" + apiVersion + "/server/terms"
	case "/server/healthz", "/healthz":
		apiPath = "/api/" + apiVersion + "/server/healthz"
	default:
		return "", query, false
	}
	return apiPath, query, true
}

func textAliasAllowed(path string) bool {
	if protocolAPIPath(path) || strings.Contains(path, "/sources/") {
		return false
	}
	return true
}

func protocolAPIPath(path string) bool {
	return path == "/api/mcp" || path == "/mcp" || strings.HasSuffix(path, "/server/mcp") || strings.HasSuffix(path, "/server/auth/check") || strings.Contains(path, "/graphql")
}

func copyBufferedResponse(w http.ResponseWriter, buffered *bufferedResponse) {
	copyHeaders(w.Header(), buffered.header)
	w.WriteHeader(responseStatus(buffered.status))
	_, _ = w.Write(buffered.body.Bytes())
}

func copyHeaders(destination, source http.Header) {
	for key, values := range source {
		destination[key] = append([]string(nil), values...)
	}
}

func responseStatus(status int) int {
	if status == 0 {
		return http.StatusOK
	}
	return status
}

type orderedJSONField struct {
	name  string
	value any
}

type orderedJSONObject []orderedJSONField

func serializeAPIText(data []byte, message, primary, method string) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeOrderedJSON(decoder)
	if err != nil {
		return "", err
	}
	if envelope, ok := value.(orderedJSONObject); ok {
		fields := objectFields(envelope)
		if okValue, exists := fields["ok"]; exists && okValue == false {
			code, _ := fields["error"].(string)
			text, _ := fields["message"].(string)
			return fmt.Sprintf("ERROR: %s: %s\n", code, text), nil
		}
		if okValue, exists := fields["ok"]; exists && okValue == true {
			if dataValue, exists := fields["data"]; exists {
				if message == "" {
					message = defaultTextMessage(method)
				}
				if rawMessage, ok := fields["message"].(string); ok && rawMessage != "" {
					message = rawMessage
				}
				return serializeDataValue(dataValue, message, primary), nil
			}
		}
	}
	if message == "" {
		message = defaultTextMessage(method)
	}
	return serializeDataValue(value, message, primary), nil
}

func defaultTextMessage(method string) string {
	switch method {
	case http.MethodGet:
		return "Retrieved successfully"
	case http.MethodPost:
		return "Created successfully"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	default:
		return "OK"
	}
}

func decodeOrderedJSON(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return token, nil
	}
	switch delimiter {
	case '{':
		object := make(orderedJSONObject, 0)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("JSON object key is not a string")
			}
			value, err := decodeOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			object = append(object, orderedJSONField{name: key, value: value})
		}
		_, err := decoder.Token()
		return object, err
	case '[':
		array := make([]any, 0)
		for decoder.More() {
			value, err := decodeOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		_, err := decoder.Token()
		return array, err
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func serializeDataValue(value any, message, primary string) string {
	if items, ok := value.([]any); ok {
		var body strings.Builder
		fmt.Fprintf(&body, "OK: %d items found\n", len(items))
		scalarItems := len(items) == 0 || isJSONScalar(items[0])
		for index, item := range items {
			if index > 0 && !scalarItems {
				body.WriteByte('\n')
			}
			if scalarItems {
				writeJSONScalar(&body, item)
			} else {
				writeOrderedValue(&body, "", item)
			}
		}
		return body.String()
	}
	if primary != "" {
		if object, ok := value.(orderedJSONObject); ok {
			for _, field := range object {
				if field.name == primary {
					return scalarText(field.value) + "\n"
				}
			}
		}
	}
	var body strings.Builder
	fmt.Fprintf(&body, "OK: %s\n", message)
	writeOrderedValue(&body, "", value)
	return body.String()
}

func writeOrderedValue(body *strings.Builder, prefix string, value any) {
	switch typed := value.(type) {
	case orderedJSONObject:
		for _, field := range typed {
			writeOrderedValue(body, joinTextPath(prefix, field.name), field.value)
		}
	case []any:
		if len(typed) > 0 && isJSONScalar(typed[0]) {
			parts := make([]string, len(typed))
			for index, item := range typed {
				parts[index] = scalarText(item)
			}
			fmt.Fprintf(body, "%s: %s\n", prefix, strings.Join(parts, ", "))
			return
		}
		for index, item := range typed {
			writeOrderedValue(body, fmt.Sprintf("%s.%d", prefix, index), item)
		}
	default:
		fmt.Fprintf(body, "%s: %s\n", prefix, scalarText(value))
	}
}

func objectFields(object orderedJSONObject) map[string]any {
	fields := make(map[string]any, len(object))
	for _, field := range object {
		fields[field.name] = field.value
	}
	return fields
}

func isJSONScalar(value any) bool {
	switch value.(type) {
	case nil, string, bool, json.Number:
		return true
	default:
		return false
	}
}

func scalarText(value any) string {
	if value == nil {
		return "<nil>"
	}
	return fmt.Sprint(value)
}

func writeJSONScalar(body *strings.Builder, value any) {
	_, _ = io.WriteString(body, scalarText(value)+"\n")
}
