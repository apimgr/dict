package server

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	swaggerdocs "github.com/apimgr/dict/src/swagger"
)

func (s *Server) openapiHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	document, err := s.servedOpenAPIDocument(locale.Meta.Language)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if _, ok := s.resolvedOrigin(r); ok {
		document["servers"] = []map[string]interface{}{{"url": s.BuildURL(r, "")}}
	} else {
		delete(document, "servers")
	}
	_ = json.NewEncoder(w).Encode(document)
}

func (s *Server) servedOpenAPIDocument(language string) (map[string]interface{}, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(swaggerdocs.OpenAPISnapshot(), &document); err != nil {
		return nil, err
	}
	live := s.openapiDocument(language)
	if info, ok := live["info"]; ok {
		document["info"] = info
	}
	copyLiveOperationMetadata(document, live)
	ensureCanonicalOpenAPIErrorResponses(document)
	filterServedOpenAPIOperations(document, s.openAPIMountConditionEnabled)
	return document, nil
}

func ensureCanonicalOpenAPIErrorResponses(document map[string]interface{}) {
	paths, _ := document["paths"].(map[string]interface{})
	for _, rawPath := range paths {
		operations, _ := rawPath.(map[string]interface{})
		for _, rawOperation := range operations {
			operation, _ := rawOperation.(map[string]interface{})
			if operation == nil {
				continue
			}
			responses, _ := operation["responses"].(map[string]interface{})
			if responses == nil {
				responses = make(map[string]interface{})
				operation["responses"] = responses
			}
			canonicalErrors := map[string]interface{}{
				"405": map[string]interface{}{
					"description": "Method not allowed",
					"headers":     map[string]interface{}{"Allow": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
				"429": map[string]interface{}{
					"description": "Per-client request limit exceeded",
					"headers":     map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
				"500": map[string]interface{}{
					"description": "Internal server error",
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
			}
			for code, response := range canonicalErrors {
				if _, exists := responses[code]; !exists {
					responses[code] = response
				}
			}
			operationID, _ := operation["operationId"].(string)
			for code, rawResponse := range responses {
				if len(code) != 3 || code[0] != '4' && code[0] != '5' {
					continue
				}
				if operationID == "postBrowserReport" && code == "429" {
					continue
				}
				response, _ := rawResponse.(map[string]interface{})
				if response == nil {
					continue
				}
				content, _ := response["content"].(map[string]interface{})
				if len(content) > 0 {
					continue
				}
				response["content"] = map[string]interface{}{
					"application/json": map[string]interface{}{
						"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"},
					},
				}
			}
		}
	}
}

func copyLiveOperationMetadata(document, live map[string]interface{}) {
	documentPaths, _ := document["paths"].(map[string]interface{})
	livePaths, _ := live["paths"].(map[string]interface{})
	for path, rawItem := range documentPaths {
		item, _ := rawItem.(map[string]interface{})
		liveItem, _ := livePaths[path].(map[string]interface{})
		for method, rawOperation := range item {
			operation, _ := rawOperation.(map[string]interface{})
			liveOperation, _ := liveItem[method].(map[string]interface{})
			for _, key := range []string{"summary", "description", "x-description", "x-text-primary", "x-text-message", "x-listed", "x-internal"} {
				if value, exists := liveOperation[key]; exists {
					operation[key] = value
				}
			}
		}
	}
}

func filterServedOpenAPIOperations(document map[string]interface{}, enabled func(string) bool) {
	paths, _ := document["paths"].(map[string]interface{})
	for path, rawItem := range paths {
		item, _ := rawItem.(map[string]interface{})
		for method, rawOperation := range item {
			operation, _ := rawOperation.(map[string]interface{})
			if listed, ok := operation["x-listed"].(bool); ok && !listed {
				delete(item, method)
				continue
			}
			if condition, ok := operation["x-mounted-when"].(string); ok && condition != "" && !enabled(condition) {
				delete(item, method)
				continue
			}
			delete(operation, "x-listed")
			delete(operation, "x-internal")
		}
		if len(item) == 0 {
			delete(paths, path)
		}
	}
}

func (s *Server) openAPIMountConditionEnabled(condition string) bool {
	switch condition {
	case "healthz.root_alias":
		return s.HealthzRootEnabled
	case "metric.enabled":
		settings, _ := s.metricsSnapshot()
		return settings.Enabled
	case "metric.root_alias":
		settings, _ := s.metricsSnapshot()
		return settings.Enabled && settings.RootEnabled
	default:
		return false
	}
}

func (s *Server) openapiDocument(languages ...string) map[string]interface{} {
	language := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		language = languages[0]
	}
	stringSchema := map[string]interface{}{"type": "string"}
	path := func(operationID, summary, field string, parameters []map[string]interface{}, response interface{}) map[string]interface{} {
		responses := map[string]interface{}{
			"200": map[string]interface{}{"description": "Successful response", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": response}}},
			"400": map[string]interface{}{"description": "Invalid request", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"422": map[string]interface{}{"description": "Request validation failed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"404": map[string]interface{}{"description": "Resource not found", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"405": map[string]interface{}{"description": "Method not allowed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"500": map[string]interface{}{"description": "Internal server error", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
		}
		operation := map[string]interface{}{
			"operationId": operationID, "summary": summary, "x-graphql-field": field,
			"parameters": parameters, "responses": responses,
		}
		if field != "-" {
			operation["x-mcp-eligible"] = true
		}
		return map[string]interface{}{"get": operation}
	}
	parameter := func(name string, required bool, description string) map[string]interface{} {
		return map[string]interface{}{"name": name, "in": "query", "required": required, "description": description, "schema": stringSchema}
	}
	integerParameter := func(name string, minimum, maximum, defaultValue int, description string) map[string]interface{} {
		schema := map[string]interface{}{"type": "integer", "minimum": minimum, "default": defaultValue}
		if maximum > 0 {
			schema["maximum"] = maximum
		}
		return map[string]interface{}{"name": name, "in": "query", "required": false, "description": description, "schema": schema}
	}
	listParameters := func(parameters []map[string]interface{}, sortFields []string) []map[string]interface{} {
		parameters = append(parameters, integerParameter("page", 1, 0, 1, "Page number, starting at 1"), integerParameter("limit", 1, 250, 250, "Items per page"))
		parameters = append(parameters,
			map[string]interface{}{"name": "sort", "in": "query", "required": false, "description": "Sort field", "schema": map[string]interface{}{"type": "string", "enum": sortFields}},
			map[string]interface{}{"name": "order", "in": "query", "required": false, "description": "Sort direction; requires sort", "schema": map[string]interface{}{"type": "string", "enum": []string{"asc", "desc"}}},
		)
		return parameters
	}
	arraySchema := func(ref string) map[string]interface{} {
		return map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/" + ref}}
	}
	envelopeSchema := func(data interface{}) map[string]interface{} {
		return map[string]interface{}{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]interface{}{"ok": map[string]interface{}{"type": "boolean", "const": true}, "data": data}}
	}
	listEnvelopeSchema := func(data interface{}) map[string]interface{} {
		schema := envelopeSchema(data)
		schema["required"] = []string{"ok", "data", "pagination"}
		schema["properties"].(map[string]interface{})["pagination"] = map[string]interface{}{"$ref": "#/components/schemas/Pagination"}
		return schema
	}
	publicPage := func(operationID, summary string) map[string]interface{} {
		field := strings.TrimPrefix(operationID, "get")
		field = strings.ToLower(field[:1]) + field[1:]
		return path(operationID, summary, field, []map[string]interface{}{parameter("lang", false, "Interface language code")}, map[string]interface{}{"$ref": "#/components/schemas/PublicPageEnvelope"})
	}
	textListPath := func(operationID, summary string, parameters []map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"get": map[string]interface{}{
			"operationId": operationID, "summary": summary, "x-graphql-field": "-",
			"parameters": parameters,
			"responses":  map[string]interface{}{"200": map[string]interface{}{"description": "Plain-text list response", "content": map[string]interface{}{"text/plain": map[string]interface{}{"schema": stringSchema}}}},
		}}
	}
	documentPath := func(operationID, summary string) map[string]interface{} {
		return map[string]interface{}{"get": map[string]interface{}{
			"operationId": operationID, "summary": summary, "x-graphql-field": "-",
			"responses": map[string]interface{}{"200": map[string]interface{}{"description": "OpenAPI JSON document", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}},
		}}
	}
	graphqlPath := func(getOperationID, postOperationID string) map[string]interface{} {
		graphqlResponse := map[string]interface{}{
			"200": map[string]interface{}{"description": "GraphQL response map", "content": map[string]interface{}{"application/graphql-response+json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/GraphQLResponse"}}}},
		}
		graphErrorResponse := func(description string) map[string]interface{} {
			return map[string]interface{}{"description": description, "content": map[string]interface{}{"application/graphql-response+json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/GraphQLResponse"}}}}
		}
		canonicalErrorResponse := func(description string) map[string]interface{} {
			return map[string]interface{}{"description": description, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
		}
		getResponses := map[string]interface{}{
			"200": graphqlResponse["200"],
			"400": graphErrorResponse("Malformed GraphQL-over-HTTP request, including invalid variables JSON"),
			"413": graphErrorResponse("GraphQL query exceeds the supported size"),
			"422": graphErrorResponse("GraphQL query parameter is required"),
			"401": canonicalErrorResponse("Authorization failure"),
			"429": map[string]interface{}{"description": "Rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}}, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
		}
		postResponses := map[string]interface{}{
			"200": graphqlResponse["200"],
			"400": graphErrorResponse("Malformed GraphQL-over-HTTP request"),
			"413": graphErrorResponse("GraphQL request body or query exceeds the supported size"),
			"415": graphErrorResponse("GraphQL POST requires application/json"),
			"401": canonicalErrorResponse("Authorization failure"),
			"429": map[string]interface{}{"description": "Rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}}, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
		}
		return map[string]interface{}{
			"get": map[string]interface{}{
				"operationId": getOperationID, "summary": "Execute read-only GraphQL query over GET", "x-graphql-field": "-",
				"parameters": []map[string]interface{}{
					{"name": "query", "in": "query", "required": true, "description": "GraphQL query (maximum 64 KiB)", "schema": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 65536}},
					parameter("variables", false, "JSON-encoded variables object"), parameter("operationName", false, "Named operation to execute"),
				},
				"responses": getResponses,
			},
			"post": map[string]interface{}{
				"operationId": postOperationID, "summary": "Execute GraphQL request", "x-graphql-field": "-",
				"requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "required": []string{"query"}, "properties": map[string]interface{}{"query": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 65536}, "variables": map[string]interface{}{"type": "object", "additionalProperties": true}, "operationName": map[string]interface{}{"type": "string"}}}}}},
				"responses":   postResponses,
			},
		}
	}
	mcpPath := func(operationID, summary string) map[string]interface{} {
		return map[string]interface{}{"post": map[string]interface{}{
			"operationId": operationID, "summary": summary, "x-graphql-field": "-",
			"requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "required": []string{"jsonrpc", "method"}, "properties": map[string]interface{}{"jsonrpc": stringSchema, "id": map[string]interface{}{}, "method": stringSchema, "params": map[string]interface{}{"type": "object", "additionalProperties": true}}}}}},
			"responses":   map[string]interface{}{"200": map[string]interface{}{"description": "JSON-RPC response", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}, "400": map[string]interface{}{"description": "Invalid protocol or request", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}, "401": map[string]interface{}{"description": "Bearer token required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}, "403": map[string]interface{}{"description": "Origin is not allowed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}, "404": map[string]interface{}{"description": "Method not found", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "additionalProperties": true}}}}, "405": map[string]interface{}{"description": "POST is required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}},
		}}
	}
	archivePath := map[string]interface{}{
		"get": map[string]interface{}{
			"operationId":     "getSourceArchive",
			"summary":         "Download original source archive",
			"x-graphql-field": "-",
			"parameters":      []map[string]interface{}{{"name": "source", "in": "path", "required": true, "schema": stringSchema}},
			"responses": map[string]interface{}{
				"200": map[string]interface{}{
					"description": "Original unchanged source archive in its source media type",
					"content": map[string]interface{}{
						"application/gzip": map[string]interface{}{"schema": map[string]interface{}{"type": "string", "format": "binary"}},
						"application/x-xz": map[string]interface{}{"schema": map[string]interface{}{"type": "string", "format": "binary"}},
					},
				},
				"404": map[string]interface{}{"description": "Source was not found", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			},
		},
	}
	healthAlias := path("getHealthAlias", "Read server health", "health", nil, map[string]interface{}{"$ref": "#/components/schemas/Health"})
	healthOperation := healthAlias["get"].(map[string]interface{})
	delete(healthOperation, "x-mcp-eligible")
	healthContent := map[string]interface{}{
		"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Health"}},
		"text/plain":       map[string]interface{}{"schema": stringSchema},
	}
	healthResponses := map[string]interface{}{
		"200": map[string]interface{}{"description": "Healthy or degraded server", "content": healthContent},
		"503": map[string]interface{}{"description": "Unhealthy, maintenance, or shutting down", "content": healthContent},
	}
	healthOperation["responses"] = healthResponses
	versionedHealth := path("getHealth", "Read server health", "health", nil, map[string]interface{}{"$ref": "#/components/schemas/Health"})
	versionedHealth["get"].(map[string]interface{})["responses"] = healthResponses
	contactTypeParameter := parameter("type", false, "Ordinary report form type: abuse, dmca, or privacy; a valid security_id selects the security form")
	contactTypeParameter["schema"] = map[string]interface{}{"type": "string", "enum": []string{"abuse", "dmca", "privacy"}}
	contactPath := path("getContactForm", "Read the stateful report form descriptor", "-", []map[string]interface{}{
		parameter("lang", false, "Interface language code"),
		contactTypeParameter,
		parameter("security_id", false, "Current or recently issued security report ID; a valid ID selects the security form, while an invalid ID falls back to the ordinary chooser or requested report type"),
	}, envelopeSchema(openAPISchemaForType(reflect.TypeOf(contactAPIData{}))))
	contactOperation := contactPath["get"].(map[string]interface{})
	contactOperation["responses"].(map[string]interface{})["503"] = map[string]interface{}{"description": "Form challenge storage is unavailable", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
	contactPath["post"] = map[string]interface{}{
		"operationId": "submitContactFormAPI", "summary": "Submit and confirm a report", "x-graphql-field": "-",
		"requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": openAPISchemaForType(reflect.TypeOf(contactSubmitRequest{}))}}},
		"responses": map[string]interface{}{
			"200": map[string]interface{}{"description": "Review details or confirmed success", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": openAPISchemaForType(reflect.TypeOf(contactSubmitResponse{}))}}},
			"400": map[string]interface{}{"description": "Malformed JSON or invalid JSON field types", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"413": map[string]interface{}{"description": "Request body exceeds the 256 KiB contact submission limit", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"422": map[string]interface{}{"description": "Missing, invalid, or unknown fields, invalid form or review token, or unconfirmed review", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"429": map[string]interface{}{"description": "Contact submission rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string", "pattern": "^[1-9][0-9]*$"}}}, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			"503": map[string]interface{}{"description": "Captcha storage or email delivery is unavailable", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
		},
	}
	securityOverviewPath := path("getSecurityOverview", "Read security reporting channels and policy", "securityOverview", nil, openAPISchemaForType(reflect.TypeOf(securityOverviewResponse{})))
	securityOverviewTextPath := textListPath("getSecurityOverviewText", "Read security reporting channels and policy as plain text", nil)
	securityPolicyPath := path("getSecurityPolicy", "Read the coordinated disclosure policy", "securityPolicy", nil, openAPISchemaForType(reflect.TypeOf(securityPolicyResponse{})))
	securityPolicyTextPath := textListPath("getSecurityPolicyText", "Read the coordinated disclosure policy as plain text", nil)
	securityThanksPath := path("getSecurityThanks", "Read public security acknowledgments", "securityThanks", nil, openAPISchemaForType(reflect.TypeOf(securityThanksResponse{})))
	securityThanksTextPath := textListPath("getSecurityThanksText", "Read public security acknowledgments as plain text", nil)
	paths := map[string]interface{}{
		"/api/autodiscover":                                    path("getAutodiscover", "Discover this server and its public origins", "autodiscover", nil, envelopeSchema(map[string]interface{}{"$ref": "#/components/schemas/Autodiscover"})),
		"/api/" + apiVersion:                                   path("getVersionedAPIRoot", "Read the current API discovery document", "versionedAPIRoot", nil, envelopeSchema(map[string]interface{}{"$ref": "#/components/schemas/Autodiscover"})),
		"/api/healthz":                                         healthAlias,
		"/api/swagger":                                         documentPath("getOpenAPIAlias", "Read the current OpenAPI document"),
		"/api/graphql":                                         graphqlPath("getCurrentGraphQL", "postCurrentGraphQL"),
		"/api/" + apiVersion + "/server/graphql":               graphqlPath("getVersionedGraphQL", "postVersionedGraphQL"),
		"/api/" + apiVersion + "/server/swagger":               documentPath("getVersionedOpenAPI", "Read the versioned OpenAPI document"),
		"/api/" + apiVersion + "/homepage":                     path("getHomepage", "Read localized homepage content", "homepage", []map[string]interface{}{parameter("lang", false, "Interface language code")}, map[string]interface{}{"$ref": "#/components/schemas/HomepageEnvelope"}),
		"/api/" + apiVersion + "/server/about":                 publicPage("getAboutPage", "Read the localized about page and source list"),
		"/api/" + apiVersion + "/server/help":                  publicPage("getHelpPage", "Read localized help and API examples"),
		"/api/" + apiVersion + "/server/help/mcp":              map[string]interface{}{"get": map[string]interface{}{"operationId": "getMCPHelp", "summary": "Read MCP connection help", "x-graphql-field": "mcpHelp", "parameters": []map[string]interface{}{parameter("lang", false, "Interface language code")}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "MCP connection help", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"enabled", "url", "aliases", "auth", "tools", "project"}, "properties": map[string]interface{}{"enabled": map[string]interface{}{"type": "boolean"}, "url": stringSchema, "aliases": arraySchema("MCPAlias"), "auth": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"scheme": stringSchema}}, "tools": arraySchema("MCPTool"), "project": stringSchema}})}}}}}},
		"/api/" + apiVersion + "/server/privacy":               publicPage("getPrivacyPage", "Read localized privacy disclosures"),
		"/api/" + apiVersion + "/server/terms":                 publicPage("getTermsPage", "Read localized service terms"),
		"/api/" + apiVersion + "/server/contact":               contactPath,
		"/api/" + apiVersion + "/server/security":              securityOverviewPath,
		"/api/" + apiVersion + "/server/security.txt":          securityOverviewTextPath,
		"/api/" + apiVersion + "/server/security/policy":       securityPolicyPath,
		"/api/" + apiVersion + "/server/security/policy.txt":   securityPolicyTextPath,
		"/api/" + apiVersion + "/server/security/thanks":       securityThanksPath,
		"/api/" + apiVersion + "/server/security/thanks.txt":   securityThanksTextPath,
		"/api/" + apiVersion + "/security/blocklists/{id}":     path("getBlocklistSourceStatus", "Read the operator blocklist source status", "-", nil, openAPISchemaForType(reflect.TypeOf(blocklistDetailResponse{}))),
		"/api/" + apiVersion + "/security/blocklists/{id}.txt": textListPath("getBlocklistSourceStatusText", "Read the operator blocklist source status as plain text", nil),
		"/api/" + apiVersion + "/geoip/{database}":             path("getGeoIPDatabaseStatus", "Read the operator GeoIP database status", "-", nil, openAPISchemaForType(reflect.TypeOf(geoIPDetailResponse{}))),
		"/api/" + apiVersion + "/geoip/{database}.txt":         textListPath("getGeoIPDatabaseStatusText", "Read the operator GeoIP database status as plain text", nil),
		"/api/" + apiVersion + "/dictionaries":                 path("listDictionaries", "List dictionaries and source licenses", "dictionaries", listParameters([]map[string]interface{}{parameter("language", false, "Filter by supported source language"), parameter("content_type", false, "Filter by lexical content type")}, []string{"key", "name", "version", "license"}), listEnvelopeSchema(arraySchema("Dictionary"))),
		"/api/" + apiVersion + "/dictionaries.txt":             textListPath("listDictionariesText", "List dictionaries and source licenses as plain text", listParameters([]map[string]interface{}{parameter("language", false, "Filter by supported source language"), parameter("content_type", false, "Filter by lexical content type")}, []string{"key", "name", "version", "license"})),
		"/api/" + apiVersion + "/sources":                      path("getDictionarySource", "Read one dictionary source record", "dictionarySource", []map[string]interface{}{parameter("source", true, "Stable source key or DICT database name")}, envelopeSchema(map[string]interface{}{"$ref": "#/components/schemas/Dictionary"})),
		"/api/" + apiVersion + "/sources.txt":                  textListPath("getDictionarySourceText", "Read one dictionary source record as plain text", []map[string]interface{}{parameter("source", true, "Stable source key or DICT database name")}),
		"/api/" + apiVersion + "/definitions":                  path("getDefinitions", "Find exact definitions", "definitions", listParameters([]map[string]interface{}{parameter("term", true, "Headword to define"), parameter("database", false, "Database name or *")}, []string{"database", "headword", "source", "license"}), listEnvelopeSchema(arraySchema("LexicalEntry"))),
		"/api/" + apiVersion + "/definitions.txt":              textListPath("getDefinitionsText", "Find exact definitions as plain text", listParameters([]map[string]interface{}{parameter("term", true, "Headword to define"), parameter("database", false, "Database name or *")}, []string{"database", "headword", "source", "license"})),
		"/api/" + apiVersion + "/matches":                      path("getMatches", "Match headwords using a DICT strategy", "matches", listParameters([]map[string]interface{}{parameter("term", true, "Search pattern"), parameter("database", false, "Database name or *"), parameter("strategy", false, "exact, prefix, substring, suffix, re, soundex, or lev")}, []string{"database"}), listEnvelopeSchema(arraySchema("MatchGroup"))),
		"/api/" + apiVersion + "/matches.txt":                  textListPath("getMatchesText", "Match headwords as plain text", listParameters([]map[string]interface{}{parameter("term", true, "Search pattern"), parameter("database", false, "Database name or *"), parameter("strategy", false, "exact, prefix, substring, suffix, re, soundex, or lev")}, []string{"database"})),
		"/api/" + apiVersion + "/entries":                      path("getEntries", "Retrieve exact entries", "entries", listParameters([]map[string]interface{}{parameter("database", true, "Database name"), parameter("headword", true, "Exact headword")}, []string{"database", "headword", "source", "license"}), listEnvelopeSchema(arraySchema("LexicalEntry"))),
		"/api/" + apiVersion + "/entries.txt":                  textListPath("getEntriesText", "Retrieve exact entries as plain text", listParameters([]map[string]interface{}{parameter("database", true, "Database name"), parameter("headword", true, "Exact headword")}, []string{"database", "headword", "source", "license"})),
		"/api/" + apiVersion + "/server/healthz":               versionedHealth,
		"/api/" + apiVersion + "/server/healthz.txt":           map[string]interface{}{"get": map[string]interface{}{"operationId": "getHealthText", "summary": "Read server health as plain text", "x-graphql-field": "-", "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Healthy or degraded server", "content": map[string]interface{}{"text/plain": map[string]interface{}{"schema": stringSchema}}}, "503": map[string]interface{}{"description": "Unhealthy, maintenance, or shutting down", "content": map[string]interface{}{"text/plain": map[string]interface{}{"schema": stringSchema}}}}}},
		"/api/" + apiVersion + "/server/mcp":                   mcpPath("postVersionedMCP", "Call the authenticated Model Context Protocol endpoint"),
		"/api/mcp":                                             mcpPath("postMCPAlias", "Call the authenticated Model Context Protocol endpoint"),
		"/mcp":                                                 mcpPath("postRootMCPAlias", "Call the authenticated Model Context Protocol endpoint"),
		"/api/" + apiVersion + "/sources/{source}/archive":     archivePath,
	}
	paths["/api/"+apiVersion+"/security/blocklists/{id}/refresh"] = map[string]interface{}{
		"post": map[string]interface{}{
			"operationId":     "refreshBlocklistSource",
			"summary":         "Force a blocklist source refresh",
			"x-graphql-field": "-",
			"responses": map[string]interface{}{
				"200": map[string]interface{}{"description": "Blocklist source refresh result", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": openAPISchemaForType(reflect.TypeOf(blocklistDetailResponse{}))}}},
				"400": map[string]interface{}{"description": "Unknown blocklist source", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"401": map[string]interface{}{"description": "Operator Bearer token required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"429": map[string]interface{}{"description": "Operator request rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": stringSchema}}},
			},
		},
	}
	authCheck := path("checkAPIToken", "Check a Bearer token without returning its value", "-", nil, envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"kind"}, "properties": map[string]interface{}{"kind": map[string]interface{}{"type": "string", "enum": []string{"operator", "owner"}}}}))
	authCheck["get"].(map[string]interface{})["responses"].(map[string]interface{})["401"] = map[string]interface{}{"description": "A valid Bearer token is required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
	authCheck["get"].(map[string]interface{})["responses"].(map[string]interface{})["429"] = map[string]interface{}{"description": "Authentication check rate limit exceeded", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
	authCheck["get"].(map[string]interface{})["responses"].(map[string]interface{})["503"] = map[string]interface{}{"description": "Owner token storage is unavailable", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
	paths["/api/"+apiVersion+"/server/auth/check"] = authCheck
	paths["/api/"+apiVersion+"/server/preferences/tokens/primary"] = map[string]interface{}{
		"post": map[string]interface{}{
			"operationId":     "issuePrimaryOwnerToken",
			"summary":         "Issue a primary owner token",
			"x-graphql-field": "-",
			"responses": map[string]interface{}{
				"201": map[string]interface{}{"description": "Primary owner token issued", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"owner_token"}, "properties": map[string]interface{}{"owner_token": map[string]interface{}{"type": "string", "pattern": "^own_[A-Za-z0-9]{32}$"}}})}}},
				"409": map[string]interface{}{"description": "A valid bearer token was already presented", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"429": map[string]interface{}{"description": "Strict rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": stringSchema}}},
				"500": map[string]interface{}{"description": "Token issuance failed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			},
		},
	}
	preferencesDataSchema := map[string]interface{}{"type": "object", "required": []string{"theme", "lang", "prefs"}, "properties": map[string]interface{}{"theme": map[string]interface{}{"type": "string", "enum": []string{"dark", "light", "auto"}}, "lang": stringSchema, "prefs": map[string]interface{}{"type": "object", "additionalProperties": stringSchema}}}
	preferencesUpdateRequestSchema := map[string]interface{}{"type": "object", "properties": map[string]interface{}{"theme": map[string]interface{}{"type": "string", "enum": []string{"dark", "light", "auto"}}, "lang": stringSchema}, "patternProperties": map[string]interface{}{"^" + preferenceCookiePrefix + "[a-z][a-z0-9_]{0,63}$": map[string]interface{}{"description": "Preference values are strings up to 64 characters; invalid or non-string values are ignored and returned in ignored."}}, "additionalProperties": map[string]interface{}{"description": "Unrecognized names and non-string values are ignored and returned in ignored."}}
	preferencesSyncSchema := map[string]interface{}{"type": "object", "required": []string{"theme", "lang", "prefs", "url", "code"}, "properties": map[string]interface{}{"theme": map[string]interface{}{"type": "string", "enum": []string{"dark", "light", "auto"}}, "lang": stringSchema, "prefs": map[string]interface{}{"type": "object", "additionalProperties": stringSchema}, "url": stringSchema, "code": stringSchema}}
	preferencesUpdateSchema := map[string]interface{}{"type": "object", "required": []string{"theme", "lang", "prefs", "applied", "ignored"}, "properties": map[string]interface{}{"theme": map[string]interface{}{"type": "string", "enum": []string{"dark", "light", "auto"}}, "lang": stringSchema, "prefs": map[string]interface{}{"type": "object", "additionalProperties": stringSchema}, "applied": map[string]interface{}{"type": "array", "items": stringSchema}, "ignored": map[string]interface{}{"type": "array", "items": stringSchema}, "consent_required": map[string]interface{}{"type": "boolean"}}}
	paths["/api/"+apiVersion+"/server/preferences"] = map[string]interface{}{
		"get":  path("getPreferences", "Read browser preferences", "-", nil, envelopeSchema(preferencesDataSchema))["get"],
		"post": map[string]interface{}{"operationId": "savePreferencesAPI", "summary": "Partially update browser preferences", "x-graphql-field": "-", "requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": preferencesUpdateRequestSchema}, "application/x-www-form-urlencoded": map[string]interface{}{"schema": preferencesUpdateRequestSchema}}}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Preferences updated", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(preferencesUpdateSchema)}}}, "400": map[string]interface{}{"description": "No supplied preference value was valid", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}}},
	}
	paths["/api/"+apiVersion+"/server/preferences/sync"] = path("exportPreferences", "Export browser preferences", "-", nil, envelopeSchema(preferencesSyncSchema))
	paths["/api/"+apiVersion+"/server/preferences/sync/import"] = path("importPreferencesAPI", "Import browser preferences", "-", []map[string]interface{}{parameter("code", false, "Portable preference code or full URL"), parameter("theme", false, "Theme preference"), parameter("lang", false, "Language preference")}, envelopeSchema(preferencesUpdateSchema))
	paths["/api/"+apiVersion+"/server/dpo"] = path("getDpo", "Read Data Protection Officer contact information", "dpo", nil, envelopeSchema(openAPISchemaForType(reflect.TypeOf(dpoResponse{}))))
	paths["/api/"+apiVersion+"/server/preferences/tokens/primary"].(map[string]interface{})["delete"] = map[string]interface{}{"operationId": "revokePrimaryOwnerToken", "summary": "Revoke the primary owner token and delete its owner", "x-graphql-field": "-", "security": []map[string][]string{{"BearerAuth": {}}}, "requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "required": []string{"confirm"}, "additionalProperties": false, "properties": map[string]interface{}{"confirm": map[string]interface{}{"type": "string", "pattern": "^[A-Za-z0-9]{4}$"}}}}}}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Owner revoked", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"tokens", "resources"}, "properties": map[string]interface{}{"tokens": map[string]interface{}{"type": "integer", "minimum": 1}, "resources": map[string]interface{}{"type": "integer", "minimum": 0}}})}}}, "400": map[string]interface{}{"description": "Typed confirmation did not match"}, "401": map[string]interface{}{"description": "A primary owner bearer token is required"}, "403": map[string]interface{}{"description": "Linked tokens cannot manage owners"}}}
	ownerTokenSchema := map[string]interface{}{
		"type":     "object",
		"required": []string{"id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status"},
		"properties": map[string]interface{}{
			"id": stringSchema, "name": stringSchema,
			"kind":         map[string]interface{}{"type": "string", "enum": []string{"primary", "linked"}},
			"scope":        map[string]interface{}{"type": "string", "enum": []string{"global", "read", "read-write"}},
			"token_masked": stringSchema,
			"created_at":   map[string]interface{}{"type": "string", "format": "date-time"},
			"last_used_at": map[string]interface{}{"type": "string", "format": "date-time", "nullable": true},
			"expires_at":   map[string]interface{}{"type": "string", "format": "date-time", "nullable": true},
			"status":       map[string]interface{}{"type": "string", "enum": []string{"active", "expired", "revoked"}},
		},
	}
	paths["/api/"+apiVersion+"/server/preferences/tokens"] = map[string]interface{}{
		"get": map[string]interface{}{
			"operationId":     "listOwnerTokens",
			"summary":         "List owner tokens without revealing token values",
			"x-graphql-field": "-",
			"security":        []map[string][]string{{"BearerAuth": {}}},
			"responses": map[string]interface{}{
				"200": map[string]interface{}{"description": "Masked owner-token metadata", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"primary", "linked", "max_linked"}, "properties": map[string]interface{}{"primary": ownerTokenSchema, "linked": map[string]interface{}{"type": "array", "items": ownerTokenSchema}, "max_linked": map[string]interface{}{"type": "integer", "minimum": 1}}})}}},
				"401": map[string]interface{}{"description": "A primary owner bearer token is required", "headers": map[string]interface{}{"WWW-Authenticate": map[string]interface{}{"schema": stringSchema}}, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"403": map[string]interface{}{"description": "Linked tokens cannot manage tokens", "headers": map[string]interface{}{"WWW-Authenticate": map[string]interface{}{"schema": stringSchema}}, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"500": map[string]interface{}{"description": "Token listing failed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			},
		},
		"post": map[string]interface{}{
			"operationId": "createLinkedOwnerToken", "summary": "Create a linked owner token", "x-graphql-field": "-",
			"security":    []map[string][]string{{"BearerAuth": {}}},
			"requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "required": []string{"name"}, "additionalProperties": false, "properties": map[string]interface{}{"name": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 64}, "scope": map[string]interface{}{"type": "string", "enum": []string{"read", "read-write"}, "default": "read-write"}, "expires": map[string]interface{}{"type": "string", "enum": []string{"never", "7d", "30d", "90d", "1y"}}, "expires_on": map[string]interface{}{"type": "string", "format": "date"}}}}}},
			"responses": map[string]interface{}{
				"201": map[string]interface{}{"description": "Linked token created; raw value is returned once", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status", "linked_token"}, "properties": map[string]interface{}{"id": stringSchema, "name": stringSchema, "kind": map[string]interface{}{"type": "string", "enum": []string{"linked"}}, "scope": map[string]interface{}{"type": "string", "enum": []string{"read", "read-write"}}, "token_masked": stringSchema, "created_at": map[string]interface{}{"type": "string", "format": "date-time"}, "last_used_at": map[string]interface{}{"type": "string", "format": "date-time", "nullable": true}, "expires_at": map[string]interface{}{"type": "string", "format": "date-time", "nullable": true}, "status": map[string]interface{}{"type": "string", "enum": []string{"active"}}, "linked_token": map[string]interface{}{"type": "string", "pattern": "^own_[A-Za-z0-9]{32}$"}}})}}},
				"400": map[string]interface{}{"description": "Invalid token request", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"401": map[string]interface{}{"description": "A primary owner bearer token is required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"403": map[string]interface{}{"description": "Linked tokens cannot manage tokens", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"409": map[string]interface{}{"description": "Token name exists or linked-token limit reached", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			},
		},
	}
	revealResponse := map[string]interface{}{"type": "object", "required": []string{"id", "name", "kind", "scope", "token_masked", "created_at", "last_used_at", "expires_at", "status"}, "properties": map[string]interface{}{"id": stringSchema, "name": stringSchema, "kind": map[string]interface{}{"type": "string", "enum": []string{"primary", "linked"}}, "scope": map[string]interface{}{"type": "string", "enum": []string{"global", "read", "read-write"}}, "token_masked": stringSchema, "created_at": map[string]interface{}{"type": "string", "format": "date-time"}, "last_used_at": map[string]interface{}{"type": "string", "format": "date-time", "nullable": true}, "expires_at": map[string]interface{}{"type": "string", "format": "date-time", "nullable": true}, "status": map[string]interface{}{"type": "string", "enum": []string{"active"}}, "owner_token": map[string]interface{}{"type": "string", "pattern": "^own_[A-Za-z0-9]{32}$"}, "linked_token": map[string]interface{}{"type": "string", "pattern": "^own_[A-Za-z0-9]{32}$"}}}
	revealOperation := func(operationID, summary string) map[string]interface{} {
		return map[string]interface{}{"post": map[string]interface{}{"operationId": operationID, "summary": summary, "x-graphql-field": "-", "security": []map[string][]string{{"BearerAuth": {}}}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Token value revealed after explicit authenticated action", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(revealResponse)}}}, "401": map[string]interface{}{"description": "A primary owner bearer token is required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}, "403": map[string]interface{}{"description": "Linked tokens cannot manage tokens", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}, "404": map[string]interface{}{"description": "Token was not found", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}}}}
	}
	paths["/api/"+apiVersion+"/server/preferences/tokens/primary/reveal"] = revealOperation("revealPrimaryOwnerToken", "Reveal the primary owner token")
	paths["/api/"+apiVersion+"/server/preferences/tokens/{token_id}/reveal"] = revealOperation("revealLinkedOwnerToken", "Reveal a linked owner token")
	paths["/api/"+apiVersion+"/server/preferences/tokens/primary/rotate"] = revealOperation("rotatePrimaryOwnerToken", "Rotate the primary owner token")
	paths["/api/"+apiVersion+"/server/preferences/tokens/{token_id}/rotate"] = revealOperation("rotateLinkedOwnerToken", "Rotate a linked owner token")
	paths["/api/"+apiVersion+"/server/preferences/tokens/{token_id}"] = map[string]interface{}{
		"patch":  map[string]interface{}{"operationId": "updateLinkedOwnerToken", "summary": "Rename a linked owner token or change its expiry", "x-graphql-field": "-", "security": []map[string][]string{{"BearerAuth": {}}}, "requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object", "minProperties": 1, "additionalProperties": false, "properties": map[string]interface{}{"name": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 64}, "expires": map[string]interface{}{"type": "string", "enum": []string{"never", "7d", "30d", "90d", "1y"}}, "expires_on": map[string]interface{}{"type": "string", "format": "date"}}}}}}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Updated linked token metadata", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(ownerTokenSchema)}}}, "400": map[string]interface{}{"description": "Invalid update", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}, "401": map[string]interface{}{"description": "A primary owner bearer token is required"}, "403": map[string]interface{}{"description": "Linked tokens cannot manage tokens"}, "404": map[string]interface{}{"description": "Token was not found"}, "409": map[string]interface{}{"description": "Token name already exists"}}},
		"delete": map[string]interface{}{"operationId": "revokeLinkedOwnerToken", "summary": "Revoke a linked owner token", "x-graphql-field": "-", "security": []map[string][]string{{"BearerAuth": {}}}, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Linked token revoked", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": envelopeSchema(map[string]interface{}{"type": "object", "required": []string{"id", "status"}, "properties": map[string]interface{}{"id": stringSchema, "status": map[string]interface{}{"type": "string", "const": "revoked"}}})}}}, "401": map[string]interface{}{"description": "A primary owner bearer token is required"}, "403": map[string]interface{}{"description": "Linked tokens cannot manage tokens"}, "404": map[string]interface{}{"description": "Token was not found"}}},
	}
	paths["/api/"+apiVersion+"/server/reports/{name}"] = map[string]interface{}{
		"post": map[string]interface{}{
			"operationId": "postBrowserReport", "summary": "Receive a browser security or compatibility report", "x-graphql-field": "-",
			"parameters":  []map[string]interface{}{{"name": "name", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string", "enum": []string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"}}}},
			"requestBody": map[string]interface{}{"required": true, "content": map[string]interface{}{"application/csp-report": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}}, "application/reports+json": map[string]interface{}{"schema": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object"}}}, "application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}}}},
			"responses": map[string]interface{}{
				"204": map[string]interface{}{"description": "Report accepted or silently discarded", "headers": map[string]interface{}{}},
				"404": map[string]interface{}{"description": "Unknown report name", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"405": map[string]interface{}{"description": "POST is required", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"415": map[string]interface{}{"description": "Unsupported report media type", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"429": map[string]interface{}{"description": "Per-IP report rate limit exceeded", "headers": map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}}},
			},
		},
	}
	basePaths := make([]string, 0, len(paths))
	for routePath := range paths {
		basePaths = append(basePaths, routePath)
	}
	for _, routePath := range basePaths {
		if !strings.HasPrefix(routePath, "/api/") || strings.HasSuffix(routePath, ".txt") || strings.HasSuffix(routePath, "/") || strings.Contains(routePath, "/graphql") || routePath == "/api/mcp" || strings.HasSuffix(routePath, "/server/mcp") || strings.Contains(routePath, "/sources/") || strings.HasSuffix(routePath, "/server/healthz") {
			continue
		}
		rawPath := paths[routePath]
		operations, ok := rawPath.(map[string]interface{})
		if !ok {
			continue
		}
		getOperation, ok := operations["get"].(map[string]interface{})
		if !ok || paths[routePath+".txt"] != nil {
			continue
		}
		textOperation := map[string]interface{}{
			"operationId":     getOperation["operationId"].(string) + "Text",
			"summary":         getOperation["summary"].(string) + " as plain text",
			"x-graphql-field": "-",
			"responses":       map[string]interface{}{"200": map[string]interface{}{"description": "Plain-text response", "content": map[string]interface{}{"text/plain": map[string]interface{}{"schema": stringSchema}}}},
		}
		if parameters, exists := getOperation["parameters"]; exists {
			textOperation["parameters"] = parameters
		}
		paths[routePath+".txt"] = map[string]interface{}{"get": textOperation}
		responses, ok := getOperation["responses"].(map[string]interface{})
		if !ok {
			continue
		}
		for _, rawResponse := range responses {
			response, ok := rawResponse.(map[string]interface{})
			if !ok {
				continue
			}
			content, ok := response["content"].(map[string]interface{})
			if !ok || content["application/json"] == nil {
				continue
			}
			content["text/plain"] = map[string]interface{}{"schema": stringSchema}
		}
	}
	for routePath, rawPath := range paths {
		if !strings.HasPrefix(routePath, "/api/") || strings.Contains(routePath, "/graphql") || routePath == "/api/mcp" || strings.HasSuffix(routePath, "/server/mcp") || strings.Contains(routePath, "/sources/") {
			continue
		}
		operations, ok := rawPath.(map[string]interface{})
		if !ok {
			continue
		}
		for _, rawOperation := range operations {
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				continue
			}
			responses, ok := operation["responses"].(map[string]interface{})
			if !ok {
				continue
			}
			for _, rawResponse := range responses {
				response, ok := rawResponse.(map[string]interface{})
				if !ok {
					continue
				}
				content, ok := response["content"].(map[string]interface{})
				if ok && content["application/json"] != nil {
					content["text/plain"] = map[string]interface{}{"schema": stringSchema}
				}
			}
		}
	}
	for _, item := range paths {
		operations, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		for _, rawOperation := range operations {
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				continue
			}
			responses, ok := operation["responses"].(map[string]interface{})
			if !ok {
				continue
			}
			for code, description := range map[string]string{"405": "Method not allowed", "422": "Request validation failed", "500": "Internal server error"} {
				if responses[code] == nil {
					responses[code] = map[string]interface{}{"description": description, "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}}
				}
			}
			operationID, _ := operation["operationId"].(string)
			if operationID != "postBrowserReport" && responses["429"] == nil {
				responses["429"] = map[string]interface{}{
					"description": "Per-client request limit exceeded",
					"headers":     map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				}
			}
		}
	}
	document := map[string]interface{}{
		"openapi": "3.1.0",
		"info":    map[string]interface{}{"title": "dict API", "version": apiVersion, "description": i18n.Text(language, "swagger.document.description")},
		"servers": []map[string]interface{}{{"url": "/"}},
		"paths":   paths,
		"components": map[string]interface{}{"schemas": map[string]interface{}{
			"GraphQLResponse":          map[string]interface{}{"type": "object", "additionalProperties": false, "properties": map[string]interface{}{"data": map[string]interface{}{"type": []string{"object", "null"}, "additionalProperties": true}, "errors": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/GraphQLError"}}, "extensions": map[string]interface{}{"type": "object", "additionalProperties": true}}, "anyOf": []map[string]interface{}{{"required": []string{"data"}}, {"required": []string{"errors"}}}},
			"GraphQLError":             map[string]interface{}{"type": "object", "required": []string{"message", "extensions"}, "properties": map[string]interface{}{"message": stringSchema, "locations": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object", "required": []string{"line", "column"}, "properties": map[string]interface{}{"line": map[string]interface{}{"type": "integer", "minimum": 1}, "column": map[string]interface{}{"type": "integer", "minimum": 1}}}}, "path": map[string]interface{}{"type": "array", "items": map[string]interface{}{"oneOf": []map[string]interface{}{{"type": "string"}, {"type": "integer", "minimum": 0}}}}, "extensions": map[string]interface{}{"type": "object", "required": []string{"code", "status"}, "properties": map[string]interface{}{"code": stringSchema, "status": map[string]interface{}{"type": "integer", "minimum": 400, "maximum": 599}}, "additionalProperties": true}}},
			"Pagination":               map[string]interface{}{"type": "object", "required": []string{"page", "limit", "total", "pages"}, "properties": map[string]interface{}{"page": map[string]interface{}{"type": "integer", "minimum": 1}, "limit": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 250}, "total": map[string]interface{}{"type": "integer", "minimum": 0}, "pages": map[string]interface{}{"type": "integer", "minimum": 0}}},
			"Error":                    map[string]interface{}{"type": "object", "required": []string{"ok", "error", "message"}, "properties": map[string]interface{}{"ok": map[string]interface{}{"type": "boolean", "const": false}, "error": map[string]interface{}{"type": "string", "enum": []string{"BAD_REQUEST", "VALIDATION_FAILED", "UNAUTHORIZED", "TOKEN_EXPIRED", "TOKEN_INVALID", "FORBIDDEN", "ACCOUNT_LOCKED", "CSRF_FAILED", "NOT_FOUND", "METHOD_NOT_ALLOWED", "NOT_ACCEPTABLE", "UNSUPPORTED_MEDIA_TYPE", "CONFLICT", "REQUEST_TIMEOUT", "CONTENT_TOO_LARGE", "RATE_LIMITED", "SERVER_ERROR", "MAINTENANCE"}}, "message": stringSchema, "details": map[string]interface{}{"type": "object", "additionalProperties": true}}},
			"Autodiscover":             map[string]interface{}{"type": "object", "required": []string{"name", "version", "api", "cli_versions", "urls"}, "properties": map[string]interface{}{"name": stringSchema, "version": stringSchema, "api": map[string]interface{}{"type": "object", "required": []string{"current_version"}, "properties": map[string]interface{}{"current_version": stringSchema}}, "onion": stringSchema, "i2p": stringSchema, "cli_versions": map[string]interface{}{"type": "object", "additionalProperties": map[string]interface{}{"type": "object", "additionalProperties": stringSchema}}, "cli_min_version": stringSchema, "urls": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string", "format": "uri"}}}},
			"HomepageEnvelope":         map[string]interface{}{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]interface{}{"ok": map[string]interface{}{"type": "boolean"}, "data": map[string]interface{}{"$ref": "#/components/schemas/Homepage"}}},
			"Homepage":                 map[string]interface{}{"type": "object", "required": []string{"title", "description", "badge", "lead_component", "actions", "stats", "sections"}, "properties": map[string]interface{}{"title": stringSchema, "description": stringSchema, "badge": map[string]interface{}{"oneOf": []map[string]interface{}{{"$ref": "#/components/schemas/HomepageBadge"}, {"type": "null"}}}, "lead_component": map[string]interface{}{"type": []string{"string", "null"}}, "actions": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageAction"}}, "stats": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageStat"}}, "sections": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageSection"}}}},
			"HomepageBadge":            map[string]interface{}{"type": "object", "required": []string{"label", "status"}, "properties": map[string]interface{}{"label": stringSchema, "status": map[string]interface{}{"type": "string", "enum": []string{"ok", "info", "warning", "neutral"}}}},
			"HomepageStat":             map[string]interface{}{"type": "object", "required": []string{"id", "label", "value"}, "properties": map[string]interface{}{"id": stringSchema, "label": stringSchema, "value": stringSchema}},
			"HomepageAction":           map[string]interface{}{"type": "object", "required": []string{"id", "label", "url", "primary"}, "properties": map[string]interface{}{"id": stringSchema, "label": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}, "primary": map[string]interface{}{"type": "boolean"}}},
			"HomepageSection":          map[string]interface{}{"type": "object", "required": []string{"id", "title", "description", "items"}, "properties": map[string]interface{}{"id": stringSchema, "title": stringSchema, "description": stringSchema, "items": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageItem"}}}},
			"HomepageItem":             map[string]interface{}{"type": "object", "required": []string{"id", "label", "url", "description"}, "properties": map[string]interface{}{"id": stringSchema, "label": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}, "description": stringSchema}},
			"PublicPageEnvelope":       map[string]interface{}{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]interface{}{"ok": map[string]interface{}{"type": "boolean"}, "data": map[string]interface{}{"$ref": "#/components/schemas/PublicPage"}}},
			"PublicPage":               map[string]interface{}{"type": "object", "required": []string{"page", "title", "sections", "sources", "extension"}, "properties": map[string]interface{}{"page": map[string]interface{}{"type": "string", "enum": []string{"about", "help", "privacy", "terms"}}, "title": stringSchema, "sections": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PageSection"}}, "sources": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PageSource"}}, "markdown": stringSchema, "html": stringSchema, "text": stringSchema, "extension": stringSchema, "summary": map[string]interface{}{"$ref": "#/components/schemas/PrivacySummary"}, "cookies": map[string]interface{}{"$ref": "#/components/schemas/PrivacyCookies"}, "data": map[string]interface{}{"$ref": "#/components/schemas/PrivacyData"}, "tracking": map[string]interface{}{"$ref": "#/components/schemas/PrivacyTracking"}, "retention": map[string]interface{}{"$ref": "#/components/schemas/PrivacyRetention"}, "third_party": map[string]interface{}{"$ref": "#/components/schemas/PrivacyThirdParty"}, "ccpa": map[string]interface{}{"$ref": "#/components/schemas/PrivacyCCPA"}, "content": map[string]interface{}{"$ref": "#/components/schemas/PrivacyPageContent"}}},
			"PrivacySummary":           map[string]interface{}{"type": "object", "required": []string{"data_stored_on_server", "data_sold", "user_control"}, "properties": map[string]interface{}{"data_stored_on_server": map[string]interface{}{"type": "boolean"}, "data_sold": map[string]interface{}{"type": "boolean"}, "user_control": map[string]interface{}{"type": "boolean"}}},
			"PrivacyCookieCategory":    map[string]interface{}{"type": "object", "required": []string{"enabled", "description"}, "properties": map[string]interface{}{"enabled": map[string]interface{}{"type": "boolean"}, "description": stringSchema}},
			"PrivacyCookies":           map[string]interface{}{"type": "object", "required": []string{"essential", "preferences", "analytics"}, "properties": map[string]interface{}{"essential": map[string]interface{}{"$ref": "#/components/schemas/PrivacyCookieCategory"}, "preferences": map[string]interface{}{"$ref": "#/components/schemas/PrivacyCookieCategory"}, "analytics": map[string]interface{}{"$ref": "#/components/schemas/PrivacyCookieCategory"}}},
			"PrivacySharing":           map[string]interface{}{"type": "object", "required": []string{"condition", "when", "data"}, "properties": map[string]interface{}{"condition": stringSchema, "when": stringSchema, "data": stringSchema}},
			"PrivacyData":              map[string]interface{}{"type": "object", "required": []string{"sold", "stored_on_server", "sharing"}, "properties": map[string]interface{}{"sold": map[string]interface{}{"type": "boolean"}, "stored_on_server": map[string]interface{}{"type": "boolean"}, "sharing": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PrivacySharing"}}}},
			"PrivacyTracking":          map[string]interface{}{"type": "object", "required": []string{"enabled", "type", "type_name"}, "properties": map[string]interface{}{"enabled": map[string]interface{}{"type": "boolean"}, "type": stringSchema, "type_name": stringSchema}},
			"PrivacyRetention":         map[string]interface{}{"type": "object", "required": []string{"period", "export_available", "deletion_available"}, "properties": map[string]interface{}{"period": stringSchema, "export_available": map[string]interface{}{"type": "boolean"}, "deletion_available": map[string]interface{}{"type": "boolean"}}},
			"PrivacyThirdPartyService": map[string]interface{}{"type": "object", "required": []string{"name", "purpose", "data_sent", "policy_url"}, "properties": map[string]interface{}{"name": stringSchema, "purpose": stringSchema, "data_sent": stringSchema, "policy_url": stringSchema}},
			"PrivacyThirdParty":        map[string]interface{}{"type": "object", "required": []string{"services"}, "properties": map[string]interface{}{"services": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PrivacyThirdPartyService"}}}},
			"PrivacyCCPA":              map[string]interface{}{"type": "object", "required": []string{"applicable", "opt_out_url", "user_opted_out"}, "properties": map[string]interface{}{"applicable": map[string]interface{}{"type": "boolean"}, "opt_out_url": map[string]interface{}{"type": "string", "format": "uri-reference"}, "user_opted_out": map[string]interface{}{"type": "boolean"}}},
			"PrivacyPageContent":       map[string]interface{}{"type": "object", "required": []string{"consent_message", "data_usage"}, "properties": map[string]interface{}{"consent_message": stringSchema, "data_usage": stringSchema}},
			"MCPAlias":                 map[string]interface{}{"type": "string", "format": "uri-reference"},
			"MCPTool":                  map[string]interface{}{"type": "object", "required": []string{"name", "description"}, "properties": map[string]interface{}{"name": stringSchema, "description": stringSchema}},
			"PageSection":              map[string]interface{}{"type": "object", "required": []string{"paragraphs", "items", "examples", "links"}, "properties": map[string]interface{}{"title": stringSchema, "paragraphs": map[string]interface{}{"type": "array", "items": stringSchema}, "items": map[string]interface{}{"type": "array", "items": stringSchema}, "examples": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PageExample"}}, "links": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/PageLink"}}}},
			"PageExample":              map[string]interface{}{"type": "object", "required": []string{"request"}, "properties": map[string]interface{}{"request": stringSchema, "description": stringSchema}},
			"PageLink":                 map[string]interface{}{"type": "object", "required": []string{"label", "url"}, "properties": map[string]interface{}{"label": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}}},
			"PageSource":               map[string]interface{}{"type": "object", "required": []string{"name", "description", "languages", "license", "url"}, "properties": map[string]interface{}{"name": stringSchema, "description": stringSchema, "languages": stringSchema, "license": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}}},
			"Health":                   map[string]interface{}{"type": "object", "required": []string{"project", "status", "version", "go_version", "build", "uptime", "mode", "db_type", "db_locality", "timestamp", "features", "checks", "stats"}, "properties": map[string]interface{}{"project": map[string]interface{}{"$ref": "#/components/schemas/HealthProject"}, "status": map[string]interface{}{"type": "string", "enum": []string{"healthy", "degraded", "unhealthy", "restart_required", "maintenance", "shutting_down"}}, "pending_restart": map[string]interface{}{"type": "boolean"}, "restart_reason": arraySchema("HealthString"), "degraded_reasons": arraySchema("HealthString"), "maintenance": map[string]interface{}{"$ref": "#/components/schemas/HealthMaintenance"}, "version": stringSchema, "go_version": stringSchema, "build": map[string]interface{}{"$ref": "#/components/schemas/HealthBuild"}, "uptime": stringSchema, "mode": stringSchema, "db_type": stringSchema, "db_locality": map[string]interface{}{"type": "string", "enum": []string{"local", "remote"}}, "timestamp": map[string]interface{}{"type": "string", "format": "date-time"}, "features": map[string]interface{}{"$ref": "#/components/schemas/HealthFeatures"}, "checks": map[string]interface{}{"type": "object", "additionalProperties": stringSchema}, "stats": map[string]interface{}{"$ref": "#/components/schemas/HealthStats"}}},
			"HealthString":             stringSchema,
			"HealthProject":            map[string]interface{}{"type": "object", "required": []string{"name", "tagline", "description"}, "properties": map[string]interface{}{"name": stringSchema, "tagline": stringSchema, "description": stringSchema}},
			"HealthBuild":              map[string]interface{}{"type": "object", "required": []string{"commit", "date"}, "properties": map[string]interface{}{"commit": stringSchema, "date": map[string]interface{}{"type": "string", "format": "date-time"}}},
			"HealthMaintenance":        map[string]interface{}{"type": "object", "required": []string{"reason", "message", "since", "self_healing"}, "properties": map[string]interface{}{"reason": stringSchema, "message": stringSchema, "since": map[string]interface{}{"type": "string", "format": "date-time"}, "self_healing": map[string]interface{}{"$ref": "#/components/schemas/HealthSelfHealing"}}},
			"HealthSelfHealing":        map[string]interface{}{"type": "object", "required": []string{"enabled", "exhausted", "attempts", "last_attempt", "next_attempt"}, "properties": map[string]interface{}{"enabled": map[string]interface{}{"type": "boolean"}, "exhausted": map[string]interface{}{"type": "boolean"}, "attempts": map[string]interface{}{"type": "integer", "minimum": 0}, "last_attempt": map[string]interface{}{"type": []string{"string", "null"}, "format": "date-time"}, "next_attempt": map[string]interface{}{"type": []string{"string", "null"}, "format": "date-time"}}},
			"HealthOverlay":            map[string]interface{}{"type": "object", "required": []string{"enabled", "running", "state", "status", "hostname"}, "properties": map[string]interface{}{"enabled": map[string]interface{}{"type": "boolean"}, "running": map[string]interface{}{"type": "boolean"}, "state": stringSchema, "status": stringSchema, "hostname": stringSchema, "provider": stringSchema}},
			"HealthFeatures":           map[string]interface{}{"type": "object", "required": []string{"geoip", "tor", "i2p"}, "properties": map[string]interface{}{"geoip": stringSchema, "tor": map[string]interface{}{"$ref": "#/components/schemas/HealthOverlay"}, "i2p": map[string]interface{}{"$ref": "#/components/schemas/HealthOverlay"}}},
			"HealthStats":              map[string]interface{}{"type": "object", "required": []string{"requests_total", "requests_24h", "active_connections"}, "properties": map[string]interface{}{"requests_total": map[string]interface{}{"type": "integer", "format": "uint64", "minimum": 0}, "requests_24h": map[string]interface{}{"type": "integer", "format": "uint64", "minimum": 0}, "active_connections": map[string]interface{}{"type": "integer", "format": "uint64", "minimum": 1}}},
			"Dictionary":               map[string]interface{}{"type": "object", "required": []string{"key", "name", "description", "languages", "content_types", "publisher", "attribution", "version", "license", "license_url", "origin", "retrieved", "modifications", "archive_url"}, "properties": map[string]interface{}{"key": stringSchema, "name": stringSchema, "description": stringSchema, "languages": map[string]interface{}{"type": "array", "items": stringSchema}, "content_types": map[string]interface{}{"type": "array", "items": stringSchema}, "publisher": stringSchema, "attribution": stringSchema, "version": stringSchema, "license": stringSchema, "license_url": stringSchema, "origin": stringSchema, "retrieved": stringSchema, "modifications": stringSchema, "archive_url": map[string]interface{}{"type": "string", "format": "uri-reference"}}},
			"LexicalEntry":             map[string]interface{}{"type": "object", "required": []string{"database", "headword", "text", "source", "license", "attribution"}, "properties": map[string]interface{}{"database": stringSchema, "headword": stringSchema, "text": stringSchema, "source": stringSchema, "license": stringSchema, "attribution": stringSchema}},
			"MatchGroup":               map[string]interface{}{"type": "object", "required": []string{"database", "matches"}, "properties": map[string]interface{}{"database": stringSchema, "matches": map[string]interface{}{"type": "array", "items": stringSchema}}},
		}},
	}
	paths["/api/"+apiVersion+"/cli/binaries/{filename}"] = map[string]interface{}{
		"get": map[string]interface{}{
			"operationId":        "downloadCLIBinary",
			"summary":            "Download a checksum-verified CLI binary",
			"x-graphql-field":    "-",
			"x-auth-conditional": "Bearer when cli.binary_download.require_auth is true",
			"responses": map[string]interface{}{
				"200": map[string]interface{}{"description": "Verified CLI binary"},
				"401": map[string]interface{}{"description": "Operator Bearer token required when configured", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"404": map[string]interface{}{"description": "CLI binary not found or checksum verification failed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
				"500": map[string]interface{}{"description": "Binary verification failed", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}}},
			},
		},
	}
	if registry := s.currentRouteRegistry(); registry != nil {
		for _, route := range registry.Routes() {
			if route.Kind != "api" {
				continue
			}
			pathItem, ok := paths[route.Path].(map[string]interface{})
			if !ok {
				pathItem = make(map[string]interface{})
				paths[route.Path] = pathItem
			}
			method := strings.ToLower(route.Method)
			operation, ok := pathItem[method].(map[string]interface{})
			if !ok {
				operation = map[string]interface{}{
					"operationId":     route.OperationID,
					"summary":         route.Summary,
					"x-graphql-field": "-",
					"parameters":      []map[string]interface{}{},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "Successful response"},
						"400": map[string]interface{}{"description": "Invalid request"},
						"422": map[string]interface{}{"description": "Request validation failed"},
						"404": map[string]interface{}{"description": "Resource not found"},
						"405": map[string]interface{}{"description": "Method not allowed"},
						"500": map[string]interface{}{"description": "Internal server error"},
					},
				}
				pathItem[method] = operation
			}
			operation["operationId"] = route.OperationID
			operation["summary"] = route.Summary
			operation["x-listed"] = route.Listed
			operation["x-internal"] = route.Internal
			if route.Primary != "" {
				operation["x-text-primary"] = route.Primary
			}
			if route.Message != "" {
				operation["x-text-message"] = route.Message
			}
			if route.Auth == "token" || route.Auth == "owner" || route.Auth == "operator" || route.Auth == "service" {
				operation["security"] = []map[string][]string{{"BearerAuth": {}}}
			}
			if route.Request != nil && !strings.HasSuffix(route.Path, ".txt") {
				applyOpenAPIRequestSchema(operation, route.Method, route.Request)
			}
			if route.Response != nil && !strings.HasSuffix(route.Path, ".txt") {
				responses, _ := operation["responses"].(map[string]interface{})
				if responses == nil {
					responses = make(map[string]interface{})
					operation["responses"] = responses
				}
				success, _ := responses["200"].(map[string]interface{})
				if success == nil {
					success = map[string]interface{}{"description": "Successful response"}
					responses["200"] = success
				}
				content, _ := success["content"].(map[string]interface{})
				if content == nil {
					content = make(map[string]interface{})
					success["content"] = content
				}
				jsonContent, _ := content["application/json"].(map[string]interface{})
				if jsonContent == nil {
					jsonContent = make(map[string]interface{})
					content["application/json"] = jsonContent
				}
				jsonContent["schema"] = openAPISchemaForType(reflect.TypeOf(route.Response))
			}
			if route.Binary != "" {
				responses, _ := operation["responses"].(map[string]interface{})
				if responses == nil {
					responses = make(map[string]interface{})
					operation["responses"] = responses
				}
				success, _ := responses["200"].(map[string]interface{})
				if success == nil {
					success = map[string]interface{}{"description": "Successful binary response"}
					responses["200"] = success
				}
				success["content"] = map[string]interface{}{route.Binary: map[string]interface{}{
					"schema": map[string]interface{}{"type": "string", "format": "binary"},
				}}
			}
			if route.PathParams != nil {
				parameters, _ := operation["parameters"].([]map[string]interface{})
				filtered := make([]map[string]interface{}, 0, len(parameters))
				for _, parameter := range parameters {
					if parameter["in"] != "path" {
						filtered = append(filtered, parameter)
					}
				}
				params := reflect.TypeOf(route.PathParams)
				if params.Kind() == reflect.Pointer {
					params = params.Elem()
				}
				for index := 0; index < params.NumField(); index++ {
					field := params.Field(index)
					name := strings.Split(field.Tag.Get("json"), ",")[0]
					if name == "" {
						name = field.Name
					}
					filtered = append(filtered, map[string]interface{}{"name": name, "in": "path", "required": true, "schema": openAPISchemaForType(field.Type)})
				}
				operation["parameters"] = filtered
			}
			if !strings.HasPrefix(route.Path, "/api/"+apiVersion+"/server/reports/") {
				responses, _ := operation["responses"].(map[string]interface{})
				if responses == nil {
					responses = make(map[string]interface{})
					operation["responses"] = responses
				}
				if _, exists := responses["429"]; !exists {
					responses["429"] = map[string]interface{}{
						"description": "Per-client request limit exceeded",
						"headers":     map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
						"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
					}
				}
			}
		}
		components := document["components"].(map[string]interface{})
		components["securitySchemes"] = map[string]interface{}{"BearerAuth": map[string]interface{}{"type": "http", "scheme": "bearer"}}
	}
	for _, rawPath := range document["paths"].(map[string]interface{}) {
		operations, ok := rawPath.(map[string]interface{})
		if !ok {
			continue
		}
		for _, rawOperation := range operations {
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				continue
			}
			if parameters, exists := operation["parameters"]; exists {
				if parameters == nil {
					operation["parameters"] = []map[string]interface{}{}
				} else if typed, ok := parameters.([]map[string]interface{}); ok && typed == nil {
					operation["parameters"] = []map[string]interface{}{}
				}
			}
			responses, _ := operation["responses"].(map[string]interface{})
			if responses == nil {
				responses = make(map[string]interface{})
				operation["responses"] = responses
			}
			canonicalErrors := map[string]interface{}{
				"405": map[string]interface{}{
					"description": "Method not allowed",
					"headers":     map[string]interface{}{"Allow": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
				"429": map[string]interface{}{
					"description": "Per-client request limit exceeded",
					"headers":     map[string]interface{}{"Retry-After": map[string]interface{}{"schema": map[string]interface{}{"type": "string"}}},
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
				"500": map[string]interface{}{
					"description": "Internal server error",
					"content":     map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/Error"}}},
				},
			}
			for code, response := range canonicalErrors {
				if _, exists := responses[code]; !exists {
					responses[code] = response
				}
			}
			operationID, _ := operation["operationId"].(string)
			operation["summary"] = i18n.Text(language, "swagger.operation."+operationID+".summary")
			description := i18n.Text(language, "swagger.operation."+operationID+".description")
			if description == "" || description == "swagger.operation."+operationID+".description" {
				description = i18n.Text(language, "swagger.operation.description")
			}
			operation["description"] = description
			xDescription := i18n.Text(language, "swagger.operation."+operationID+".x_description")
			if xDescription == "" || xDescription == "swagger.operation."+operationID+".x_description" {
				xDescription = i18n.Text(language, "swagger.operation.x_description")
			}
			operation["x-description"] = xDescription
		}
	}
	normalizeOpenAPIGraphQLFields(document)
	return document
}

func graphQLFieldFromOperationID(operationID string) string {
	field := operationID
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(field, prefix) && len(field) > len(prefix) && field[len(prefix)] >= 'A' && field[len(prefix)] <= 'Z' {
			field = field[len(prefix):]
			break
		}
	}
	if field == "" {
		field = operationID
	}
	return lowerCamelGraphQLName(field)
}

func lowerCamelGraphQLName(field string) string {
	runes := []rune(field)
	uppercase := 0
	for uppercase < len(runes) && runes[uppercase] >= 'A' && runes[uppercase] <= 'Z' {
		uppercase++
	}
	if uppercase > 1 && uppercase < len(runes) {
		uppercase--
	}
	for index := 0; index < uppercase; index++ {
		runes[index] += 'a' - 'A'
	}
	if uppercase == 0 && len(runes) > 0 && runes[0] >= 'A' && runes[0] <= 'Z' {
		runes[0] += 'a' - 'A'
	}
	return string(runes)
}

func normalizeOpenAPIGraphQLFields(document map[string]interface{}) {
	paths, _ := document["paths"].(map[string]interface{})
	counts := make(map[string]int)
	for routePath, rawPath := range paths {
		operations, _ := rawPath.(map[string]interface{})
		operation, _ := operations["get"].(map[string]interface{})
		field, _ := operation["x-graphql-field"].(string)
		if field == "" || field == "-" || isGraphQLHealthRoute(routePath) {
			continue
		}
		operationID, _ := operation["operationId"].(string)
		counts[graphQLFieldFromOperationID(operationID)]++
	}
	for routePath, rawPath := range paths {
		operations, _ := rawPath.(map[string]interface{})
		operation, _ := operations["get"].(map[string]interface{})
		field, _ := operation["x-graphql-field"].(string)
		if field == "" || field == "-" {
			continue
		}
		if isGraphQLHealthRoute(routePath) {
			operation["x-graphql-field"] = "health"
			continue
		}
		operationID, _ := operation["operationId"].(string)
		field = graphQLFieldFromOperationID(operationID)
		if counts[field] > 1 {
			field = lowerCamelGraphQLName(operationID)
		}
		operation["x-graphql-field"] = field
	}
}

func isGraphQLHealthRoute(routePath string) bool {
	if routePath == "/api/healthz" {
		return true
	}
	parts := strings.Split(strings.Trim(routePath, "/"), "/")
	return len(parts) == 4 && parts[0] == "api" && parts[1] != "" && parts[2] == "server" && parts[3] == "healthz"
}

func openAPIQueryParameters(model interface{}, existing []map[string]interface{}) []map[string]interface{} {
	typeOfModel := reflect.TypeOf(model)
	if typeOfModel == nil {
		return existing
	}
	for typeOfModel.Kind() == reflect.Pointer {
		typeOfModel = typeOfModel.Elem()
	}
	if typeOfModel.Kind() != reflect.Struct {
		return existing
	}
	parameters := append([]map[string]interface{}(nil), existing...)
	existingByName := make(map[string]int, len(existing))
	for index, parameter := range existing {
		if parameter["in"] == "query" {
			name, _ := parameter["name"].(string)
			if name != "" {
				existingByName[name] = index
			}
		}
	}
	for index := 0; index < typeOfModel.NumField(); index++ {
		field := typeOfModel.Field(index)
		if !field.IsExported() {
			continue
		}
		name, options := openAPIJSONField(field)
		if name == "-" {
			continue
		}
		required := !options["omitempty"] && field.Type.Kind() != reflect.Pointer
		parameter := map[string]interface{}{
			"name": name, "in": "query", "required": required,
			"schema": openAPISchemaForType(field.Type),
		}
		if index, found := existingByName[name]; found {
			previous := parameters[index]
			if description := previous["description"]; description != nil {
				parameter["description"] = description
			}
			generatedSchema := parameter["schema"].(map[string]interface{})
			previousSchema, _ := previous["schema"].(map[string]interface{})
			for key, value := range previousSchema {
				if key != "type" {
					generatedSchema[key] = value
				}
			}
		}
		if index, found := existingByName[name]; found {
			parameters[index] = parameter
		} else {
			parameters = append(parameters, parameter)
		}
	}
	return parameters
}

func applyOpenAPIRequestSchema(operation map[string]interface{}, method string, model interface{}) {
	if strings.EqualFold(method, http.MethodGet) {
		existing, _ := operation["parameters"].([]map[string]interface{})
		parameters := openAPIQueryParameters(model, existing)
		typeOfModel := reflect.TypeOf(model)
		for typeOfModel != nil && typeOfModel.Kind() == reflect.Pointer {
			typeOfModel = typeOfModel.Elem()
		}
		if parameters != nil && typeOfModel != nil && typeOfModel.Kind() == reflect.Struct && typeOfModel.NumField() > 0 {
			operation["parameters"] = parameters
		}
		return
	}

	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete {
		return
	}
	if _, exists := operation["requestBody"]; exists {
		return
	}
	typeOfModel := reflect.TypeOf(model)
	for typeOfModel.Kind() == reflect.Pointer {
		typeOfModel = typeOfModel.Elem()
	}
	if typeOfModel.Kind() == reflect.Struct && typeOfModel.NumField() == 0 {
		return
	}
	operation["requestBody"] = map[string]interface{}{
		"required": true,
		"content": map[string]interface{}{
			"application/json": map[string]interface{}{"schema": openAPISchemaForType(typeOfModel)},
		},
	}
}

func openAPISchemaForType(typeOfValue reflect.Type) map[string]interface{} {
	if typeOfValue.Kind() == reflect.Pointer {
		schema := openAPISchemaForType(typeOfValue.Elem())
		if valueType, ok := schema["type"].(string); ok {
			schema["type"] = []string{valueType, "null"}
		}
		return schema
	}
	switch typeOfValue.Kind() {
	case reflect.String:
		return map[string]interface{}{"type": "string"}
	case reflect.Bool:
		return map[string]interface{}{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32:
		return map[string]interface{}{"type": "integer", "format": "int32"}
	case reflect.Int64:
		return map[string]interface{}{"type": "integer", "format": "int64"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return map[string]interface{}{"type": "integer", "format": "uint32"}
	case reflect.Uint64:
		return map[string]interface{}{"type": "integer", "format": "uint64"}
	case reflect.Float32:
		return map[string]interface{}{"type": "number", "format": "float"}
	case reflect.Float64:
		return map[string]interface{}{"type": "number", "format": "double"}
	case reflect.Slice, reflect.Array:
		return map[string]interface{}{"type": "array", "items": openAPISchemaForType(typeOfValue.Elem())}
	case reflect.Map:
		return map[string]interface{}{"type": "object", "additionalProperties": openAPISchemaForType(typeOfValue.Elem())}
	case reflect.Struct:
		properties := make(map[string]interface{})
		required := make([]string, 0, typeOfValue.NumField())
		for index := 0; index < typeOfValue.NumField(); index++ {
			field := typeOfValue.Field(index)
			if !field.IsExported() {
				continue
			}
			name, options := openAPIJSONField(field)
			if name == "-" {
				continue
			}
			properties[name] = openAPISchemaForType(field.Type)
			if format := field.Tag.Get("format"); format != "" {
				properties[name].(map[string]interface{})["format"] = format
			}
			if !options["omitempty"] {
				required = append(required, name)
			}
		}
		schema := map[string]interface{}{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	default:
		return map[string]interface{}{}
	}
}

func openAPIJSONField(field reflect.StructField) (string, map[string]bool) {
	parts := strings.Split(field.Tag.Get("json"), ",")
	name := parts[0]
	if name == "" {
		name = field.Name
	}
	options := make(map[string]bool, len(parts)-1)
	for _, option := range parts[1:] {
		options[option] = true
	}
	return name, options
}

func (s *Server) swaggerPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "swagger", Title: "swagger.title"})
}

func (s *Server) graphqlPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "graphql", Title: "graphql.title"})
}
