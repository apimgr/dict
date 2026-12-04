package server

import (
	"encoding/json"
	"github.com/apimgr/dict/src/common/i18n"
	"html/template"
	"net/http"
)

func (s *Server) openapiHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(s.openapiDocument())
}

func (s *Server) openapiDocument() map[string]interface{} {
	stringSchema := map[string]interface{}{"type": "string"}
	path := func(operationID, summary, field string, parameters []map[string]interface{}, response interface{}) map[string]interface{} {
		return map[string]interface{}{"get": map[string]interface{}{
			"operationId": operationID, "summary": summary, "x-graphql-field": field,
			"parameters": parameters, "responses": map[string]interface{}{"200": map[string]interface{}{"description": "Successful response", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": response}}}},
		}}
	}
	parameter := func(name string, required bool, description string) map[string]interface{} {
		return map[string]interface{}{"name": name, "in": "query", "required": required, "description": description, "schema": stringSchema}
	}
	arraySchema := func(ref string) map[string]interface{} {
		return map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/" + ref}}
	}
	archivePath := map[string]interface{}{
		"get": map[string]interface{}{
			"operationId":     "getSourceArchive",
			"summary":         "Download original source archive",
			"x-graphql-field": "-",
			"parameters":      []map[string]interface{}{{"name": "source", "in": "path", "required": true, "schema": stringSchema}},
			"responses": map[string]interface{}{
				"200": map[string]interface{}{
					"description": "Original unchanged xz source archive",
					"content":     map[string]interface{}{"application/x-xz": map[string]interface{}{"schema": map[string]interface{}{"type": "string", "format": "binary"}}},
				},
			},
		},
	}
	paths := map[string]interface{}{
		"/api/" + apiVersion + "/homepage":                 path("getHomepage", "Read localized homepage content", "-", nil, map[string]interface{}{"$ref": "#/components/schemas/HomepageEnvelope"}),
		"/api/" + apiVersion + "/dictionaries":             path("listDictionaries", "List dictionaries and source licenses", "dictionaries", []map[string]interface{}{parameter("language", false, "Filter by supported source language"), parameter("content_type", false, "Filter by lexical content type")}, arraySchema("Dictionary")),
		"/api/" + apiVersion + "/definitions":              path("getDefinitions", "Find exact definitions", "definitions", []map[string]interface{}{parameter("term", true, "Headword to define"), parameter("database", false, "Database name or *")}, arraySchema("LexicalEntry")),
		"/api/" + apiVersion + "/matches":                  path("getMatches", "Match headwords using a DICT strategy", "matches", []map[string]interface{}{parameter("term", true, "Search pattern"), parameter("database", false, "Database name or *"), parameter("strategy", false, "exact, prefix, substring, suffix, re, soundex, or lev")}, arraySchema("MatchGroup")),
		"/api/" + apiVersion + "/entries":                  path("getEntries", "Retrieve exact entries", "entries", []map[string]interface{}{parameter("database", true, "Database name"), parameter("headword", true, "Exact headword")}, arraySchema("LexicalEntry")),
		"/api/" + apiVersion + "/server/healthz":           path("getHealth", "Read server health", "health", nil, map[string]interface{}{"$ref": "#/components/schemas/Health"}),
		"/api/" + apiVersion + "/sources/{source}/archive": archivePath,
	}
	return map[string]interface{}{
		"openapi": "3.1.0",
		"info":    map[string]interface{}{"title": "dict API", "version": apiVersion, "description": "Public read-only dictionary lookup and source provenance API."},
		"servers": []map[string]interface{}{{"url": "/"}},
		"paths":   paths,
		"components": map[string]interface{}{"schemas": map[string]interface{}{
			"HomepageEnvelope": map[string]interface{}{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]interface{}{"ok": map[string]interface{}{"type": "boolean"}, "data": map[string]interface{}{"$ref": "#/components/schemas/Homepage"}}},
			"Homepage":         map[string]interface{}{"type": "object", "required": []string{"title", "description", "actions", "sections"}, "properties": map[string]interface{}{"title": stringSchema, "description": stringSchema, "actions": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageAction"}}, "sections": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageSection"}}}},
			"HomepageAction":   map[string]interface{}{"type": "object", "required": []string{"id", "label", "url", "primary"}, "properties": map[string]interface{}{"id": stringSchema, "label": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}, "primary": map[string]interface{}{"type": "boolean"}}},
			"HomepageSection":  map[string]interface{}{"type": "object", "required": []string{"id", "title", "description", "items"}, "properties": map[string]interface{}{"id": stringSchema, "title": stringSchema, "description": stringSchema, "items": map[string]interface{}{"type": "array", "items": map[string]interface{}{"$ref": "#/components/schemas/HomepageItem"}}}},
			"HomepageItem":     map[string]interface{}{"type": "object", "required": []string{"id", "label", "url", "description"}, "properties": map[string]interface{}{"id": stringSchema, "label": stringSchema, "url": map[string]interface{}{"type": "string", "format": "uri-reference"}, "description": stringSchema}},
			"Health":           map[string]interface{}{"type": "object", "required": []string{"status", "message"}, "properties": map[string]interface{}{"status": stringSchema, "message": stringSchema}},
			"Dictionary":       map[string]interface{}{"type": "object", "required": []string{"key", "name", "license"}, "properties": map[string]interface{}{"key": stringSchema, "name": stringSchema, "description": stringSchema, "languages": map[string]interface{}{"type": "array", "items": stringSchema}, "content_types": map[string]interface{}{"type": "array", "items": stringSchema}, "publisher": stringSchema, "version": stringSchema, "license": stringSchema, "license_url": stringSchema, "origin": stringSchema, "retrieved": stringSchema, "modifications": stringSchema}},
			"LexicalEntry":     map[string]interface{}{"type": "object", "properties": map[string]interface{}{"database": stringSchema, "headword": stringSchema, "text": stringSchema, "source": stringSchema, "license": stringSchema, "attribution": stringSchema}},
			"MatchGroup":       map[string]interface{}{"type": "object", "properties": map[string]interface{}{"database": stringSchema, "matches": map[string]interface{}{"type": "array", "items": stringSchema}}},
		}},
	}
}

var swaggerPageTemplate = template.Must(template.New("swagger").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="update-available" content="{{index .T "update.available"}}"><meta name="update-now" content="{{index .T "update.now"}}"><meta name="update-later" content="{{index .T "update.later"}}"><title>{{index .T "swagger.title"}} · dict</title><link rel="stylesheet" href="/static/site.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/swagger-ui/swagger-ui.css?v={{.AssetStamp}}"></head><body><a class="skip-link" href="#main-content">{{index .T "access.skip_main"}}</a><a class="skip-link" href="#navigation">{{index .T "access.skip_navigation"}}</a><header class="site-header"><a class="site-brand" href="/">dict</a><nav class="nav-links" id="navigation"><a href="/">{{index .T "nav.home"}}</a><a href="/search">{{index .T "nav.search"}}</a><a href="/dictionaries">{{index .T "nav.dictionaries"}}</a></nav></header><main id="main-content" class="site-main"><div class="container stack"><header class="page-header"><h1 class="page-title">{{index .T "swagger.title"}}</h1></header><p>{{index .T "swagger.intro"}}</p><p>{{index .T "swagger.read_only"}}</p><div id="swagger-ui"></div></div></main><footer class="site-footer">{{index .T "footer.disclaimer"}}</footer><script src="/static/swagger-ui/swagger-ui-bundle.js?v={{.AssetStamp}}"></script><script src="/static/swagger-ui/swagger-ui-standalone-preset.js?v={{.AssetStamp}}"></script><script src="/static/swagger-ui/init.js?v={{.AssetStamp}}"></script><script src="/static/app.js?v={{.AssetStamp}}" defer></script></body></html>`))

func (s *Server) swaggerPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	locale := i18n.Resolve(r)
	_ = swaggerPageTemplate.Execute(w, pageData{Lang: locale.Meta.Language, Dir: locale.Meta.Direction, T: locale.Messages, AssetStamp: buildAssetStamp(s.AssetStamp)})
}

var graphPageTemplate = template.Must(template.New("graphql").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="update-available" content="{{index .T "update.available"}}"><meta name="update-now" content="{{index .T "update.now"}}"><meta name="update-later" content="{{index .T "update.later"}}"><title>{{index .T "graphql.title"}} · dict</title><link rel="stylesheet" href="/static/site.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/graphiql/graphiql.min.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/graphiql/host.css?v={{.AssetStamp}}"></head><body><a class="skip-link" href="#main-content">{{index .T "access.skip_main"}}</a><a class="skip-link" href="#navigation">{{index .T "access.skip_navigation"}}</a><header class="site-header"><a class="site-brand" href="/">dict</a><nav class="nav-links" id="navigation"><a href="/">{{index .T "nav.home"}}</a><a href="/search">{{index .T "nav.search"}}</a><a href="/dictionaries">{{index .T "nav.dictionaries"}}</a></nav></header><main id="main-content" class="site-main"><div class="container stack"><header class="page-header"><h1 class="page-title">{{index .T "graphql.title"}}</h1></header><p>{{index .T "graphql.intro"}}</p><div id="graphiql"></div></div></main><footer class="site-footer">{{index .T "graphql.read_only"}}</footer><script src="/static/graphiql/react.production.min.js?v={{.AssetStamp}}"></script><script src="/static/graphiql/react-dom.production.min.js?v={{.AssetStamp}}"></script><script src="/static/graphiql/graphiql.min.js?v={{.AssetStamp}}"></script><script src="/static/graphiql/init.js?v={{.AssetStamp}}"></script><script src="/static/app.js?v={{.AssetStamp}}" defer></script></body></html>`))

func (s *Server) graphqlPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'")
	locale := i18n.Resolve(r)
	_ = graphPageTemplate.Execute(w, pageData{Lang: locale.Meta.Language, Dir: locale.Meta.Direction, T: locale.Messages, AssetStamp: buildAssetStamp(s.AssetStamp)})
}
