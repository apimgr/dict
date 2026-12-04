package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/graphql-go/graphql"
)

type graphRequestKey struct{}

type graphRequest struct {
	Query         string                 `json:"query"`
	Variables     map[string]interface{} `json:"variables"`
	OperationName string                 `json:"operationName"`
}

func (s *Server) graphqlHandler(w http.ResponseWriter, r *http.Request) {
	request, err := readGraphRequest(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(request.Query) > 64<<10 {
		http.Error(w, "GraphQL query exceeds 64 KiB", http.StatusRequestEntityTooLarge)
		return
	}
	s.schemaOnce.Do(func() { s.schema, s.schemaErr = s.graphqlSchema() })
	if s.schemaErr != nil {
		http.Error(w, "GraphQL schema is unavailable", http.StatusInternalServerError)
		return
	}
	ctx := context.WithValue(r.Context(), graphRequestKey{}, r)
	result := graphql.Do(graphql.Params{Schema: s.schema, RequestString: request.Query, VariableValues: request.Variables, OperationName: request.OperationName, Context: ctx})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(result)
}

func readGraphRequest(w http.ResponseWriter, r *http.Request) (graphRequest, error) {
	var request graphRequest
	switch r.Method {
	case http.MethodGet:
		request.Query = r.URL.Query().Get("query")
		request.OperationName = r.URL.Query().Get("operationName")
		if raw := r.URL.Query().Get("variables"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &request.Variables); err != nil {
				return request, errors.New("variables must be a JSON object")
			}
		}
	case http.MethodPost:
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			return request, errors.New("Content-Type must be application/json")
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		decoder := json.NewDecoder(r.Body)
		if err := decoder.Decode(&request); err != nil {
			if errors.Is(err, io.EOF) {
				return request, errors.New("GraphQL request body is required")
			}
			return request, errors.New("invalid GraphQL JSON request")
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return request, errors.New("GraphQL request must contain one JSON value")
		}
	default:
		return request, errors.New("GraphQL accepts GET and POST")
	}
	if strings.TrimSpace(request.Query) == "" {
		return request, errors.New("query is required")
	}
	return request, nil
}

func (s *Server) graphqlSchema() (graphql.Schema, error) {
	sourceType := graphql.NewObject(graphql.ObjectConfig{Name: "Dictionary", Fields: graphql.Fields{
		"key":           &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"name":          &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"description":   &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"languages":     &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(graphql.String)))},
		"contentTypes":  &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(graphql.String)))},
		"publisher":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"version":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"license":       &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"licenseUrl":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"origin":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"retrieved":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"modifications": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"archiveUrl":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	}})
	entryType := graphql.NewObject(graphql.ObjectConfig{Name: "LexicalEntry", Fields: graphql.Fields{
		"database":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"headword":    &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"text":        &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"source":      &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"license":     &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"attribution": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	}})
	matchType := graphql.NewObject(graphql.ObjectConfig{Name: "MatchGroup", Fields: graphql.Fields{
		"database": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"matches":  &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(graphql.String)))},
	}})
	healthType := graphql.NewObject(graphql.ObjectConfig{Name: "Health", Fields: graphql.Fields{
		"status":  &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
		"message": &graphql.Field{Type: graphql.NewNonNull(graphql.String)},
	}})
	query := graphql.NewObject(graphql.ObjectConfig{Name: "Query", Fields: graphql.Fields{
		"health": &graphql.Field{Type: graphql.NewNonNull(healthType), Resolve: s.resolveHealth},
		"dictionaries": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(sourceType))), Args: graphql.FieldConfigArgument{
			"language": &graphql.ArgumentConfig{Type: graphql.String}, "contentType": &graphql.ArgumentConfig{Type: graphql.String},
		}, Resolve: s.resolveDictionaries},
		"definitions": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(entryType))), Args: graphql.FieldConfigArgument{
			"term": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}, "database": &graphql.ArgumentConfig{Type: graphql.String},
		}, Resolve: s.resolveDefinitions},
		"matches": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(matchType))), Args: graphql.FieldConfigArgument{
			"term": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}, "database": &graphql.ArgumentConfig{Type: graphql.String}, "strategy": &graphql.ArgumentConfig{Type: graphql.String},
		}, Resolve: s.resolveMatches},
		"entries": &graphql.Field{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(entryType))), Args: graphql.FieldConfigArgument{
			"database": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}, "headword": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)},
		}, Resolve: s.resolveEntries},
	}})
	return graphql.NewSchema(graphql.SchemaConfig{Query: query})
}

func (s *Server) resolveHealth(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, errors.New("request context unavailable")
	}
	return map[string]interface{}{"status": "healthy", "message": i18n.Resolve(request).Messages["health.healthy"]}, nil
}

func (s *Server) resolveDictionaries(p graphql.ResolveParams) (interface{}, error) {
	language := strings.ToLower(argString(p, "language"))
	contentType := strings.ToLower(argString(p, "contentType"))
	if contentType != "" && contentType != "dictionary" {
		return []map[string]interface{}{}, nil
	}
	result := make([]map[string]interface{}, 0)
	for _, source := range s.Catalog.Sources() {
		if language != "" && !contains(source.Languages, language) {
			continue
		}
		result = append(result, map[string]interface{}{
			"key": source.Key, "name": source.Name, "description": source.Description,
			"languages": source.Languages, "contentTypes": source.ContentTypes, "publisher": source.Publisher,
			"version": source.Version, "license": source.License,
			"licenseUrl": source.LicenseURL, "origin": source.Origin, "retrieved": source.Retrieved,
			"modifications": source.Modifications,
			"archiveUrl":    "/api/" + apiVersion + "/sources/" + source.Key + "/archive",
		})
	}
	return result, nil
}

func (s *Server) resolveDefinitions(p graphql.ResolveParams) (interface{}, error) {
	return s.graphLookup(p, argString(p, "database"), "exact", argString(p, "term"))
}

func (s *Server) resolveEntries(p graphql.ResolveParams) (interface{}, error) {
	return s.graphLookup(p, argString(p, "database"), "exact", argString(p, "headword"))
}

func (s *Server) graphLookup(p graphql.ResolveParams, database, strategy, term string) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, errors.New("request context unavailable")
	}
	entries, message := s.lookup(request, database, strategy, term)
	if message != "" {
		if translated, ok := i18n.Resolve(request).Messages[message]; ok {
			message = translated
		}
		return nil, errors.New(message)
	}
	return entries, nil
}

func (s *Server) resolveMatches(p graphql.ResolveParams) (interface{}, error) {
	term, database, strategy := argString(p, "term"), argString(p, "database"), argString(p, "strategy")
	if strategy == "" {
		strategy = "exact"
	}
	result := make([]map[string]interface{}, 0)
	selected := s.selected(database)
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, errors.New("request context unavailable")
	}
	if len(selected) == 0 {
		return nil, errors.New(i18n.Resolve(request).Messages["error.unknown_database"])
	}
	for _, db := range selected {
		words, err := db.Match(p.Context, strategy, term)
		if err != nil {
			return nil, errors.New("invalid matching request")
		}
		if len(words) > 0 {
			result = append(result, map[string]interface{}{"database": db.Name(), "matches": words})
		}
	}
	return result, nil
}

func argString(p graphql.ResolveParams, name string) string {
	value, _ := p.Args[name].(string)
	return value
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
