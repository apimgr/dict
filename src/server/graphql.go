package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/dictd"
	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
	graphqlparser "github.com/graphql-go/graphql/language/parser"
)

type graphRequestKey struct{}

type graphRequest struct {
	Query         string          `json:"query"`
	Variables     map[string]any  `json:"-"`
	VariablesRaw  json.RawMessage `json:"variables"`
	OperationName string          `json:"operationName"`
}

type graphExecutionError struct {
	code    string
	status  int
	message string
}

func (e graphExecutionError) Error() string { return e.message }

func (e graphExecutionError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}

func (s *Server) graphqlHandler(w http.ResponseWriter, r *http.Request) {
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	request, err := readGraphRequest(w, r)
	if err != nil {
		status, code := http.StatusBadRequest, "BAD_REQUEST"
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			status, code = http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE"
		} else if strings.Contains(err.Error(), "query is required") {
			status, code = http.StatusUnprocessableEntity, "VALIDATION_FAILED"
		} else if strings.Contains(err.Error(), "Content-Type must be application/json") {
			status, code = http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE"
		} else if strings.Contains(err.Error(), "accepts GET and POST") {
			status, code = http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED"
		}
		writeGraphTransportError(w, status, code, graphTransportErrorMessage(locale.Messages, code))
		return
	}
	if len(request.Query) > 64<<10 {
		writeGraphTransportError(w, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE", graphTransportErrorMessage(locale.Messages, "CONTENT_TOO_LARGE"))
		return
	}
	schema, schemaErr := s.graphqlSchema(locale.Meta.Language)
	if schemaErr != nil {
		writeGraphTransportError(w, http.StatusInternalServerError, "SERVER_ERROR", graphTransportErrorMessage(locale.Messages, "SERVER_ERROR"))
		return
	}
	ctx := context.WithValue(r.Context(), graphRequestKey{}, r)
	result := graphql.Do(graphql.Params{Schema: schema, RequestString: request.Query, VariableValues: request.Variables, OperationName: request.OperationName, Context: ctx})
	for i := range result.Errors {
		if result.Errors[i].Extensions == nil {
			result.Errors[i].Message = graphTransportErrorMessage(locale.Messages, "VALIDATION_FAILED")
			result.Errors[i].Extensions = map[string]interface{}{"code": "VALIDATION_FAILED", "status": http.StatusUnprocessableEntity}
		}
	}
	w.Header().Set("Content-Type", "application/graphql-response+json; charset=utf-8")
	w.Header().Set("Cache-Control", graphQueryCachePolicy(request.Query))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(result)
}

func graphTransportErrorMessage(messages map[string]string, code string) string {
	key := "error.invalid_request"
	switch code {
	case "UNSUPPORTED_MEDIA_TYPE":
		key = "error.unsupported_media_type"
	case "CONTENT_TOO_LARGE":
		key = "error.content_too_large"
	case "SERVER_ERROR":
		key = "error.internal"
	}
	if message := messages[key]; message != "" {
		return message
	}
	return messages["error.invalid_request"]
}

func graphQueryCachePolicy(query string) string {
	document, err := graphqlparser.Parse(graphqlparser.ParseParams{Source: query})
	if err != nil {
		return "private, no-store"
	}
	fragments := make(map[string]*ast.FragmentDefinition)
	for _, definition := range document.Definitions {
		fragment, ok := definition.(*ast.FragmentDefinition)
		if ok && fragment.Name != nil {
			fragments[fragment.Name.Value] = fragment
		}
	}
	for _, definition := range document.Definitions {
		operation, ok := definition.(*ast.OperationDefinition)
		if ok && graphSelectionRequiresPrivateCache(operation.SelectionSet, fragments, make(map[string]bool)) {
			return "private, no-store"
		}
	}
	return "public, max-age=30"
}

func graphSelectionRequiresPrivateCache(selectionSet *ast.SelectionSet, fragments map[string]*ast.FragmentDefinition, visited map[string]bool) bool {
	if selectionSet == nil {
		return false
	}
	for _, selection := range selectionSet.Selections {
		switch selected := selection.(type) {
		case *ast.Field:
			if selected.Name != nil && graphFieldRequiresPrivateCache(selected.Name.Value) {
				return true
			}
		case *ast.InlineFragment:
			if graphSelectionRequiresPrivateCache(selected.SelectionSet, fragments, visited) {
				return true
			}
		case *ast.FragmentSpread:
			if selected.Name == nil || visited[selected.Name.Value] {
				continue
			}
			visited[selected.Name.Value] = true
			if fragment := fragments[selected.Name.Value]; fragment != nil && graphSelectionRequiresPrivateCache(fragment.SelectionSet, fragments, visited) {
				return true
			}
		}
	}
	return false
}

func graphFieldRequiresPrivateCache(name string) bool {
	switch name {
	case "health", "securityOverview", "securityPolicy", "mcpHelp", "dpo", "autodiscover", "versionedAPIRoot", "homepage", "aboutPage", "helpPage", "privacyPage", "termsPage":
		return true
	default:
		return false
	}
}

func readGraphRequest(w http.ResponseWriter, r *http.Request) (graphRequest, error) {
	var request graphRequest
	switch r.Method {
	case http.MethodGet:
		parameters := r.URL.Query()
		request.Query = parameters.Get("query")
		request.OperationName = parameters.Get("operationName")
		if parameters.Has("variables") {
			variables, err := decodeGraphVariables([]byte(parameters.Get("variables")))
			if err != nil {
				return request, err
			}
			request.Variables = variables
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
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				return request, err
			}
			return request, errors.New("invalid GraphQL JSON request")
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			return request, errors.New("GraphQL request must contain one JSON value")
		}
		if request.VariablesRaw != nil {
			variables, err := decodeGraphVariables(request.VariablesRaw)
			if err != nil {
				return request, err
			}
			request.Variables = variables
		}
	default:
		return request, errors.New("GraphQL accepts GET and POST")
	}
	if strings.TrimSpace(request.Query) == "" {
		return request, errors.New("query is required")
	}
	return request, nil
}

func decodeGraphVariables(raw []byte) (map[string]interface{}, error) {
	var variables map[string]interface{}
	if err := json.Unmarshal(raw, &variables); err != nil || variables == nil {
		return nil, errors.New("variables must be a JSON object")
	}
	return variables, nil
}

func writeGraphTransportError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/graphql-response+json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"errors": []map[string]interface{}{{"message": message, "extensions": map[string]interface{}{"code": code, "status": status}}}})
}

func (s *Server) graphqlSchema(language string) (graphql.Schema, error) {
	description := func(key string) string {
		return i18n.Text(language, "graphql.field_descriptions."+key)
	}
	publicPageField := func(name string) *graphql.Field {
		return &graphql.Field{Description: description(name + "Page"), Resolve: s.resolvePublicPage(name)}
	}
	queryFields := graphql.Fields{
		"health":           &graphql.Field{Description: description("health"), Resolve: s.resolveHealth},
		"autodiscover":     &graphql.Field{Description: description("autodiscover"), Resolve: s.resolveVersionedAPIRoot},
		"versionedAPIRoot": &graphql.Field{Description: description("versionedAPIRoot"), Resolve: s.resolveVersionedAPIRoot},
		"homepage":         &graphql.Field{Description: description("homepage"), Resolve: s.resolveHomepage},
		"aboutPage":        publicPageField("about"),
		"helpPage":         publicPageField("help"),
		"privacyPage":      publicPageField("privacy"),
		"termsPage":        publicPageField("terms"),
		"dpo":              &graphql.Field{Description: description("dpo"), Resolve: s.resolveDPO},
		"securityOverview": &graphql.Field{Description: description("securityOverview"), Resolve: s.resolveSecurityOverview},
		"securityPolicy":   &graphql.Field{Description: description("securityPolicy"), Resolve: s.resolveSecurityPolicy},
		"securityThanks":   &graphql.Field{Description: description("securityThanks"), Resolve: s.resolveSecurityThanks},
		"mcpHelp":          &graphql.Field{Description: description("mcpHelp"), Resolve: s.resolveMCPHelp},
		"dictionarySource": &graphql.Field{Description: description("dictionaries"), Resolve: s.resolveDictionarySource},
		"dictionaries":     &graphql.Field{Description: description("dictionaries"), Resolve: s.resolveDictionaries},
		"definitions":      &graphql.Field{Description: description("definitions"), Resolve: s.resolveDefinitions},
		"matches":          &graphql.Field{Description: description("matches"), Resolve: s.resolveMatches},
		"entries":          &graphql.Field{Description: description("entries"), Resolve: s.resolveEntries},
	}
	document := s.openapiDocument(language)
	if err := applyOpenAPIGraphQLArguments(queryFields, document); err != nil {
		return graphql.Schema{}, err
	}
	if err := applyOpenAPIGraphQLResultTypes(queryFields, document, language); err != nil {
		return graphql.Schema{}, err
	}
	query := graphql.NewObject(graphql.ObjectConfig{
		Name:        "Query",
		Description: i18n.Text(language, "graphql.type_descriptions.query"),
		Fields:      queryFields,
	})
	return graphql.NewSchema(graphql.SchemaConfig{Query: query})
}

type graphQLResultTypeBuilder struct {
	components          map[string]interface{}
	language            string
	named               map[string]graphql.Output
	responseDescription string
	buildErr            error
}

func applyOpenAPIGraphQLResultTypes(fields graphql.Fields, document map[string]interface{}, language string) error {
	paths, _ := document["paths"].(map[string]interface{})
	componentsRoot, _ := document["components"].(map[string]interface{})
	components, _ := componentsRoot["schemas"].(map[string]interface{})
	builder := &graphQLResultTypeBuilder{
		components:          components,
		language:            language,
		named:               make(map[string]graphql.Output),
		responseDescription: i18n.Text(language, "graphql.field_descriptions.response_value"),
	}
	seen := make(map[string]graphql.Output)
	for path, rawPathItem := range paths {
		pathItem, _ := rawPathItem.(map[string]interface{})
		operation, _ := pathItem["get"].(map[string]interface{})
		fieldName, _ := operation["x-graphql-field"].(string)
		if fieldName == "" || fieldName == "-" {
			continue
		}
		field := fields[fieldName]
		if field == nil {
			return fmt.Errorf("OpenAPI GET %s declares unknown GraphQL field %q", path, fieldName)
		}
		resultSchema, required, err := graphQLResponseDataSchema(operation, builder.components)
		if err != nil {
			return fmt.Errorf("OpenAPI GET %s GraphQL result: %w", path, err)
		}
		if fieldName == "health" {
			resultSchema, err = graphQLHealthResultSchema(resultSchema, builder.components)
			if err != nil {
				return fmt.Errorf("OpenAPI GET %s GraphQL health result: %w", path, err)
			}
		}
		resultType, err := builder.outputType(resultSchema, graphQLTypeName(fieldName)+"Result")
		if err != nil {
			return fmt.Errorf("OpenAPI GET %s GraphQL result: %w", path, err)
		}
		if required && !builder.nullable(resultSchema) {
			resultType = graphql.NewNonNull(resultType)
		}
		if previous, exists := seen[fieldName]; exists && graphQLOutputSignature(previous) != graphQLOutputSignature(resultType) {
			return fmt.Errorf("OpenAPI GET operations for GraphQL field %q declare different result types", fieldName)
		}
		seen[fieldName] = resultType
		field.Type = resultType
	}
	for name, field := range fields {
		if field.Type == nil {
			return fmt.Errorf("GraphQL field %q has no OpenAPI result type", name)
		}
		if field.Description == "" {
			field.Description = builder.responseDescription
		}
	}
	validated := make(map[*graphql.Object]bool)
	for {
		found := false
		for _, namedType := range builder.named {
			objectType, ok := namedType.(*graphql.Object)
			if !ok || validated[objectType] {
				continue
			}
			validated[objectType] = true
			objectType.Fields()
			found = true
		}
		if !found {
			break
		}
	}
	if builder.buildErr != nil {
		return builder.buildErr
	}
	return nil
}

func graphQLHealthResultSchema(schema, components map[string]interface{}) (map[string]interface{}, error) {
	resolved, _, err := graphQLResolveSchemaReference(schema, components)
	if err != nil {
		return nil, err
	}
	properties, ok := resolved["properties"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("health result has no properties")
	}
	result := make(map[string]interface{}, len(resolved))
	for key, value := range resolved {
		result[key] = value
	}
	resultProperties := make(map[string]interface{}, len(properties))
	for key, value := range properties {
		resultProperties[key] = value
	}
	checksItem := map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"name":    map[string]interface{}{"type": "string"},
			"status":  map[string]interface{}{"type": "string"},
			"message": map[string]interface{}{"type": "string"},
		},
		"required": []interface{}{"name", "status", "message"},
	}
	resultProperties["checks"] = map[string]interface{}{"type": "array", "items": checksItem}
	statsRaw, ok := resultProperties["stats"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("health stats schema is missing")
	}
	statsSchema, _, err := graphQLResolveSchemaReference(statsRaw, components)
	if err != nil {
		return nil, err
	}
	statsProperties, ok := statsSchema["properties"].(map[string]interface{})
	if !ok || len(statsProperties) == 0 {
		return nil, fmt.Errorf("health stats schema has no properties")
	}
	var valueSchema map[string]interface{}
	for _, raw := range statsProperties {
		candidate, ok := raw.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("health stats property has no schema")
		}
		if valueSchema == nil {
			valueSchema = candidate
			continue
		}
		candidateType, candidateNullable, candidateTypeErr := graphQLSchemaTypeName(candidate)
		previousType, previousNullable, previousTypeErr := graphQLSchemaTypeName(valueSchema)
		candidateFormat, _ := candidate["format"].(string)
		previousFormat, _ := valueSchema["format"].(string)
		if candidateTypeErr != nil || previousTypeErr != nil || candidateType != previousType || candidateNullable != previousNullable || candidateFormat != previousFormat {
			return nil, fmt.Errorf("health stats properties have different schemas")
		}
	}
	resultProperties["stats"] = map[string]interface{}{
		"type": "array",
		"items": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":  map[string]interface{}{"type": "string"},
				"value": valueSchema,
			},
			"required": []interface{}{"name", "value"},
		},
	}
	result["properties"] = resultProperties
	return result, nil
}

func graphQLResponseDataSchema(operation, components map[string]interface{}) (map[string]interface{}, bool, error) {
	responses, _ := operation["responses"].(map[string]interface{})
	success, _ := responses["200"].(map[string]interface{})
	content, _ := success["content"].(map[string]interface{})
	jsonContent, _ := content["application/json"].(map[string]interface{})
	responseSchema, _ := jsonContent["schema"].(map[string]interface{})
	if responseSchema == nil {
		return nil, false, fmt.Errorf("200 response has no application/json schema")
	}
	resolved, _, err := graphQLResolveSchemaReference(responseSchema, components)
	if err != nil {
		return nil, false, err
	}
	properties, _ := resolved["properties"].(map[string]interface{})
	dataSchema, hasData := properties["data"].(map[string]interface{})
	okSchema, hasOK := properties["ok"].(map[string]interface{})
	okType, _, okTypeErr := graphQLSchemaTypeName(okSchema)
	if !hasData || !hasOK || okTypeErr != nil || okType != "boolean" {
		return responseSchema, true, nil
	}
	return dataSchema, graphQLRequiredProperty(resolved, "data"), nil
}

func (builder *graphQLResultTypeBuilder) outputType(schema map[string]interface{}, suggestedName string) (graphql.Output, error) {
	resolved, referenceName, err := graphQLResolveSchemaReference(schema, builder.components)
	if err != nil {
		return nil, err
	}
	if referenceName != "" {
		suggestedName = graphQLTypeName(referenceName)
	}
	if union, exists := resolved["oneOf"]; exists {
		return builder.oneOfType(resolved, union, suggestedName)
	}
	typeName, nullable, err := graphQLSchemaTypeName(resolved)
	if err != nil {
		return nil, err
	}
	if nullable && typeName == "" {
		return nil, fmt.Errorf("nullable schema has no value type")
	}
	switch typeName {
	case "string":
		return graphql.String, nil
	case "boolean":
		return graphql.Boolean, nil
	case "integer":
		format, _ := resolved["format"].(string)
		switch format {
		case "", "int32":
			return graphql.Int, nil
		case "int64":
			return graphQLInt64Output, nil
		case "uint64":
			return graphQLUInt64Output, nil
		default:
			return nil, fmt.Errorf("unsupported integer format %q", format)
		}
	case "number":
		return graphql.Float, nil
	case "array":
		itemSchema, _ := resolved["items"].(map[string]interface{})
		if itemSchema == nil {
			return nil, fmt.Errorf("array schema has no items type")
		}
		itemType, err := builder.outputType(itemSchema, suggestedName+"Item")
		if err != nil {
			return nil, err
		}
		if !builder.nullable(itemSchema) {
			itemType = graphql.NewNonNull(itemType)
		}
		return graphql.NewList(itemType), nil
	case "object":
		return builder.objectType(resolved, suggestedName)
	default:
		return nil, fmt.Errorf("unsupported or open schema type %q", typeName)
	}
}

func (builder *graphQLResultTypeBuilder) objectType(schema map[string]interface{}, name string) (graphql.Output, error) {
	name = graphQLTypeName(name)
	if previous, exists := builder.named[name]; exists {
		return previous, nil
	}
	if rawProperties, exists := schema["properties"]; exists {
		properties, ok := rawProperties.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("object properties are not a schema map")
		}
		object := graphql.NewObject(graphql.ObjectConfig{
			Name:        name,
			Description: i18n.Text(builder.language, "graphql.type_descriptions.response_object"),
			Fields: graphql.FieldsThunk(func() graphql.Fields {
				fields := make(graphql.Fields, len(properties))
				for property, rawPropertySchema := range properties {
					propertySchema, ok := rawPropertySchema.(map[string]interface{})
					if !ok {
						continue
					}
					fieldName := graphQLArgumentName(property)
					fieldType, typeErr := builder.outputType(propertySchema, name+graphQLTypeName(property))
					if typeErr != nil {
						if builder.buildErr == nil {
							builder.buildErr = fmt.Errorf("object %q property %q: %w", name, property, typeErr)
						}
						fields[fieldName] = &graphql.Field{Type: graphql.String, Description: builder.responseDescription}
						continue
					}
					if graphQLRequiredProperty(schema, property) && !builder.nullable(propertySchema) {
						fieldType = graphql.NewNonNull(fieldType)
					}
					field := &graphql.Field{Type: fieldType, Description: builder.responseDescription}
					if graphQLSchemaIsMap(propertySchema, builder.components) {
						field.Resolve = graphQLMapEntriesResolver
					}
					fields[fieldName] = field
				}
				return fields
			}),
		})
		builder.named[name] = object
		return object, nil
	}
	if additionalProperties, exists := schema["additionalProperties"]; exists {
		valueSchema, ok := additionalProperties.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("free-form object has no fixed value schema")
		}
		valueType, err := builder.outputType(valueSchema, name+"Value")
		if err != nil {
			return nil, fmt.Errorf("map value: %w", err)
		}
		if !builder.nullable(valueSchema) {
			valueType = graphql.NewNonNull(valueType)
		}
		valueField := &graphql.Field{Type: valueType, Description: builder.responseDescription}
		if graphQLSchemaIsMap(valueSchema, builder.components) {
			valueField.Resolve = graphQLMapEntriesResolver
		}
		entryType := graphql.NewObject(graphql.ObjectConfig{Name: name + "Entry", Fields: graphql.Fields{
			"key":   &graphql.Field{Type: graphql.NewNonNull(graphql.String), Description: builder.responseDescription},
			"value": valueField,
		}})
		builder.named[entryType.Name()] = entryType
		listType := graphql.NewList(graphql.NewNonNull(entryType))
		builder.named[name] = listType
		return listType, nil
	}
	return nil, fmt.Errorf("free-form object has no fixed fields")
}

func (builder *graphQLResultTypeBuilder) oneOfType(schema map[string]interface{}, rawMembers interface{}, name string) (graphql.Output, error) {
	members := graphQLSchemaList(rawMembers)
	if len(members) == 0 {
		return nil, fmt.Errorf("oneOf has no schemas")
	}
	var concrete []map[string]interface{}
	for _, member := range members {
		memberType, _, memberErr := graphQLSchemaTypeName(member)
		if memberErr == nil && memberType == "null" {
			continue
		}
		concrete = append(concrete, member)
	}
	if len(concrete) == 1 {
		return builder.outputType(concrete[0], name)
	}
	discriminator, ok := schema["discriminator"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("oneOf with multiple types has no discriminator")
	}
	propertyName, _ := discriminator["propertyName"].(string)
	if propertyName == "" {
		return nil, fmt.Errorf("oneOf discriminator has no propertyName")
	}
	objects := make([]*graphql.Object, 0, len(concrete))
	memberByDiscriminator := make(map[string]*graphql.Object)
	mapping, _ := discriminator["mapping"].(map[string]interface{})
	for index, memberSchema := range concrete {
		memberType, err := builder.outputType(memberSchema, name+"Option"+strconv.Itoa(index+1))
		if err != nil {
			return nil, err
		}
		member, ok := memberType.(*graphql.Object)
		if !ok {
			return nil, fmt.Errorf("discriminated oneOf member is not an object")
		}
		objects = append(objects, member)
		memberName := member.Name()
		memberReference, _ := memberSchema["$ref"].(string)
		componentName := strings.TrimPrefix(memberReference, "#/components/schemas/")
		for value, rawTarget := range mapping {
			target, _ := rawTarget.(string)
			matchesComponent := componentName != "" && (target == componentName || strings.HasSuffix(target, "/"+componentName))
			if target == memberReference || matchesComponent || target == memberName || strings.HasSuffix(target, "/"+memberName) {
				memberByDiscriminator[value] = member
			}
		}
		implicitValue := memberName
		if componentName != memberReference && componentName != "" {
			implicitValue = componentName
		}
		if _, exists := memberByDiscriminator[implicitValue]; !exists {
			memberByDiscriminator[implicitValue] = member
		}
	}
	union := graphql.NewUnion(graphql.UnionConfig{
		Name:  name + "Union",
		Types: objects,
		ResolveType: func(p graphql.ResolveTypeParams) *graphql.Object {
			value, _ := graphQLLookupProperty(p.Value, propertyName)
			key, _ := value.(string)
			return memberByDiscriminator[key]
		},
	})
	builder.named[union.Name()] = union
	return union, nil
}

func (builder *graphQLResultTypeBuilder) nullable(schema map[string]interface{}) bool {
	resolved, _, err := graphQLResolveSchemaReference(schema, builder.components)
	if err != nil {
		return false
	}
	return graphQLSchemaNullable(resolved)
}

func graphQLResolveSchemaReference(schema, components map[string]interface{}) (map[string]interface{}, string, error) {
	if schema == nil {
		return nil, "", fmt.Errorf("schema is missing")
	}
	reference, _ := schema["$ref"].(string)
	if reference == "" {
		return schema, "", nil
	}
	const prefix = "#/components/schemas/"
	if !strings.HasPrefix(reference, prefix) {
		return nil, "", fmt.Errorf("unsupported schema reference %q", reference)
	}
	name := strings.TrimPrefix(reference, prefix)
	resolved, ok := components[name].(map[string]interface{})
	if !ok {
		return nil, "", fmt.Errorf("schema reference %q is missing", reference)
	}
	return resolved, name, nil
}

func graphQLSchemaTypeName(schema map[string]interface{}) (string, bool, error) {
	nullable, _ := schema["nullable"].(bool)
	rawType := schema["type"]
	if typeName, ok := rawType.(string); ok {
		return typeName, nullable, nil
	}
	if typeNames, ok := rawType.([]interface{}); ok {
		var found string
		for _, rawName := range typeNames {
			name, _ := rawName.(string)
			if name == "null" {
				nullable = true
				continue
			}
			if name == "" {
				continue
			}
			if found != "" && found != name {
				return "", false, fmt.Errorf("schema has a heterogeneous type list")
			}
			found = name
		}
		return found, nullable, nil
	}
	if typeNames, ok := rawType.([]string); ok {
		var found string
		for _, name := range typeNames {
			if name == "null" {
				nullable = true
				continue
			}
			if name == "" {
				continue
			}
			if found != "" && found != name {
				return "", false, fmt.Errorf("schema has a heterogeneous type list")
			}
			found = name
		}
		return found, nullable, nil
	}
	return "", nullable, fmt.Errorf("schema has no supported type")
}

func graphQLSchemaNullable(schema map[string]interface{}) bool {
	if nullable, _ := schema["nullable"].(bool); nullable {
		return true
	}
	typeName, nullable, err := graphQLSchemaTypeName(schema)
	if err == nil && nullable {
		return true
	}
	if rawMembers, exists := schema["oneOf"]; exists {
		for _, member := range graphQLSchemaList(rawMembers) {
			memberType, _, memberErr := graphQLSchemaTypeName(member)
			if memberErr == nil && memberType == "null" {
				return true
			}
		}
	}
	return typeName == "null"
}

func graphQLSchemaIsMap(schema, components map[string]interface{}) bool {
	resolved, _, err := graphQLResolveSchemaReference(schema, components)
	if err != nil {
		return false
	}
	_, exists := resolved["additionalProperties"]
	return exists
}

func graphQLRequiredProperty(schema map[string]interface{}, property string) bool {
	if required, ok := schema["required"].([]interface{}); ok {
		for _, item := range required {
			name, _ := item.(string)
			if name == property {
				return true
			}
		}
	}
	if required, ok := schema["required"].([]string); ok {
		for _, name := range required {
			if name == property {
				return true
			}
		}
	}
	return false
}

func graphQLSchemaList(value interface{}) []map[string]interface{} {
	switch list := value.(type) {
	case []map[string]interface{}:
		return list
	case []interface{}:
		result := make([]map[string]interface{}, 0, len(list))
		for _, item := range list {
			if schema, ok := item.(map[string]interface{}); ok {
				result = append(result, schema)
			}
		}
		return result
	default:
		return nil
	}
}

func graphQLTypeName(value string) string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == '_' || r == '-' || r == ' ' || r == '/' || r == '.'
	})
	var name strings.Builder
	for _, part := range parts {
		if part == "" {
			continue
		}
		name.WriteString(strings.ToUpper(part[:1]))
		name.WriteString(part[1:])
	}
	result := name.String()
	if result == "" {
		return "GraphResult"
	}
	if result[0] >= '0' && result[0] <= '9' {
		return "Graph" + result
	}
	return result
}

func graphQLMapEntriesResolver(p graphql.ResolveParams) (interface{}, error) {
	value, err := graphql.DefaultResolveFn(p)
	if err != nil || value == nil {
		return value, err
	}
	if graphQLMapEntriesAlreadyNormalized(value) {
		return value, nil
	}
	reflected := reflect.ValueOf(value)
	if reflected.Kind() != reflect.Map || reflected.Type().Key().Kind() != reflect.String {
		return value, nil
	}
	keys := reflected.MapKeys()
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	entries := make([]map[string]interface{}, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, map[string]interface{}{"key": key.String(), "value": reflected.MapIndex(key).Interface()})
	}
	return entries, nil
}

func graphQLMapEntriesAlreadyNormalized(value interface{}) bool {
	reflected := reflect.ValueOf(value)
	if reflected.Kind() != reflect.Slice || reflected.Len() == 0 {
		return false
	}
	first := reflected.Index(0)
	if first.Kind() == reflect.Interface {
		if first.IsNil() {
			return false
		}
		first = first.Elem()
	}
	if first.Kind() != reflect.Map || first.Type().Key().Kind() != reflect.String {
		return false
	}
	return first.MapIndex(reflect.ValueOf("key")).IsValid() && first.MapIndex(reflect.ValueOf("value")).IsValid()
}

func graphQLLookupProperty(value interface{}, property string) (interface{}, bool) {
	if values, ok := value.(map[string]interface{}); ok {
		if item, exists := values[property]; exists {
			return item, true
		}
		if item, exists := values[graphQLArgumentName(property)]; exists {
			return item, true
		}
	}
	return nil, false
}

func graphQLOutputSignature(output graphql.Output) string {
	switch typed := output.(type) {
	case *graphql.NonNull:
		return graphQLOutputSignature(typed.OfType) + "!"
	case *graphql.List:
		return "[" + graphQLOutputSignature(typed.OfType) + "]"
	case *graphql.Object:
		return "object:" + typed.Name()
	case *graphql.Union:
		return "union:" + typed.Name()
	case *graphql.Scalar:
		return "scalar:" + typed.Name()
	default:
		return fmt.Sprintf("%T", output)
	}
}

var graphQLInt64Output graphql.Output = graphql.NewScalar(graphql.ScalarConfig{
	Name:      "Int64",
	Serialize: graphQLSerializeInt64,
})

var graphQLUInt64Output graphql.Output = graphql.NewScalar(graphql.ScalarConfig{
	Name:      "UInt64",
	Serialize: graphQLSerializeUInt64,
})

func graphQLSerializeInt64(value interface{}) interface{} {
	switch number := value.(type) {
	case int:
		return int64(number)
	case int32:
		return int64(number)
	case int64:
		return number
	case uint:
		if uint64(number) <= uint64(1<<63-1) {
			return int64(number)
		}
	case uint32:
		return int64(number)
	case uint64:
		if number <= uint64(1<<63-1) {
			return int64(number)
		}
	}
	return nil
}

func graphQLSerializeUInt64(value interface{}) interface{} {
	switch number := value.(type) {
	case int:
		if number >= 0 {
			return uint64(number)
		}
	case int32:
		if number >= 0 {
			return uint64(number)
		}
	case int64:
		if number >= 0 {
			return uint64(number)
		}
	case uint:
		return uint64(number)
	case uint32:
		return uint64(number)
	case uint64:
		return number
	}
	return nil
}

func (s *Server) resolveHealth(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	return healthGraphData(s.healthSnapshot(request), i18n.Resolve(request).Meta.Language), nil
}

func (s *Server) resolveSecurityOverview(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	overview := s.securityOverview(request)
	var reportURL *string
	if overview.ReportURL != nil {
		reportURL = *overview.ReportURL
	}
	return map[string]any{
		"contacts": overview.Contacts, "expires": overview.Expires,
		"pgp":       map[string]any{"available": overview.PGP.Available, "url": overview.PGP.URL, "fingerprint": overview.PGP.Fingerprint},
		"policyUrl": overview.PolicyURL, "thanksUrl": overview.ThanksURL, "reportUrl": reportURL,
	}, nil
}

func (s *Server) resolveSecurityPolicy(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	return map[string]any{"policy": s.securityPolicy(request)}, nil
}

func (s *Server) resolveSecurityThanks(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	entries, err := s.securityThanksEntries(request)
	if err != nil {
		return nil, graphExecutionError{code: "MAINTENANCE", status: http.StatusServiceUnavailable, message: "service unavailable"}
	}
	return map[string]any{"entries": entries}, nil
}

func healthGraphData(snapshot healthResponse, language string) map[string]any {
	checkNames := make([]string, 0, len(snapshot.Checks))
	for name := range snapshot.Checks {
		checkNames = append(checkNames, name)
	}
	sort.Strings(checkNames)
	checks := make([]map[string]any, 0, len(checkNames))
	for _, name := range checkNames {
		status := string(snapshot.Checks[name])
		checks = append(checks, map[string]any{
			"name": name, "status": status,
			"message": i18n.Text(language, "health.check_status."+status),
		})
	}
	stats := []map[string]any{
		{"name": "requests_total", "value": snapshot.Stats.RequestsTotal},
		{"name": "requests_24h", "value": snapshot.Stats.Requests24h},
		{"name": "active_connections", "value": snapshot.Stats.ActiveConnections},
	}
	sort.Slice(stats, func(i, j int) bool {
		return stats[i]["name"].(string) < stats[j]["name"].(string)
	})
	result := map[string]any{
		"project": snapshot.Project, "status": snapshot.Status, "pendingRestart": snapshot.PendingRestart,
		"restartReason": snapshot.RestartReason, "version": snapshot.Version,
		"goVersion": snapshot.GoVersion, "build": snapshot.Build, "uptime": snapshot.Uptime,
		"mode": snapshot.Mode, "dbType": snapshot.DBType, "dbLocality": snapshot.DBLocality,
		"timestamp": snapshot.Timestamp, "features": map[string]any{
			"geoip": snapshot.Features.GeoIP, "tor": snapshot.Features.Tor, "i2p": snapshot.Features.I2P,
		}, "checks": checks, "stats": stats,
	}
	if len(snapshot.DegradedReasons) > 0 {
		result["degradedReasons"] = snapshot.DegradedReasons
	}
	if snapshot.Maintenance != nil {
		result["maintenance"] = map[string]any{
			"reason": snapshot.Maintenance.Reason, "message": snapshot.Maintenance.Message,
			"since": snapshot.Maintenance.Since, "selfHealing": map[string]any{
				"enabled": snapshot.Maintenance.SelfHealing.Enabled, "exhausted": snapshot.Maintenance.SelfHealing.Exhausted,
				"attempts": snapshot.Maintenance.SelfHealing.Attempts, "lastAttempt": snapshot.Maintenance.SelfHealing.LastAttempt,
				"nextAttempt": snapshot.Maintenance.SelfHealing.NextAttempt,
			},
		}
	}
	return result
}

func (s *Server) resolveHomepage(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	request = requestWithGraphLanguage(request, argString(p, "lang"))
	locale := i18n.Resolve(request)
	return homepageGraphData(s.homepage(locale.Messages, locale.Meta.Language)), nil
}

func (s *Server) resolveVersionedAPIRoot(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	data := s.autodiscoverData(request)
	platforms := make([]string, 0, len(data.CLIVersions))
	for platform := range data.CLIVersions {
		platforms = append(platforms, platform)
	}
	sort.Strings(platforms)
	versions := make([]map[string]any, 0, len(platforms))
	for _, platform := range platforms {
		versionData := data.CLIVersions[platform]
		keys := make([]string, 0, len(versionData))
		for key := range versionData {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		values := make([]map[string]string, 0, len(keys))
		for _, key := range keys {
			values = append(values, map[string]string{"key": key, "value": versionData[key]})
		}
		versions = append(versions, map[string]any{"key": platform, "value": values})
	}
	return map[string]any{
		"name": data.Name, "version": data.Version,
		"api":   map[string]any{"currentVersion": data.API.CurrentVersion},
		"onion": graphOptionalString(data.Onion), "i2p": graphOptionalString(data.I2P),
		"cliVersions": versions, "cliMinVersion": graphOptionalString(data.CLIMinVersion),
		"urls": data.URLs,
	}, nil
}

func graphOptionalString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func requestWithGraphLanguage(request *http.Request, language string) *http.Request {
	if language == "" {
		return request
	}
	request = request.Clone(request.Context())
	requestURL := *request.URL
	request.URL = &requestURL
	query := request.URL.Query()
	query.Set("lang", language)
	request.URL.RawQuery = query.Encode()
	return request
}

func homepageGraphData(homepage homepageData) map[string]any {
	actions := make([]map[string]any, 0, len(homepage.Actions))
	for _, action := range homepage.Actions {
		actions = append(actions, map[string]any{"id": action.ID, "label": action.Label, "url": action.URL, "primary": action.Primary})
	}
	stats := make([]map[string]any, 0, len(homepage.Stats))
	for _, stat := range homepage.Stats {
		stats = append(stats, map[string]any{"id": stat.ID, "label": stat.Label, "value": stat.Value})
	}
	sections := make([]map[string]any, 0, len(homepage.Sections))
	for _, section := range homepage.Sections {
		items := make([]map[string]any, 0, len(section.Items))
		for _, item := range section.Items {
			items = append(items, map[string]any{"id": item.ID, "label": item.Label, "url": item.URL, "description": item.Description})
		}
		sections = append(sections, map[string]any{"id": section.ID, "title": section.Title, "description": section.Description, "items": items})
	}
	var badge any
	if homepage.Badge != nil {
		badge = map[string]any{"label": homepage.Badge.Label, "status": homepage.Badge.Status}
	}
	return map[string]any{"title": homepage.Title, "description": homepage.Description, "badge": badge, "leadComponent": homepage.LeadComponent, "actions": actions, "stats": stats, "sections": sections}
}

func (s *Server) resolveDictionaries(p graphql.ResolveParams) (interface{}, error) {
	start, end, sortField, descending, err := graphSortAndPage(p, "key", "name", "version", "license")
	if err != nil {
		return nil, err
	}
	language := strings.ToLower(argString(p, "language"))
	contentType := strings.ToLower(argString(p, "contentType"))
	items := make([]dictionaryResponse, 0)
	for _, source := range filterSources(s.Catalog.Sources(), language, contentType) {
		items = append(items, publicDictionary(source))
	}
	if sortField != "" {
		sort.SliceStable(items, func(i, j int) bool {
			left, right := dictionarySortValue(items[i], sortField), dictionarySortValue(items[j], sortField)
			if descending {
				return left > right
			}
			return left < right
		})
	}
	result := make([]map[string]interface{}, 0)
	for _, public := range pageItems(items, start, end) {
		result = append(result, dictionaryGraphData(public))
	}
	return result, nil
}

func (s *Server) resolveDictionarySource(p graphql.ResolveParams) (interface{}, error) {
	source, ok := s.Catalog.Source(argString(p, "source"))
	if !ok {
		return nil, graphExecutionError{code: "NOT_FOUND", status: http.StatusNotFound, message: "Dictionary source not found"}
	}
	return dictionaryGraphData(publicDictionary(source)), nil
}

func dictionaryGraphData(public dictionaryResponse) map[string]interface{} {
	return map[string]interface{}{
		"key": public.Key, "name": public.Name, "description": public.Description,
		"languages": public.Languages, "contentTypes": public.ContentTypes, "publisher": public.Publisher,
		"attribution": public.Attribution, "version": public.Version, "license": public.License,
		"licenseUrl": public.LicenseURL, "origin": public.Origin, "retrieved": public.Retrieved,
		"modifications": public.Modifications, "archiveUrl": public.ArchiveURL,
	}
}

func (s *Server) resolveDefinitions(p graphql.ResolveParams) (interface{}, error) {
	term := argString(p, "term")
	if term == "" {
		return nil, graphAPIError(p, "error.term_required", http.StatusBadRequest)
	}
	return s.graphLookup(p, argString(p, "database"), "exact", term, false)
}

func (s *Server) resolveEntries(p graphql.ResolveParams) (interface{}, error) {
	database, headword := argString(p, "database"), argString(p, "headword")
	if database == "" || headword == "" {
		return nil, graphAPIError(p, "error.entry_required", http.StatusBadRequest)
	}
	return s.graphLookup(p, database, "exact", headword, true)
}

func (s *Server) graphLookup(p graphql.ResolveParams, database, strategy, term string, entryOnly bool) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	entries, message := s.lookup(request, database, strategy, term)
	if message != "" {
		key := message
		if translated, ok := i18n.Resolve(request).Messages[key]; ok {
			message = translated
		}
		code, status := "BAD_REQUEST", http.StatusBadRequest
		if key == "error.unknown_database" || key == "error.no_match" {
			code, status = "NOT_FOUND", http.StatusNotFound
		} else if key == "error.unavailable" {
			code, status = "SERVER_ERROR", http.StatusInternalServerError
		} else if validationErrorKey(key) {
			code, status = "VALIDATION_FAILED", http.StatusUnprocessableEntity
		}
		return nil, graphExecutionError{code: code, status: status, message: message}
	}
	if entryOnly && len(entries) == 0 {
		return nil, graphAPIError(p, "error.no_match", http.StatusNotFound)
	}
	start, end, sortField, descending, err := graphSortAndPage(p, "database", "headword", "source", "license")
	if err != nil {
		return nil, err
	}
	sortLookupEntries(entries, sortField, descending)
	return pageItems(entries, start, end), nil
}

func graphAPIError(p graphql.ResolveParams, key string, status int) error {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	locale := i18n.Resolve(request)
	message := locale.Messages[key]
	if message == "" {
		message = locale.Messages["error.unavailable"]
	}
	if status == http.StatusBadRequest && validationErrorKey(key) {
		status = http.StatusUnprocessableEntity
	}
	return graphExecutionError{code: apiErrorCode(status, key), status: status, message: message}
}

func graphSortAndPage(p graphql.ResolveParams, allowed ...string) (int, int, string, bool, error) {
	page, limit := 1, 250
	if value, ok := p.Args["page"].(int); ok {
		page = value
	}
	if value, ok := p.Args["limit"].(int); ok {
		limit = value
	}
	maxInt := int(^uint(0) >> 1)
	if page < 1 || limit < 1 || limit > 250 || page-1 > (maxInt-limit)/limit {
		return 0, 0, "", false, graphAPIError(p, "error.invalid_pagination", http.StatusBadRequest)
	}
	sortField, _ := p.Args["sort"].(string)
	order, _ := p.Args["order"].(string)
	sortField = strings.ToLower(strings.TrimSpace(sortField))
	order = strings.ToLower(strings.TrimSpace(order))
	if sortField == "" && order != "" || order != "" && order != "asc" && order != "desc" {
		return 0, 0, "", false, graphAPIError(p, "error.invalid_sort", http.StatusBadRequest)
	}
	if sortField != "" {
		valid := false
		for _, candidate := range allowed {
			if sortField == candidate {
				valid = true
				break
			}
		}
		if !valid {
			return 0, 0, "", false, graphAPIError(p, "error.invalid_sort", http.StatusBadRequest)
		}
	}
	start := (page - 1) * limit
	return start, start + limit, sortField, order == "desc", nil
}

func (s *Server) resolveMatches(p graphql.ResolveParams) (interface{}, error) {
	term, database, strategy := argString(p, "term"), argString(p, "database"), argString(p, "strategy")
	if term == "" {
		return nil, graphAPIError(p, "error.term_required", http.StatusBadRequest)
	}
	if strategy == "" {
		strategy = "exact"
	}
	var supported bool
	strategy, supported = dictd.NormalizeMatchingStrategy(strategy)
	if !supported {
		return nil, graphAPIError(p, "error.invalid_matching", http.StatusBadRequest)
	}
	result := make([]map[string]interface{}, 0)
	selected := s.selected(database)
	if len(selected) == 0 {
		return nil, graphAPIError(p, "error.unknown_database", http.StatusNotFound)
	}
	start, end, sortField, descending, err := graphSortAndPage(p, "database")
	if err != nil {
		return nil, err
	}
	for _, db := range selected {
		words, err := db.Match(p.Context, strategy, term)
		if err != nil {
			return nil, graphAPIError(p, "error.invalid_matching", http.StatusBadRequest)
		}
		if len(words) > 0 {
			result = append(result, map[string]interface{}{"database": db.Name(), "matches": words})
		}
	}
	if sortField != "" {
		sort.SliceStable(result, func(i, j int) bool {
			left, right := strings.ToLower(result[i]["database"].(string)), strings.ToLower(result[j]["database"].(string))
			if descending {
				return left > right
			}
			return left < right
		})
	}
	return pageItems(result, start, end), nil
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
