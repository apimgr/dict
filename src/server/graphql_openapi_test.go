package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/graphql-go/graphql"
)

func TestGraphQLResponseDataSchemaUnwrapsOnlyStandardEnvelope(t *testing.T) {
	rawDataProperty := map[string]interface{}{"type": "string"}
	rawResponseSchema := map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"data":  rawDataProperty,
			"value": map[string]interface{}{"type": "integer"},
		},
		"required": []interface{}{"data", "value"},
	}
	result, required, err := graphQLResponseDataSchema(graphQLTestOperation(rawResponseSchema), nil)
	if err != nil {
		t.Fatalf("raw response schema: %v", err)
	}
	properties, _ := result["properties"].(map[string]interface{})
	returnedDataProperty, ok := properties["data"].(map[string]interface{})
	if !required || !ok || len(properties) != 2 || returnedDataProperty["type"] != "string" {
		t.Fatalf("raw data field was treated as an envelope: required=%t schema=%#v", required, result)
	}

	envelopeDataSchema := map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"result": map[string]interface{}{"type": "string"},
		},
	}
	envelopeSchema := map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"ok":   map[string]interface{}{"type": "boolean"},
			"data": envelopeDataSchema,
		},
		"required": []interface{}{"ok", "data"},
	}
	result, required, err = graphQLResponseDataSchema(graphQLTestOperation(envelopeSchema), nil)
	if err != nil {
		t.Fatalf("standard response envelope: %v", err)
	}
	resultProperties, _ := result["properties"].(map[string]interface{})
	if !required || len(resultProperties) != 1 || resultProperties["result"] == nil {
		t.Fatalf("standard envelope was not unwrapped: required=%t schema=%#v", required, result)
	}
}

func graphQLTestOperation(responseSchema map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"responses": map[string]interface{}{
			"200": map[string]interface{}{
				"content": map[string]interface{}{
					"application/json": map[string]interface{}{"schema": responseSchema},
				},
			},
		},
	}
}

func TestGraphQLDiscriminatorMappingsUseExplicitAndImplicitSchemaNames(t *testing.T) {
	components := map[string]interface{}{
		"animal-cat": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"},
			},
		},
		"animal-dog": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind": map[string]interface{}{"type": "string"},
				"name": map[string]interface{}{"type": "string"},
			},
		},
	}
	builder := &graphQLResultTypeBuilder{components: components, named: make(map[string]graphql.Output)}
	resultType, err := builder.outputType(map[string]interface{}{
		"oneOf": []interface{}{
			map[string]interface{}{"$ref": "#/components/schemas/animal-cat"},
			map[string]interface{}{"$ref": "#/components/schemas/animal-dog"},
		},
		"discriminator": map[string]interface{}{
			"propertyName": "kind",
			"mapping":      map[string]interface{}{"kitty": "#/components/schemas/animal-cat"},
		},
	}, "Animal")
	if err != nil {
		t.Fatalf("build discriminated result type: %v", err)
	}
	response := map[string]interface{}{}
	query := graphql.NewObject(graphql.ObjectConfig{Name: "Query", Fields: graphql.Fields{
		"animal": &graphql.Field{Type: resultType, Resolve: func(graphql.ResolveParams) (interface{}, error) {
			return response, nil
		}},
	}})
	schema, err := graphql.NewSchema(graphql.SchemaConfig{Query: query})
	if err != nil {
		t.Fatalf("build test schema: %v", err)
	}
	for _, test := range []struct {
		kind     string
		concrete string
		name     string
	}{
		{kind: "kitty", concrete: "AnimalCat", name: "Milo"},
		{kind: "animal-dog", concrete: "AnimalDog", name: "Rex"},
	} {
		response = map[string]interface{}{"kind": test.kind, "name": test.name}
		query := fmt.Sprintf(`{ animal { ... on %s { name } } }`, test.concrete)
		result := graphql.Do(graphql.Params{Schema: schema, RequestString: query})
		if len(result.Errors) != 0 {
			t.Fatalf("discriminator mapping %q failed: %v", test.kind, result.Errors)
		}
		data, ok := result.Data.(map[string]interface{})
		if !ok {
			t.Fatalf("GraphQL data has type %T, want map", result.Data)
		}
		got, ok := data["animal"].(map[string]interface{})
		if !ok || got["name"] != test.name {
			t.Fatalf("GraphQL discriminator result for %q = %#v, want name %q", test.kind, data["animal"], test.name)
		}
	}
}

func TestGraphQLResultsMatchOpenAPIDataSchemas(t *testing.T) {
	server := testHandler(t)
	openAPI, _, err := server.apiSnapshotDocuments()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths      map[string]map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatal(err)
	}
	schema, err := server.graphqlSchema("en")
	if err != nil {
		t.Fatal(err)
	}
	for path, methods := range document.Paths {
		operation := methods["get"]
		fieldName, _ := operation["x-graphql-field"].(string)
		if fieldName == "" || fieldName == "-" {
			continue
		}
		rootField := schema.QueryType().Fields()[fieldName]
		if rootField == nil {
			t.Errorf("OpenAPI GET %s declares missing GraphQL field %q", path, fieldName)
			continue
		}
		if fieldName == "health" {
			if err := graphQLTestMatchHealthOutput(rootField.Type, document.Components.Schemas); err != nil {
				t.Errorf("GraphQL health result does not match the documented normalized health payload: %v", err)
			}
			continue
		}
		response, _ := operation["responses"].(map[string]any)
		success, _ := response["200"].(map[string]any)
		content, _ := success["content"].(map[string]any)
		jsonContent, _ := content["application/json"].(map[string]any)
		responseSchema, _ := jsonContent["schema"].(map[string]any)
		dataSchema, required, err := graphQLTestResponseDataSchema(responseSchema, document.Components.Schemas)
		if err != nil {
			t.Errorf("OpenAPI GET %s: %v", path, err)
			continue
		}
		if err := graphQLTestMatchOutput(rootField.Type, dataSchema, required, document.Components.Schemas); err != nil {
			t.Errorf("GraphQL field %q does not match OpenAPI GET %s data schema: %v", fieldName, path, err)
		}
	}
}

func graphQLTestMatchHealthOutput(output graphql.Output, components map[string]map[string]any) error {
	health, ok := unwrapGraphQLResultType(output).(*graphql.Object)
	if !ok {
		return fmt.Errorf("health result is %T, not an object", output)
	}
	checksSchema := map[string]any{
		"type": "array",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":    map[string]any{"type": "string"},
				"status":  map[string]any{"type": "string"},
				"message": map[string]any{"type": "string"},
			},
			"required": []any{"name", "status", "message"},
		},
	}
	statsSchema := map[string]any{
		"type": "array",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":  map[string]any{"type": "string"},
				"value": map[string]any{"type": "integer", "format": "uint64"},
			},
			"required": []any{"name", "value"},
		},
	}
	for name, expected := range map[string]map[string]any{"checks": checksSchema, "stats": statsSchema} {
		field := health.Fields()[name]
		if field == nil {
			return fmt.Errorf("health field %q is absent", name)
		}
		if err := graphQLTestMatchOutput(field.Type, expected, true, components); err != nil {
			return fmt.Errorf("field %q: %w", name, err)
		}
	}
	return nil
}

func graphQLTestResponseDataSchema(schema map[string]any, components map[string]map[string]any) (map[string]any, bool, error) {
	resolved := resolveOpenAPITestSchema(schema, components)
	properties, _ := resolved["properties"].(map[string]any)
	data, exists := properties["data"].(map[string]any)
	if !exists {
		return schema, true, nil
	}
	required := false
	for _, value := range graphQLTestStringList(resolved["required"]) {
		if value == "data" {
			required = true
		}
	}
	return data, required, nil
}

func graphQLTestMatchOutput(output graphql.Output, rawSchema map[string]any, required bool, components map[string]map[string]any) error {
	schema := resolveOpenAPITestSchema(rawSchema, components)
	nonNull, isNonNull := output.(*graphql.NonNull)
	if required && !graphQLTestNullable(schema) && !isNonNull {
		return fmt.Errorf("required schema is nullable in GraphQL")
	}
	if !required || graphQLTestNullable(schema) {
		if isNonNull {
			return fmt.Errorf("nullable or optional schema is non-null in GraphQL")
		}
	}
	if isNonNull {
		output = nonNull.OfType
	}
	if rawOneOf, exists := schema["oneOf"]; exists {
		members := graphQLTestSchemaList(rawOneOf)
		if len(members) > 0 && len(members) < 3 && (len(members) == 1 || graphQLTestSchemaType(members[0]) == "null" || graphQLTestSchemaType(members[1]) == "null") {
			for _, member := range members {
				if graphQLTestSchemaType(member) != "null" {
					return graphQLTestMatchOutput(output, member, false, components)
				}
			}
		}
		if _, ok := output.(*graphql.Union); !ok {
			return fmt.Errorf("discriminated oneOf is not a GraphQL union")
		}
		return nil
	}
	typeName := graphQLTestSchemaType(schema)
	if typeName == "object" {
		if _, mapSchema := schema["additionalProperties"]; mapSchema {
			list, ok := output.(*graphql.List)
			if !ok {
				return fmt.Errorf("map is not a GraphQL list of entries")
			}
			entry, ok := unwrapGraphQLResultType(list.OfType).(*graphql.Object)
			if !ok || entry.Fields()["key"] == nil || entry.Fields()["value"] == nil {
				return fmt.Errorf("map entries do not expose key and value")
			}
			valueSchema, ok := schema["additionalProperties"].(map[string]any)
			if !ok {
				return fmt.Errorf("map has no value schema")
			}
			return graphQLTestMatchOutput(entry.Fields()["value"].Type, valueSchema, true, components)
		}
		object, ok := output.(*graphql.Object)
		if !ok {
			return fmt.Errorf("object schema maps to %T", output)
		}
		properties, _ := schema["properties"].(map[string]any)
		for property, rawProperty := range properties {
			propertySchema, ok := rawProperty.(map[string]any)
			if !ok {
				return fmt.Errorf("property %q has no schema", property)
			}
			name := graphQLArgumentName(property)
			field := object.Fields()[name]
			if field == nil {
				return fmt.Errorf("object property %q is absent", property)
			}
			propertyRequired := false
			for _, item := range graphQLTestStringList(schema["required"]) {
				if item == property {
					propertyRequired = true
				}
			}
			if err := graphQLTestMatchOutput(field.Type, propertySchema, propertyRequired, components); err != nil {
				return fmt.Errorf("property %q: %w", property, err)
			}
		}
		if len(object.Fields()) != len(properties) {
			return fmt.Errorf("GraphQL object has %d fields; OpenAPI object has %d properties", len(object.Fields()), len(properties))
		}
		return nil
	}
	if typeName == "array" {
		list, ok := output.(*graphql.List)
		if !ok {
			return fmt.Errorf("array schema maps to %T", output)
		}
		itemSchema, ok := schema["items"].(map[string]any)
		if !ok {
			return fmt.Errorf("array has no item schema")
		}
		return graphQLTestMatchOutput(list.OfType, itemSchema, true, components)
	}
	expected := ""
	switch typeName {
	case "string":
		expected = "String"
	case "boolean":
		expected = "Boolean"
	case "number":
		expected = "Float"
	case "integer":
		expected = "Int"
		if schema["format"] == "int64" {
			expected = "Int64"
		} else if schema["format"] == "uint64" {
			expected = "UInt64"
		}
	default:
		return fmt.Errorf("unsupported OpenAPI schema type %q", typeName)
	}
	scalar, ok := output.(*graphql.Scalar)
	if !ok || scalar.Name() != expected {
		return fmt.Errorf("expected scalar %s, got %T", expected, output)
	}
	return nil
}

func graphQLTestNullable(schema map[string]any) bool {
	if nullable, _ := schema["nullable"].(bool); nullable {
		return true
	}
	if types, ok := schema["type"].([]any); ok {
		for _, member := range types {
			if member == "null" {
				return true
			}
		}
	}
	for _, member := range graphQLTestSchemaList(schema["oneOf"]) {
		if graphQLTestSchemaType(member) == "null" {
			return true
		}
	}
	return false
}

func graphQLTestSchemaType(schema map[string]any) string {
	typeName, _ := schema["type"].(string)
	if typeName != "" {
		return typeName
	}
	if types, ok := schema["type"].([]any); ok {
		for _, item := range types {
			if value, ok := item.(string); ok && value != "null" {
				return value
			}
		}
	}
	return ""
}

func graphQLTestSchemaList(value any) []map[string]any {
	items, _ := value.([]any)
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if schema, ok := item.(map[string]any); ok {
			result = append(result, schema)
		}
	}
	return result
}

func graphQLTestStringList(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		if value, ok := item.(string); ok {
			result = append(result, value)
		}
	}
	return result
}

func resolveOpenAPITestSchema(schema map[string]any, components map[string]map[string]any) map[string]any {
	reference, _ := schema["$ref"].(string)
	name := strings.TrimPrefix(reference, "#/components/schemas/")
	if name == reference || name == "" {
		return schema
	}
	if resolved, exists := components[name]; exists {
		return resolved
	}
	return schema
}

func unwrapGraphQLResultType(output graphql.Output) graphql.Output {
	for {
		switch wrapped := output.(type) {
		case *graphql.NonNull:
			output = wrapped.OfType
		case *graphql.List:
			output = wrapped.OfType
		default:
			return output
		}
	}
}
