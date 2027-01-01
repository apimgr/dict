package server

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
)

func applyOpenAPIGraphQLArguments(fields graphql.Fields, document map[string]interface{}) error {
	paths, _ := document["paths"].(map[string]interface{})
	seen := make(map[string]graphql.FieldConfigArgument)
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
		arguments := make(graphql.FieldConfigArgument)
		parameters, _ := operation["parameters"].([]map[string]interface{})
		for _, parameter := range parameters {
			location, _ := parameter["in"].(string)
			if location != "path" && location != "query" {
				continue
			}
			name, _ := parameter["name"].(string)
			if name == "" {
				return fmt.Errorf("OpenAPI GET %s has a parameter without a name", path)
			}
			argumentName := graphQLArgumentName(name)
			if _, exists := arguments[argumentName]; exists {
				return fmt.Errorf("OpenAPI GET %s has duplicate GraphQL argument %q", path, argumentName)
			}
			schema, _ := parameter["schema"].(map[string]interface{})
			argumentType, err := graphQLArgumentType(schema)
			if err != nil {
				return fmt.Errorf("OpenAPI GET %s parameter %q: %w", path, name, err)
			}
			if required, _ := parameter["required"].(bool); required {
				argumentType = graphql.NewNonNull(argumentType)
			}
			arguments[argumentName] = &graphql.ArgumentConfig{Type: argumentType}
		}
		if previous, exists := seen[fieldName]; exists && !sameGraphQLArguments(previous, arguments) {
			return fmt.Errorf("OpenAPI GET operations for GraphQL field %q declare different arguments", fieldName)
		}
		seen[fieldName] = arguments
		field.Args = arguments
	}
	return nil
}

func graphQLArgumentName(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' })
	if len(parts) == 0 {
		return name
	}
	result := strings.ToLower(parts[0][:1]) + parts[0][1:]
	for _, part := range parts[1:] {
		if part == "" {
			continue
		}
		result += strings.ToUpper(part[:1]) + part[1:]
	}
	return result
}

func graphQLArgumentType(schema map[string]interface{}) (graphql.Type, error) {
	typeName, _ := schema["type"].(string)
	if typeName == "" {
		return nil, fmt.Errorf("parameter schema has no supported type")
	}
	switch typeName {
	case "string":
		return graphql.String, nil
	case "boolean":
		return graphql.Boolean, nil
	case "integer":
		format, _ := schema["format"].(string)
		if format == "" || format == "int32" {
			return graphql.Int, nil
		}
		if format == "int64" || format == "uint64" {
			if format == "uint64" {
				return graphQLUInt64Argument, nil
			}
			return graphQLInt64Argument, nil
		}
		return nil, fmt.Errorf("unsupported integer format %q", format)
	case "number":
		return graphql.Float, nil
	default:
		return nil, fmt.Errorf("unsupported parameter type %q", typeName)
	}
}

var graphQLInt64Argument graphql.Type = graphql.NewScalar(graphql.ScalarConfig{
	Name: "Int64",
	Serialize: func(value interface{}) interface{} {
		return value
	},
	ParseValue: func(value interface{}) interface{} {
		parsed, err := strconv.ParseInt(fmt.Sprint(value), 10, 64)
		if err != nil {
			return nil
		}
		return parsed
	},
	ParseLiteral: func(value ast.Value) interface{} {
		parsed, err := strconv.ParseInt(fmt.Sprint(value.GetValue()), 10, 64)
		if err != nil {
			return nil
		}
		return parsed
	},
})

var graphQLUInt64Argument graphql.Type = graphql.NewScalar(graphql.ScalarConfig{
	Name: "UInt64",
	Serialize: func(value interface{}) interface{} {
		return value
	},
	ParseValue: func(value interface{}) interface{} {
		parsed, err := strconv.ParseUint(fmt.Sprint(value), 10, 64)
		if err != nil {
			return nil
		}
		return parsed
	},
	ParseLiteral: func(value ast.Value) interface{} {
		parsed, err := strconv.ParseUint(fmt.Sprint(value.GetValue()), 10, 64)
		if err != nil {
			return nil
		}
		return parsed
	},
})

func sameGraphQLArguments(left, right graphql.FieldConfigArgument) bool {
	if len(left) != len(right) {
		return false
	}
	for name, argument := range left {
		other, exists := right[name]
		if !exists || fmt.Sprint(argument.Type) != fmt.Sprint(other.Type) {
			return false
		}
	}
	return true
}
