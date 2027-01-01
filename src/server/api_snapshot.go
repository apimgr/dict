package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/graphql-go/graphql"
)

func (s *Server) apiSnapshotDocuments() ([]byte, []byte, error) {
	s.Handler()
	openAPI, err := json.MarshalIndent(s.openapiDocument("en"), "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("encode OpenAPI snapshot: %w", err)
	}
	openAPI = append(openAPI, '\n')
	schema, err := s.graphqlSchema("en")
	if err != nil {
		return nil, nil, fmt.Errorf("build GraphQL snapshot: %w", err)
	}
	graphqlSDL, err := printGraphQLSchema(schema)
	if err != nil {
		return nil, nil, fmt.Errorf("print GraphQL snapshot: %w", err)
	}
	return openAPI, graphqlSDL, nil
}

func printGraphQLSchema(schema graphql.Schema) ([]byte, error) {
	types := map[string]graphql.Type{}
	var collect func(graphql.Type) error
	collect = func(value graphql.Type) error {
		switch typed := value.(type) {
		case *graphql.NonNull:
			return collect(typed.OfType)
		case *graphql.List:
			return collect(typed.OfType)
		case *graphql.Scalar:
			if typed.Name() != "String" && typed.Name() != "Int" && typed.Name() != "Float" && typed.Name() != "Boolean" && typed.Name() != "ID" {
				types[typed.Name()] = typed
			}
		case *graphql.Object:
			if _, exists := types[typed.Name()]; exists {
				return nil
			}
			types[typed.Name()] = typed
			fields := typed.Fields()
			for _, name := range sortedFieldNames(fields) {
				field := fields[name]
				if err := collect(field.Type); err != nil {
					return err
				}
				for _, argument := range field.Args {
					if err := collect(argument.Type); err != nil {
						return err
					}
				}
			}
		case *graphql.Enum:
			types[typed.Name()] = typed
		case *graphql.InputObject:
			if _, exists := types[typed.Name()]; exists {
				return nil
			}
			types[typed.Name()] = typed
			fields := typed.Fields()
			for _, name := range sortedInputFieldNames(fields) {
				if err := collect(fields[name].Type); err != nil {
					return err
				}
			}
		case *graphql.Interface:
			if _, exists := types[typed.Name()]; exists {
				return nil
			}
			types[typed.Name()] = typed
			fields := typed.Fields()
			for _, name := range sortedFieldNames(fields) {
				field := fields[name]
				if err := collect(field.Type); err != nil {
					return err
				}
				for _, argument := range field.Args {
					if err := collect(argument.Type); err != nil {
						return err
					}
				}
			}
		case *graphql.Union:
			types[typed.Name()] = typed
			for _, member := range typed.Types() {
				if err := collect(member); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unsupported GraphQL type %T", value)
		}
		return nil
	}
	if err := collect(schema.QueryType()); err != nil {
		return nil, err
	}

	names := make([]string, 0, len(types))
	for name := range types {
		if name != "Query" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var output bytes.Buffer
	if err := writeGraphQLObject(&output, schema.QueryType()); err != nil {
		return nil, err
	}
	for _, name := range names {
		if err := writeGraphQLType(&output, types[name]); err != nil {
			return nil, err
		}
	}
	return output.Bytes(), nil
}

func writeGraphQLType(output *bytes.Buffer, value graphql.Type) error {
	switch typed := value.(type) {
	case *graphql.Scalar:
		writeGraphQLDescription(output, typed.Description())
		fmt.Fprintf(output, "scalar %s\n\n", typed.Name())
	case *graphql.Object:
		return writeGraphQLObject(output, typed)
	case *graphql.Enum:
		writeGraphQLDescription(output, typed.Description())
		fmt.Fprintf(output, "enum %s {\n", typed.Name())
		values := typed.Values()
		sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
		for _, item := range values {
			writeGraphQLDescriptionIndented(output, item.Description, "  ")
			fmt.Fprintf(output, "  %s\n", item.Name)
		}
		output.WriteString("}\n\n")
	case *graphql.InputObject:
		writeGraphQLDescription(output, typed.Description())
		fmt.Fprintf(output, "input %s {\n", typed.Name())
		fields := typed.Fields()
		for _, name := range sortedInputFieldNames(fields) {
			field := fields[name]
			writeGraphQLDescriptionIndented(output, field.Description(), "  ")
			fmt.Fprintf(output, "  %s: %s\n", name, field.Type.String())
		}
		output.WriteString("}\n\n")
	case *graphql.Interface:
		writeGraphQLDescription(output, typed.Description())
		fmt.Fprintf(output, "interface %s {\n", typed.Name())
		if err := writeGraphQLFields(output, typed.Fields()); err != nil {
			return err
		}
		output.WriteString("}\n\n")
	case *graphql.Union:
		writeGraphQLDescription(output, typed.Description())
		members := typed.Types()
		names := make([]string, 0, len(members))
		for _, member := range members {
			names = append(names, member.Name())
		}
		sort.Strings(names)
		fmt.Fprintf(output, "union %s = %s\n\n", typed.Name(), strings.Join(names, " | "))
	default:
		return fmt.Errorf("unsupported GraphQL type %T", value)
	}
	return nil
}

func writeGraphQLObject(output *bytes.Buffer, object *graphql.Object) error {
	writeGraphQLDescription(output, object.Description())
	fmt.Fprintf(output, "type %s {\n", object.Name())
	if err := writeGraphQLFields(output, object.Fields()); err != nil {
		return err
	}
	output.WriteString("}\n\n")
	return nil
}

func writeGraphQLFields(output *bytes.Buffer, fields graphql.FieldDefinitionMap) error {
	for _, name := range sortedFieldNames(fields) {
		field := fields[name]
		writeGraphQLDescriptionIndented(output, field.Description, "  ")
		fmt.Fprintf(output, "  %s", name)
		if len(field.Args) > 0 {
			args := append([]*graphql.Argument(nil), field.Args...)
			sort.Slice(args, func(i, j int) bool { return args[i].Name() < args[j].Name() })
			output.WriteByte('(')
			for index, argument := range args {
				if index > 0 {
					output.WriteString(", ")
				}
				fmt.Fprintf(output, "%s: %s", argument.Name(), argument.Type.String())
			}
			output.WriteByte(')')
		}
		fmt.Fprintf(output, ": %s\n", field.Type.String())
	}
	return nil
}

func writeGraphQLDescription(output *bytes.Buffer, description string) {
	writeGraphQLDescriptionIndented(output, description, "")
}

func writeGraphQLDescriptionIndented(output *bytes.Buffer, description, indent string) {
	if strings.TrimSpace(description) == "" {
		return
	}
	encoded, _ := json.Marshal(description)
	fmt.Fprintf(output, "%s%s\n", indent, encoded)
}

func sortedFieldNames(fields graphql.FieldDefinitionMap) []string {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sortedInputFieldNames(fields graphql.InputObjectFieldMap) []string {
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
