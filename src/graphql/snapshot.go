package graphql

import _ "embed"

//go:embed schema.graphql
var schemaSnapshot []byte

// SchemaSnapshot returns the generated GraphQL schema snapshot embedded in the binary.
func SchemaSnapshot() []byte {
	return append([]byte(nil), schemaSnapshot...)
}
