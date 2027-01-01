package swagger

import _ "embed"

//go:embed openapi.json
var openAPISnapshot []byte

// OpenAPISnapshot returns the generated full OpenAPI snapshot embedded in the binary.
func OpenAPISnapshot() []byte {
	return append([]byte(nil), openAPISnapshot...)
}
