package server

import "testing"

func TestGraphQueryCachePolicyUsesSelectedFields(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{name: "public read", query: `{ dictionaries { key } }`, want: "public, max-age=30"},
		{name: "comment and string do not select private fields", query: `# health
{ dictionaries(language: "health") { key } }`, want: "public, max-age=30"},
		{name: "alias does not change selected field", query: `{ healthAlias: dictionaries { key } }`, want: "public, max-age=30"},
		{name: "private field alias", query: `{ current: health { status } }`, want: "private, no-store"},
		{name: "fragment field", query: `query { ...HealthFields } fragment HealthFields on Query { health { status } }`, want: "private, no-store"},
		{name: "inline fragment field", query: `{ dictionaries { key } ... on Query { health { status } } }`, want: "private, no-store"},
		{name: "mixed query", query: `{ dictionaries { key } health { status } }`, want: "private, no-store"},
		{name: "invalid query", query: `{ health {`, want: "private, no-store"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := graphQueryCachePolicy(test.query); got != test.want {
				t.Fatalf("cache policy = %q, want %q", got, test.want)
			}
		})
	}
}
