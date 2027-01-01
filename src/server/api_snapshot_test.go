package server

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestOpenAPIGeneratesRegistryRouteMissingFromPaths(t *testing.T) {
	server := testHandler(t)
	server.Handler()
	registry := server.currentRouteRegistry()
	if err := registry.Add(chi.NewRouter(), Route{
		Method:      http.MethodGet,
		Kind:        "api",
		Path:        "/api/" + apiVersion + "/server/registry-contract",
		OperationID: "getRegistryContract",
		Summary:     "Read a registry-only contract fixture",
		Auth:        "none",
		Listed:      true,
		Response:    struct{ Value string `json:"value"` }{},
		Handler:     func(http.ResponseWriter, *http.Request) {},
	}); err != nil {
		t.Fatal(err)
	}

	document := server.openapiDocument()
	paths := document["paths"].(map[string]interface{})
	path := "/api/" + apiVersion + "/server/registry-contract"
	operation, ok := paths[path].(map[string]interface{})["get"].(map[string]interface{})
	if !ok {
		t.Fatalf("registry-only route is missing from OpenAPI: %s", path)
	}
	if operation["operationId"] != "getRegistryContract" {
		t.Fatalf("operationId = %v, want getRegistryContract", operation["operationId"])
	}
	responses, ok := operation["responses"].(map[string]interface{})
	if !ok || responses["200"] == nil {
		t.Fatalf("registry-only route has no success response: %#v", operation["responses"])
	}
}

func TestOpenAPIGeneratesRegistryMethodMissingUnderExistingPath(t *testing.T) {
	server := testHandler(t)
	server.Handler()
	registry := server.currentRouteRegistry()
	path := "/api/" + apiVersion + "/server/dictionaries"
	if _, exists := registry.Find(http.MethodPost, path); exists {
		t.Fatalf("test fixture method already exists in registry: POST %s", path)
	}
	if err := registry.Add(chi.NewRouter(), Route{
		Method:      http.MethodPost,
		Kind:        "api",
		Path:        path,
		OperationID: "postRegistryContract",
		Summary:     "Write a registry-only method fixture",
		Auth:        "none",
		Listed:      true,
		Handler:     func(http.ResponseWriter, *http.Request) {},
	}); err != nil {
		t.Fatal(err)
	}

	document := server.openapiDocument()
	paths := document["paths"].(map[string]interface{})
	pathItem, ok := paths[path].(map[string]interface{})
	if !ok {
		t.Fatalf("existing path is missing from OpenAPI: %s", path)
	}
	operation, ok := pathItem["post"].(map[string]interface{})
	if !ok || operation["operationId"] != "postRegistryContract" {
		t.Fatalf("registry-only POST operation = %#v", pathItem["post"])
	}
}

func TestAPISnapshotDrift(t *testing.T) {
	server := testHandler(t)
	openAPI, schema, err := server.apiSnapshotDocuments()
	if err != nil {
		t.Fatal(err)
	}
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("locate API snapshot sources: %v", err)
	}
	sourceRoot := filepath.Clean(filepath.Join(workingDir, ".."))
	openAPIPath := filepath.Join(sourceRoot, "swagger", "openapi.json")
	graphqlPath := filepath.Join(sourceRoot, "graphql", "schema.graphql")
	projectTemp := os.Getenv("PROJECT_TMP_DIR")
	if projectTemp == "" {
		metadata, err := os.ReadFile(filepath.Join(sourceRoot, "..", "IDEA.md"))
		if err != nil {
			t.Fatalf("read project temp metadata: %v", err)
		}
		projectOrg := metadataValue(string(metadata), "project_org")
		internalName := metadataValue(string(metadata), "internal_name")
		if projectOrg == "" || internalName == "" {
			t.Fatal("IDEA.md must define project_org and internal_name for API snapshot drift checks")
		}
		tempRoot := os.Getenv("TMPDIR")
		if tempRoot == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				t.Fatalf("resolve project temp root: %v", err)
			}
			tempRoot = filepath.Join(home, ".local", "tmp")
		}
		projectTemp = filepath.Join(tempRoot, projectOrg, internalName)
	}
	runsDir := filepath.Join(projectTemp, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		t.Fatalf("create API snapshot run directory: %v", err)
	}
	runDir, err := os.MkdirTemp(runsDir, "dict-")
	if err != nil {
		t.Fatalf("create API snapshot run: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(runDir); err != nil {
			t.Errorf("remove API snapshot run directory: %v", err)
		}
	})
	candidateDir := filepath.Join(runDir, "generated-api")
	if err := os.Mkdir(candidateDir, 0o700); err != nil {
		t.Fatalf("create generated API directory: %v", err)
	}
	candidates := []struct {
		name     string
		path     string
		contents []byte
	}{
		{name: "OpenAPI", path: openAPIPath, contents: openAPI},
		{name: "GraphQL", path: graphqlPath, contents: schema},
	}
	for _, candidate := range candidates {
		generated := filepath.Join(candidateDir, filepath.Base(candidate.path))
		if err := os.WriteFile(generated, candidate.contents, 0o600); err != nil {
			t.Fatalf("write generated %s candidate: %v", candidate.name, err)
		}
		command := exec.Command("cmp", "-s", candidate.path, generated)
		if err := command.Run(); err != nil {
			t.Errorf("%s snapshot drifted; review a generated candidate and promote it intentionally", candidate.name)
		}
	}
}

func TestWriteAPISnapshotCandidates(t *testing.T) {
	candidateDir := strings.TrimSpace(os.Getenv("DICT_API_SNAPSHOT_DIR"))
	if candidateDir == "" {
		t.Skip("API snapshot candidates are written only when DICT_API_SNAPSHOT_DIR is set")
	}
	projectTemp := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR"))
	if projectTemp == "" {
		t.Fatal("PROJECT_TMP_DIR is required to write API snapshot candidates")
	}
	resolvedTemp, err := filepath.EvalSymlinks(projectTemp)
	if err != nil {
		t.Fatalf("resolve project temp directory: %v", err)
	}
	resolvedCandidate, err := filepath.EvalSymlinks(candidateDir)
	if err != nil {
		t.Fatalf("resolve API snapshot candidate directory: %v", err)
	}
	relative, err := filepath.Rel(resolvedTemp, resolvedCandidate)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		t.Fatalf("API snapshot candidates must stay under PROJECT_TMP_DIR: %s", resolvedCandidate)
	}
	server := testHandler(t)
	openAPI, schema, err := server.apiSnapshotDocuments()
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{"openapi.json": openAPI, "schema.graphql": schema} {
		if err := os.WriteFile(filepath.Join(resolvedCandidate, name), contents, 0o644); err != nil {
			t.Fatalf("write generated %s candidate: %v", name, err)
		}
	}
}

func metadataValue(contents, key string) string {
	prefix := key + ":"
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		}
	}
	return ""
}

func TestOpenAPIRequestSchemaKeepsDeclaredParametersAndAddsTypedBodies(t *testing.T) {
	t.Run("empty GET model preserves manually declared query parameters", func(t *testing.T) {
		operation := map[string]interface{}{
			"parameters": []map[string]interface{}{{
				"name": "code", "in": "query", "required": true,
				"schema": map[string]interface{}{"type": "string"},
			}},
		}
		applyOpenAPIRequestSchema(operation, "GET", struct{}{})
		parameters := operation["parameters"].([]map[string]interface{})
		if len(parameters) != 1 || parameters[0]["name"] != "code" {
			t.Fatalf("GET parameters = %#v, want preserved code parameter", parameters)
		}
	})

	t.Run("GET model extends existing query parameters", func(t *testing.T) {
		type request struct {
			Term string `json:"term"`
			Page int    `json:"page,omitempty"`
		}
		operation := map[string]interface{}{
			"parameters": []map[string]interface{}{{
				"name": "lang", "in": "query", "required": false,
				"description": "Interface language",
				"schema":      map[string]interface{}{"type": "string"},
			}},
		}
		applyOpenAPIRequestSchema(operation, "GET", request{})
		parameters := operation["parameters"].([]map[string]interface{})
		if len(parameters) != 3 {
			t.Fatalf("GET parameters = %#v, want lang, term, and page", parameters)
		}
		if parameters[0]["name"] != "lang" || parameters[0]["description"] != "Interface language" {
			t.Fatalf("existing query parameter was not preserved: %#v", parameters[0])
		}
		if parameters[1]["name"] != "term" || parameters[1]["required"] != true {
			t.Fatalf("required model parameter = %#v", parameters[1])
		}
		if parameters[2]["name"] != "page" || parameters[2]["required"] != false {
			t.Fatalf("optional model parameter = %#v", parameters[2])
		}
	})

	t.Run("mutation request model creates JSON body schema", func(t *testing.T) {
		type request struct {
			Name string `json:"name"`
			Note string `json:"note,omitempty"`
		}
		operation := map[string]interface{}{}
		applyOpenAPIRequestSchema(operation, "POST", request{})
		body, ok := operation["requestBody"].(map[string]interface{})
		if !ok || body["required"] != true {
			t.Fatalf("request body = %#v, want required JSON body", operation["requestBody"])
		}
		content := body["content"].(map[string]interface{})
		schema := content["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
		properties := schema["properties"].(map[string]interface{})
		if _, exists := properties["name"]; !exists {
			t.Fatalf("request body schema missing name: %#v", schema)
		}
		required := schema["required"].([]string)
		if len(required) != 1 || required[0] != "name" {
			t.Fatalf("required request fields = %#v, want [name]", required)
		}
	})
}

func TestOpenAPIPreferencesImportKeepsItsQueryContract(t *testing.T) {
	server := testHandler(t)
	server.Handler()
	document := server.openapiDocument()
	paths := document["paths"].(map[string]interface{})
	pathItem := paths["/api/"+apiVersion+"/server/preferences/sync/import"].(map[string]interface{})
	operation := pathItem["get"].(map[string]interface{})
	parameters := operation["parameters"].([]map[string]interface{})
	want := map[string]bool{"code": false, "theme": false, "lang": false}
	for _, parameter := range parameters {
		if parameter["in"] != "query" {
			continue
		}
		name, _ := parameter["name"].(string)
		if _, exists := want[name]; exists {
			want[name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("preferences import OpenAPI contract is missing query parameter %q", name)
		}
	}
}

func TestFilterServedOpenAPIOperations(t *testing.T) {
	server := &Server{}
	document := map[string]interface{}{
		"paths": map[string]interface{}{
			"/hidden":   map[string]interface{}{"get": map[string]interface{}{"x-listed": false}},
			"/disabled": map[string]interface{}{"get": map[string]interface{}{"x-listed": true, "x-mounted-when": "metric.enabled"}},
			"/enabled":  map[string]interface{}{"get": map[string]interface{}{"x-listed": true, "x-mounted-when": "healthz.root_alias", "x-internal": false}},
			"/public":   map[string]interface{}{"get": map[string]interface{}{"x-listed": true}},
		},
	}
	filterServedOpenAPIOperations(document, server.openAPIMountConditionEnabled)
	paths := document["paths"].(map[string]interface{})
	if _, exists := paths["/hidden"]; exists {
		t.Fatal("unlisted operation remained in served OpenAPI document")
	}
	if _, exists := paths["/disabled"]; exists {
		t.Fatal("operation with a false mount condition remained in served OpenAPI document")
	}
	if _, exists := paths["/enabled"]; exists {
		t.Fatal("operation with a false health alias condition remained in served OpenAPI document")
	}
	public := paths["/public"].(map[string]interface{})["get"].(map[string]interface{})
	if _, exists := public["x-listed"]; exists {
		t.Fatal("internal listing metadata leaked into the served OpenAPI document")
	}
	if _, exists := public["x-internal"]; exists {
		t.Fatal("internal route metadata leaked into the served OpenAPI document")
	}
}

func TestOpenAPIMountConditionsFollowServerSettings(t *testing.T) {
	server := &Server{}
	if server.openAPIMountConditionEnabled("healthz.root_alias") {
		t.Fatal("root health alias reported mounted while disabled")
	}
	server.HealthzRootEnabled = true
	if !server.openAPIMountConditionEnabled("healthz.root_alias") {
		t.Fatal("root health alias reported disabled while enabled")
	}
	server.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true})
	if !server.openAPIMountConditionEnabled("metric.enabled") || !server.openAPIMountConditionEnabled("metric.root_alias") {
		t.Fatal("enabled metrics conditions reported disabled")
	}
}
