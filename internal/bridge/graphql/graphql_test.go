package graphql

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const sampleSDL = `
enum IssueState {
  OPEN
  CLOSED
}

input CreateIssueInput {
  title: String!
  priority: Int
  state: IssueState
}

type User {
  id: ID!
  login: String!
}

type Issue {
  id: ID!
  title: String!
  state: IssueState!
  author: User
}

type Query {
  viewer: User!
  issue(id: ID!): Issue
}

type Mutation {
  createIssue(input: CreateIssueInput!): Issue!
}
`

const sampleIntrospectionJSON = `{
  "data": {
    "__schema": {
      "queryType": { "name": "Query" },
      "mutationType": { "name": "Mutation" },
      "types": [
        { "kind": "SCALAR", "name": "String" },
        { "kind": "SCALAR", "name": "ID" },
        {
          "kind": "ENUM",
          "name": "Status",
          "enumValues": [
            { "name": "ACTIVE" },
            { "name": "ARCHIVED" }
          ]
        },
        {
          "kind": "OBJECT",
          "name": "Project",
          "fields": [
            { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } },
            { "name": "name", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "String" } } },
            { "name": "status", "type": { "kind": "ENUM", "name": "Status" } }
          ]
        },
        {
          "kind": "OBJECT",
          "name": "Query",
          "fields": [
            {
              "name": "project",
              "args": [
                { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
              ],
              "type": { "kind": "OBJECT", "name": "Project" }
            }
          ]
        },
        {
          "kind": "OBJECT",
          "name": "Mutation",
          "fields": [
            {
              "name": "archiveProject",
              "args": [
                { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
              ],
              "type": { "kind": "OBJECT", "name": "Project" }
            }
          ]
        }
      ]
    }
  }
}`

func TestIntrospectionLoadAndCache(t *testing.T) {
	t.Parallel()

	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(sampleIntrospectionJSON))
	}))
	t.Cleanup(ts.Close)

	catalogDir := t.TempDir()
	loaded, err := LoadSchema(context.Background(), LoadOptions{
		ConnName:   "linear",
		URL:        ts.URL,
		HTTPClient: ts.Client(),
		CatalogDir: catalogDir,
	})
	if err != nil {
		t.Fatalf("LoadSchema introspection: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 introspection HTTP call, got %d", calls)
	}
	if loaded.Schema.Types["Project"] == nil || loaded.Schema.Types["Status"] == nil {
		t.Fatalf("expected Project and Status types in parsed schema")
	}

	// Verify SDL was cached on disk and second LoadSchema uses cache without HTTP call.
	cacheFile := CachePath(catalogDir, "linear")
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("expected cached SDL at %s: %v", cacheFile, err)
	}
	loaded2, err := LoadSchema(context.Background(), LoadOptions{
		ConnName:   "linear",
		URL:        ts.URL,
		HTTPClient: ts.Client(),
		CatalogDir: catalogDir,
	})
	if err != nil {
		t.Fatalf("LoadSchema from cache: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected second LoadSchema to hit cache (calls=1), got %d", calls)
	}
	if loaded2.Schema.Types["Project"] == nil {
		t.Fatalf("cached schema missing Project type")
	}
}

func TestQueryASTValidationRejectsMutationsAndSubscriptions(t *testing.T) {
	t.Parallel()

	validQueries := []string{
		`{ viewer { login } }`,
		`query GetViewer { viewer { id login } }`,
		`query A { viewer { id } } query B { issue(id: "1") { title } }`,
	}
	for _, q := range validQueries {
		if err := ValidateQueryOnly(q); err != nil {
			t.Errorf("ValidateQueryOnly(%q) unexpected error: %v", q, err)
		}
	}

	rejected := []string{
		``,
		`mutation { createIssue(input: {title: "x"}) { id } }`,
		`mutation CreateIt { createIssue(input: {title: "x"}) { id } }`,
		`subscription { issueUpdated { id } }`,
		`query Safe { viewer { id } } mutation Sneaky { createIssue(input: {title: "x"}) { id } }`,
		`fragment F on User { id }`,
		`query Broken { viewer {`,
	}
	for _, q := range rejected {
		err := ValidateQueryOnly(q)
		if !errors.Is(err, ErrQueryOnlyViolation) {
			t.Errorf("ValidateQueryOnly(%q) = %v, want ErrQueryOnlyViolation", q, err)
		}
	}
}

func TestBridgeInspectTypeCuratedOpsAndMutationOptIn(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sdlFile := filepath.Join(dir, "schema.graphql")
	if err := os.WriteFile(sdlFile, []byte(sampleSDL), 0o600); err != nil {
		t.Fatal(err)
	}

	opsDir := filepath.Join(dir, "ops")
	if err := os.MkdirAll(opsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opsDir, "get_issue.graphql"), []byte(`
query GetIssue($id: ID!) {
  issue(id: $id) {
    id
    title
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opsDir, "create_issue.graphql"), []byte(`
mutation CreateNewIssue($input: CreateIssueInput!) {
  createIssue(input: $input) {
    id
    title
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var lastReq map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&lastReq)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"issue":{"id":"42","title":"Fix bug"}}}`))
	}))
	t.Cleanup(ts.Close)

	b, err := New(Options{
		ConnName:         "github",
		URL:              ts.URL,
		SDLPath:          sdlFile,
		OperationsDir:    opsDir,
		AllowRawMutation: false,
		HTTPClient:       ts.Client(),
		CatalogDir:       filepath.Join(dir, "catalog"),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	tools, err := b.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	byName := make(map[string]*mcp.Tool, len(tools))
	for _, tool := range tools {
		byName[tool.Name] = tool
	}

	if _, hasMutate := byName["mutate"]; hasMutate {
		t.Fatalf("mutate tool must NOT be exposed when allow_raw_mutation=false")
	}
	if byName["query"] == nil || !byName["query"].Annotations.ReadOnlyHint {
		t.Fatalf("query tool must be ReadOnlyHint=true")
	}
	if byName["inspect_type"] == nil || !byName["inspect_type"].Annotations.ReadOnlyHint {
		t.Fatalf("inspect_type tool must be ReadOnlyHint=true")
	}

	// Curated query tool: get_issue -> ReadOnlyHint=true, required ["id"].
	getIssue := byName["get_issue"]
	if getIssue == nil {
		t.Fatalf("expected curated tool get_issue")
	}
	if !getIssue.Annotations.ReadOnlyHint {
		t.Errorf("expected get_issue ReadOnlyHint=true")
	}

	// Curated mutation tool: create_new_issue -> ReadOnlyHint=false, schema has input object.
	createIssue := byName["create_new_issue"]
	if createIssue == nil {
		t.Fatalf("expected curated tool create_new_issue")
	}
	if createIssue.Annotations.ReadOnlyHint {
		t.Errorf("expected create_new_issue ReadOnlyHint=false")
	}
	schemaMap, _ := createIssue.InputSchema.(map[string]any)
	props, _ := schemaMap["properties"].(map[string]any)
	inputProp, _ := props["input"].(map[string]any)
	inputFields, _ := inputProp["properties"].(map[string]any)
	if inputFields["title"] == nil || inputFields["state"] == nil {
		t.Errorf("expected resolved CreateIssueInput fields in JSON Schema, got %+v", inputProp)
	}

	// Calling mutate directly when disabled must fail.
	if _, err := b.CallTool(ctx, "mutate", map[string]any{"mutation": `mutation { createIssue(input:{title:"a"}) { id } }`}); !errors.Is(err, ErrMutationDisabled) {
		t.Fatalf("expected ErrMutationDisabled, got %v", err)
	}

	// Calling query with mutation must be rejected by AST check.
	if _, err := b.CallTool(ctx, "query", map[string]any{"query": `mutation { createIssue(input:{title:"a"}) { id } }`}); !errors.Is(err, ErrQueryOnlyViolation) {
		t.Fatalf("expected ErrQueryOnlyViolation, got %v", err)
	}

	// inspect_type returns exact SDL for User.
	inspectRes, err := b.CallTool(ctx, "inspect_type", map[string]any{"name": "User"})
	if err != nil {
		t.Fatalf("inspect_type: %v", err)
	}
	tc := inspectRes.Content[0].(*mcp.TextContent)
	if !strings.Contains(tc.Text, "type User") || !strings.Contains(tc.Text, "login: String!") {
		t.Fatalf("unexpected inspect_type output:\n%s", tc.Text)
	}

	// Execute curated tool get_issue.
	callRes, err := b.CallTool(ctx, "get_issue", map[string]any{"id": "42"})
	if err != nil {
		t.Fatalf("CallTool get_issue: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("unexpected error in get_issue: %+v", callRes)
	}
	if lastReq["operationName"] != "GetIssue" {
		t.Errorf("expected operationName=GetIssue, got %v", lastReq["operationName"])
	}

	// Resource graphql://<conn>/schema.sdl.
	sdlBytes, mime, err := b.ReadResource(ctx, "graphql://github/schema.sdl")
	if err != nil || mime != "application/graphql" || !strings.Contains(string(sdlBytes), "type Issue") {
		t.Fatalf("unexpected ReadResource: mime=%q err=%v", mime, err)
	}
}
