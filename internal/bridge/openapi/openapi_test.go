package openapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/coreaiutils/oactl/internal/config"
)

const spec30YAML = `
openapi: "3.0.3"
info:
  title: Petstore 3.0
  version: "1.0.0"
servers:
  - url: https://api.example.com
security:
  - oauth2: ["pets:read"]
paths:
  /pets:
    get:
      operationId: listPets
      summary: List all pets
      tags: ["pets", "public"]
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
        - name: X-Trace
          in: header
          schema:
            type: string
      responses:
        "200":
          description: ok
    post:
      operationId: createPet
      summary: Create a pet
      tags: ["pets"]
      security:
        - oauth2: ["pets:write"]
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Pet"
      responses:
        "201":
          description: created
    head:
      operationId: headPets
      tags: ["pets"]
      responses:
        "200":
          description: ok
    options:
      operationId: optionsPets
      tags: ["pets"]
      responses:
        "200":
          description: ok
  /pets/{petId}:
    parameters:
      - name: petId
        in: path
        required: true
        schema:
          type: string
    get:
      operationId: getPet
      tags: ["pets"]
      responses:
        "200":
          description: ok
    put:
      operationId: replacePet
      tags: ["pets"]
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Pet"
      responses:
        "200":
          description: ok
    patch:
      operationId: patchPet
      tags: ["pets"]
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Pet"
      responses:
        "200":
          description: ok
    delete:
      operationId: deletePet
      tags: ["pets"]
      responses:
        "204":
          description: deleted
  /pets/{petId}/photo:
    get:
      operationId: getPetPhoto
      tags: ["pets"]
      parameters:
        - name: petId
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: binary photo
  /admin/stats:
    get:
      operationId: getAdminStats
      tags: ["admin"]
      responses:
        "200":
          description: ok
components:
  schemas:
    Pet:
      type: object
      required: ["name"]
      properties:
        name:
          type: string
        nickname:
          type: string
          nullable: true
        parent:
          $ref: "#/components/schemas/Pet"
`

const spec31JSON = `{
  "openapi": "3.1.0",
  "info": { "title": "Billing 3.1", "version": "2.0.0" },
  "servers": [{ "url": "https://billing.example.com" }],
  "paths": {
    "/invoices/{id}": {
      "get": {
        "operationId": "GetInvoiceByID",
        "tags": ["billing"],
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
        ],
        "responses": { "200": { "description": "ok" } }
      },
      "post": {
        "operationId": "RefundInvoice",
        "tags": ["billing"],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": { "$ref": "#/components/schemas/NodeA" }
            }
          }
        },
        "responses": { "200": { "description": "ok" } }
      }
    }
  },
  "components": {
    "schemas": {
      "NodeA": {
        "type": "object",
        "properties": {
          "amount": { "type": ["integer", "null"] },
          "b": { "$ref": "#/components/schemas/NodeB" }
        }
      },
      "NodeB": {
        "type": "object",
        "properties": {
          "a": { "$ref": "#/components/schemas/NodeA" }
        }
      }
    }
  }
}`

func TestCompileOpenAPI30AndAnnotations(t *testing.T) {
	t.Parallel()

	ir, err := CompileBytes("petstore", &config.Connection{
		Kind:        config.KindOpenAPI,
		URL:         "https://api.example.com",
		ReadOnlyOps: []string{"patchPet"},
	}, []byte(spec30YAML))
	if err != nil {
		t.Fatalf("CompileBytes 3.0: %v", err)
	}

	byName := make(map[string]IRTool, len(ir.Tools))
	for _, tool := range ir.Tools {
		byName[tool.Name] = tool
	}

	checkAnn := func(name string, readOnly, idempotent, destructive bool) {
		t.Helper()
		tool, ok := byName[name]
		if !ok {
			t.Fatalf("expected tool %q to be compiled; have %v", name, toolNames(ir.Tools))
		}
		if tool.Annotations.ReadOnlyHint != readOnly ||
			tool.Annotations.IdempotentHint != idempotent ||
			tool.Annotations.DestructiveHint != destructive {
			t.Errorf("tool %q annotations = %+v, want readOnly=%v idempotent=%v destructive=%v",
				name, tool.Annotations, readOnly, idempotent, destructive)
		}
	}

	checkAnn("list_pets", true, true, false)
	checkAnn("head_pets", true, true, false)
	checkAnn("options_pets", true, true, false)
	checkAnn("replace_pet", false, true, false)
	checkAnn("create_pet", false, false, false)
	checkAnn("delete_pet", false, true, true)
	// read_only_ops override on PATCH
	checkAnn("patch_pet", true, false, false)

	// Verify cyclic $ref on Pet.parent did not hang and produced a resolved schema.
	createTool := byName["create_pet"]
	var createSchema map[string]any
	if err := json.Unmarshal(createTool.InputSchema, &createSchema); err != nil {
		t.Fatalf("unmarshal create_pet input_schema: %v", err)
	}
	props, _ := createSchema["properties"].(map[string]any)
	bodySchema, _ := props["body"].(map[string]any)
	bodyProps, _ := bodySchema["properties"].(map[string]any)
	parentSchema, _ := bodyProps["parent"].(map[string]any)
	if parentSchema == nil || !strings.Contains(fmt.Sprint(parentSchema["description"]), "cyclic") {
		t.Errorf("expected cyclic ref guard in Pet.parent, got %+v", parentSchema)
	}
	if len(createTool.RequiredScopes) != 1 || createTool.RequiredScopes[0][0] != "pets:write" {
		t.Errorf("expected pets:write scope on create_pet, got %+v", createTool.RequiredScopes)
	}
}

func TestCompileOpenAPI31AndMutualCycle(t *testing.T) {
	t.Parallel()

	ir, err := CompileBytes("billing", &config.Connection{
		Kind: config.KindOpenAPI,
		URL:  "https://billing.example.com",
	}, []byte(spec31JSON))
	if err != nil {
		t.Fatalf("CompileBytes 3.1: %v", err)
	}
	if len(ir.Tools) != 2 {
		t.Fatalf("expected 2 tools, got %d (%v)", len(ir.Tools), toolNames(ir.Tools))
	}
	if ir.Tools[0].Name != "get_invoice_by_id" || ir.Tools[1].Name != "refund_invoice" {
		t.Fatalf("unexpected deterministic snake_case names: %v", toolNames(ir.Tools))
	}
}

func TestCompileFilters(t *testing.T) {
	t.Parallel()

	ir, err := CompileBytes("petstore", &config.Connection{
		Kind:           config.KindOpenAPI,
		URL:            "https://api.example.com",
		IncludeTags:    []string{"pets"},
		ExcludeTags:    []string{"admin"},
		IncludePaths:   []string{"/pets/*"},
		ExcludePaths:   []string{"/pets/{petId}/photo"},
		IncludeMethods: []string{"GET", "DELETE"},
		DenyOps:        []string{"deletePet"},
	}, []byte(spec30YAML))
	if err != nil {
		t.Fatalf("CompileBytes filtered: %v", err)
	}
	names := toolNames(ir.Tools)
	if len(names) != 1 || names[0] != "get_pet" {
		t.Fatalf("expected only [get_pet], got %v", names)
	}
}

func TestExecutorCallsPathTraversalBinaryAndScopes(t *testing.T) {
	t.Parallel()

	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/pets":
			if r.URL.Query().Get("limit") != "5" || r.Header.Get("X-Trace") != "abc" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"1","name":"Rex"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/pets":
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(raw)
		case r.Method == http.MethodGet && r.URL.Path == "/pets/42/photo":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	specFile := filepath.Join(dir, "petstore.yaml")
	if err := os.WriteFile(specFile, []byte(spec30YAML), 0o600); err != nil {
		t.Fatal(err)
	}

	catalogDir := filepath.Join(dir, "catalog")
	_, err := Compile(context.Background(), CompileOptions{
		ConnName: "petstore",
		Conn: &config.Connection{
			Kind: config.KindOpenAPI,
			URL:  ts.URL,
			Spec: specFile,
		},
		CatalogDir: catalogDir,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	exec, err := NewExecutor(ExecutorOptions{
		ConnName:      "petstore",
		BaseURL:       ts.URL,
		HTTPClient:    ts.Client(),
		IRPath:        CachePath(catalogDir, "petstore"),
		SpecPath:      SpecCachePath(catalogDir, "petstore"),
		GrantedScopes: []string{"pets:read"},
	})
	if err != nil {
		t.Fatalf("NewExecutor: %v", err)
	}

	ctx := context.Background()

	// 1. Query + Header marshaling.
	res, err := exec.CallTool(ctx, "list_pets", map[string]any{"limit": 5, "X-Trace": "abc"})
	if err != nil {
		t.Fatalf("CallTool list_pets: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected error result: %+v", res)
	}

	// 2. Scope enforcement blocks create_pet (needs pets:write, only pets:read granted).
	_, err = exec.CallTool(ctx, "create_pet", map[string]any{"body": map[string]any{"name": "Spot"}})
	if !errors.Is(err, ErrInsufficientScope) {
		t.Fatalf("expected ErrInsufficientScope, got %v", err)
	}

	// 3. Path traversal rejection.
	for _, bad := range []string{"../admin", "1/2", "a%2fb", "a%2Fb", `a\b`} {
		_, err := exec.CallTool(ctx, "get_pet", map[string]any{"petId": bad})
		if !errors.Is(err, ErrPathTraversal) {
			t.Errorf("expected ErrPathTraversal for %q, got %v", bad, err)
		}
	}

	// 4. Binary response -> EmbeddedResource Blob.
	binRes, err := exec.CallTool(ctx, "get_pet_photo", map[string]any{"petId": "42"})
	if err != nil {
		t.Fatalf("CallTool get_pet_photo: %v", err)
	}
	if len(binRes.Content) != 1 {
		t.Fatalf("expected 1 content item, got %d", len(binRes.Content))
	}
	emb, ok := binRes.Content[0].(*mcp.EmbeddedResource)
	if !ok {
		t.Fatalf("expected *mcp.EmbeddedResource for binary response, got %T", binRes.Content[0])
	}
	if emb.Resource.MIMEType != "image/png" || len(emb.Resource.Blob) != len(pngBytes) {
		t.Fatalf("unexpected embedded resource: mime=%q len=%d", emb.Resource.MIMEType, len(emb.Resource.Blob))
	}

	// 5. Resource openapi://<conn>/spec.
	resources, err := exec.ListResources(ctx)
	if err != nil || len(resources) != 1 || resources[0].URI != "openapi://petstore/spec" {
		t.Fatalf("unexpected resources: %+v err=%v", resources, err)
	}
	specData, mime, err := exec.ReadResource(ctx, "openapi://petstore/spec")
	if err != nil || mime != "application/yaml" || !strings.Contains(string(specData), "Petstore 3.0") {
		t.Fatalf("unexpected ReadResource: mime=%q err=%v", mime, err)
	}
}

func TestLoadIRUnder5ms(t *testing.T) {
	// Build a realistic 100-tool IR and verify hot-path LoadIR stays well under 5ms.
	ir := &IR{
		Version:     IRVersion,
		Connection:  "stripe",
		Title:       "Stripe-like",
		SpecVersion: "3.1.0",
		BaseURL:     "https://api.stripe.com",
		CompiledAt:  time.Now().UTC(),
		Tools:       make([]IRTool, 0, 100),
	}
	schemaBytes := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"expand":{"type":"array","items":{"type":"string"}}},"required":["id"]}`)
	for i := range 100 {
		ir.Tools = append(ir.Tools, IRTool{
			Name:        fmt.Sprintf("get_resource_%03d", i),
			OperationID: fmt.Sprintf("getResource%03d", i),
			Method:      http.MethodGet,
			Path:        fmt.Sprintf("/v1/resources/%d/{id}", i),
			Description: "Fetch a resource by ID",
			InputSchema: schemaBytes,
			Parameters: []IRParam{
				{Name: "id", ArgName: "id", In: "path", Required: true},
				{Name: "expand", ArgName: "expand", In: "query"},
			},
			Annotations: IRAnnotations{ReadOnlyHint: true, IdempotentHint: true},
		})
	}

	path := filepath.Join(t.TempDir(), "stripe.json")
	if err := SaveIR(path, ir); err != nil {
		t.Fatalf("SaveIR: %v", err)
	}

	// Measure across 5 runs to avoid false failures from OS scheduling/GC jitter under `go test -race ./...`.
	best := time.Hour
	var loaded *IR
	for range 5 {
		start := time.Now()
		irOut, err := LoadIR(path)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("LoadIR: %v", err)
		}
		loaded = irOut
		if elapsed < best {
			best = elapsed
		}
	}
	if len(loaded.Tools) != 100 {
		t.Fatalf("expected 100 tools, got %d", len(loaded.Tools))
	}
	if best >= 5*time.Millisecond {
		t.Errorf("LoadIR best of 5 took %v, want < 5ms", best)
	}
}

func BenchmarkLoadIR(b *testing.B) {
	ir := &IR{
		Version:    IRVersion,
		Connection: "bench",
		BaseURL:    "https://api.example.com",
		Tools:      make([]IRTool, 100),
	}
	for i := range ir.Tools {
		ir.Tools[i] = IRTool{
			Name:        fmt.Sprintf("op_%03d", i),
			Method:      http.MethodGet,
			Path:        fmt.Sprintf("/items/%d/{id}", i),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`),
		}
	}
	raw, _ := json.Marshal(ir)
	path := filepath.Join(b.TempDir(), "bench.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if _, err := LoadIR(path); err != nil {
			b.Fatal(err)
		}
	}
}

func toolNames(tools []IRTool) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name
	}
	return out
}
