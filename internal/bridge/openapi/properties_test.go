package openapi

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreaiutils/oactl/internal/config"
)

func TestProperty_CompiledToolNamesAreAlwaysUnique(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 13))
	baseOps := []string{"foo", "foo_2", "foo_3", "Foo", "listItems", "list_items", "123go"}
	conn := &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com"}

	for iter := range 100 {
		n := 2 + rng.IntN(12)
		var b strings.Builder
		b.WriteString(`{"openapi":"3.0.3","info":{"title":"p","version":"1"},"paths":{`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			opID := baseOps[rng.IntN(len(baseOps))]
			fmt.Fprintf(&b, `"/p%d":{"get":{"operationId":%q,"responses":{"200":{"description":"ok"}}}}`, i, opID)
		}
		b.WriteString(`}}`)

		ir, err := CompileBytes("prop", conn, []byte(b.String()))
		if err != nil {
			t.Fatalf("iter %d: CompileBytes: %v", iter, err)
		}
		seen := make(map[string]bool, len(ir.Tools))
		for _, tool := range ir.Tools {
			if seen[tool.Name] {
				t.Fatalf("iter %d: duplicate tool name %q in compiled IR", iter, tool.Name)
			}
			seen[tool.Name] = true
		}
	}
}

func TestCompile_AnonymousSecurityAlternativeAndTrimming(t *testing.T) {
	conn := &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com"}
	spec := `{
		"openapi": "3.0.3",
		"info": {"title": "sec", "version": "1.0"},
		"security": [{}, {"oauth2": ["write"]}],
		"paths": {
			"/x": {
				"parameters": [{"name": "limit", "in": " query ", "schema": {"type": "integer"}}],
				"post": {
					"operationId": "postX",
					"summary": "Create X",
					"description": "Create X\n",
					"parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}, "required": true}],
					"requestBody": {"content": {"application/json; charset=utf-8": {"schema": {"type": "object"}}}},
					"responses": {"200": {"description": "ok"}}
				}
			}
		}
	}`
	ir, err := CompileBytes("sec", conn, []byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	tool := ir.Tools[0]
	if len(tool.RequiredScopes) != 0 {
		t.Fatalf("expected anonymous security alternative to yield no required scopes, got %v", tool.RequiredScopes)
	}
	if tool.Description != "Create X" {
		t.Fatalf("description not deduplicated after trim: %q", tool.Description)
	}
	if len(tool.Parameters) != 1 || !tool.Parameters[0].Required {
		t.Fatalf("expected trimmed path param override, got %+v", tool.Parameters)
	}
	if tool.BodyContentType != "application/json; charset=utf-8" {
		t.Fatalf("BodyContentType = %q, want application/json; charset=utf-8", tool.BodyContentType)
	}
}

func buildDiamondDAGSpec(depth int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.3","info":{"title":"dag","version":"1.0"},"servers":[{"url":"https://api.example.com"}],"paths":{"/d":{"post":{"operationId":"dag","requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/L0"}}}},"responses":{"200":{"description":"ok"}}}}},"components":{"schemas":{`)
	for i := range depth {
		fmt.Fprintf(&b, `"L%d":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/L%d"},"b":{"$ref":"#/components/schemas/L%d"}}},`, i, i+1, i+1)
	}
	fmt.Fprintf(&b, `"L%d":{"type":"object","properties":{"x":{"type":"string"}}}`, depth)
	b.WriteString(`}}}`)
	return []byte(b.String())
}

func TestCompile_DiamondDAGMemoized(t *testing.T) {
	conn := &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com"}
	spec := buildDiamondDAGSpec(13)
	ir, err := CompileBytes("dag", conn, spec)
	if err != nil {
		t.Fatalf("CompileBytes: %v", err)
	}
	if len(ir.Tools) != 1 || len(ir.Tools[0].InputSchema) == 0 {
		t.Fatalf("unexpected IR: %+v", ir.Tools)
	}
	// With $defs/$ref compaction, depth-13 diamond DAG must stay well under 4 KiB (was 786 KiB).
	if size := len(ir.Tools[0].InputSchema); size >= 4096 {
		t.Fatalf("expected compacted $defs schema < 4 KiB, got %d bytes", size)
	}
	if !strings.Contains(string(ir.Tools[0].InputSchema), `"$defs"`) {
		t.Fatalf("expected $defs in compacted schema: %s", ir.Tools[0].InputSchema)
	}
	// Verify every #/$defs/<name> reference resolves to a key in $defs.
	var doc map[string]any
	if err := json.Unmarshal(ir.Tools[0].InputSchema, &doc); err != nil {
		t.Fatalf("unmarshal compacted schema: %v", err)
	}
	defs, _ := doc["$defs"].(map[string]any)
	var checkRefs func(v any)
	checkRefs = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				name := strings.TrimPrefix(ref, "#/$defs/")
				if _, exists := defs[name]; !exists {
					t.Fatalf("dangling $ref %q (defs keys=%d)", ref, len(defs))
				}
			}
			for _, child := range x {
				checkRefs(child)
			}
		case []any:
			for _, child := range x {
				checkRefs(child)
			}
		}
	}
	checkRefs(doc)
}

func TestCompile_MutualCycleSiblingsAndSpecialDefName(t *testing.T) {
	conn := &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com"}
	spec := `{
		"openapi": "3.0.3",
		"info": {"title": "cyc", "version": "1.0"},
		"paths": {
			"/cyc": {"post": {
				"operationId": "cyc",
				"requestBody": {"content": {"application/json": {"schema": {
					"type": "object",
					"properties": {
						"a": {"$ref": "#/components/schemas/A"},
						"b": {"$ref": "#/components/schemas/B"},
						"p": {"$ref": "#/components/schemas/Page<User>"}
					}
				}}}},
				"responses": {"200": {"description": "ok"}}
			}}
		},
		"components": {"schemas": {
			"A": {"type": "object", "properties": {"b": {"$ref": "#/components/schemas/B"}}},
			"B": {"type": "object", "properties": {"a": {"$ref": "#/components/schemas/A"}}},
			"Page<User>": {"type": "object", "properties": {"id": {"type": "string"}}}
		}}
	}`
	ir, err := CompileBytes("cyc", conn, []byte(spec))
	if err != nil {
		t.Fatalf("CompileBytes: %v", err)
	}
	s := string(ir.Tools[0].InputSchema)
	if strings.Contains(s, "Page<User>") {
		t.Fatalf("unsanitized generic schema name leaked into $ref/$defs: %s", s)
	}
	var doc map[string]any
	if err := json.Unmarshal(ir.Tools[0].InputSchema, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	bodyProps := doc["properties"].(map[string]any)["body"].(map[string]any)["properties"].(map[string]any)
	// Mutually recursive A and B must remain distinct inline subtrees (never overwriting each other in $defs).
	aB := bodyProps["a"].(map[string]any)["properties"].(map[string]any)["b"].(map[string]any)
	bA := bodyProps["b"].(map[string]any)["properties"].(map[string]any)["a"].(map[string]any)
	if aB["properties"] == nil || bA["properties"] == nil {
		t.Fatalf("mutual cycle siblings corrupted: a.b=%+v b.a=%+v", aB, bA)
	}
}

func TestLoadIR_RejectsVersionMismatchAndDotTraversal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(p, []byte(`{"version":"999","connection":"x","tools":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIR(p); err == nil {
		t.Fatal("expected error for unsupported IR version")
	}
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a%2fb", "a%5cb", "a\x00b"} {
		if err := validatePathParam("id", bad); err == nil {
			t.Errorf("validatePathParam(%q) succeeded, want ErrPathTraversal", bad)
		}
	}
}

func BenchmarkCompileDiamondDAG(b *testing.B) {
	conn := &config.Connection{Kind: config.KindOpenAPI, URL: "https://api.example.com"}
	spec := buildDiamondDAGSpec(13)
	b.ResetTimer()
	for range b.N {
		if _, err := CompileBytes("dag", conn, spec); err != nil {
			b.Fatal(err)
		}
	}
}
