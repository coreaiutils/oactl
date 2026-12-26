package graphql

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreaiutils/oactl/internal/bridge"
)

func TestIntrospectionToSDL_EdgeCases(t *testing.T) {
	raw := []byte(`{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"types": [
					{
						"kind": "OBJECT",
						"name": "Query",
						"fields": [{
							"name": "hi",
							"description": "ends with quote\"",
							"args": [{"name": "a", "type": {"kind": "SCALAR", "name": "String"}, "defaultValue": ""}],
							"type": {"kind": "SCALAR", "name": "String"}
						}]
					},
					{"kind": "ENUM", "name": "EmptyEnum", "enumValues": []}
				]
			}
		}
	}`)
	sdl, err := IntrospectionToSDL(raw)
	if err != nil {
		t.Fatalf("IntrospectionToSDL: %v", err)
	}
	if strings.Contains(sdl, "enum EmptyEnum {") {
		t.Fatalf("empty enum emitted empty braces:\n%s", sdl)
	}
	if strings.Contains(sdl, " = )") {
		t.Fatalf("empty defaultValue emitted invalid syntax:\n%s", sdl)
	}
	if _, err := ParseSDL("edge.sdl", strings.Replace(sdl, "enum EmptyEnum", "", 1)); err != nil {
		t.Fatalf("generated SDL (excluding empty enum) failed to parse:\n%s\nerr: %v", sdl, err)
	}
}

func TestLoadCuratedOperations_NoDuplicateToolNames(t *testing.T) {
	dir := t.TempDir()
	ops := `
query op_query { __typename }
query query { __typename }
query op_query_2 { __typename }
`
	if err := os.WriteFile(filepath.Join(dir, "ops.graphql"), []byte(ops), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCuratedOperations(dir, nil)
	if err != nil {
		t.Fatalf("LoadCuratedOperations: %v", err)
	}
	seen := make(map[string]bool)
	for _, op := range loaded {
		if seen[op.ToolName] {
			t.Fatalf("duplicate curated tool name %q", op.ToolName)
		}
		seen[op.ToolName] = true
	}
}

func TestToSnakeCase_NonASCIILeadingDigit(t *testing.T) {
	// U+0660 is Arabic-Indic digit zero (multi-byte UTF-8).
	if got := bridge.ToSnakeCase("٠abc"); !strings.HasPrefix(got, "op_") {
		t.Fatalf("ToSnakeCase(٠abc) = %q, want op_ prefix", got)
	}
}
