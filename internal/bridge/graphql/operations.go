package graphql

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

const maxInputTypeDepth = 12

// CuratedOperation represents a named .graphql operation compiled into a typed MCP tool.
type CuratedOperation struct {
	ToolName        string
	OperationName   string
	OperationType   ast.Operation
	Description     string
	Document        string
	InputSchema     map[string]any
	ReadOnlyHint    bool
	IdempotentHint  bool
	DestructiveHint bool
}

// LoadCuratedOperations scans operationsDir for *.graphql / *.gql files and compiles
// each declared query or mutation into a typed CuratedOperation.
func LoadCuratedOperations(operationsDir string, schema *ast.Schema) ([]CuratedOperation, error) {
	if strings.TrimSpace(operationsDir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(operationsDir)
	if err != nil {
		return nil, fmt.Errorf("read operations_dir %q: %w", operationsDir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".graphql" || ext == ".gql" {
			files = append(files, filepath.Join(operationsDir, e.Name()))
		}
	}
	sort.Strings(files)

	var ops []CuratedOperation
	usedNames := make(map[string]int)

	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read operation file %q: %w", file, err)
		}
		src := string(raw)
		doc, parseErr := parser.ParseQuery(&ast.Source{
			Name:  filepath.Base(file),
			Input: src,
		})
		if parseErr != nil {
			return nil, fmt.Errorf("parse operation file %q: %w", file, parseErr)
		}
		if len(doc.Operations) == 0 {
			continue
		}

		baseName := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		for _, op := range doc.Operations {
			if op.Operation == ast.Subscription {
				return nil, fmt.Errorf("operation %q in %q: subscriptions are not supported as MCP tools", op.Name, filepath.Base(file))
			}

			rawName := op.Name
			if rawName == "" {
				rawName = baseName
			}
			toolName := toSnakeCase(rawName)
			// Avoid colliding with built-in GraphQL bridge tools.
			if toolName == "query" || toolName == "mutate" || toolName == "inspect_type" {
				toolName = "op_" + toolName
			}
			if n, exists := usedNames[toolName]; exists {
				usedNames[toolName] = n + 1
				toolName = fmt.Sprintf("%s_%d", toolName, n+1)
			} else {
				usedNames[toolName] = 1
			}

			isQuery := op.Operation == ast.Query || op.Operation == ""
			opType := op.Operation
			if opType == "" {
				opType = ast.Query
			}

			inputSchema := buildVariablesSchema(op.VariableDefinitions, schema)
			desc := fmt.Sprintf("Curated GraphQL %s %s (from %s)", opType, rawName, filepath.Base(file))

			ops = append(ops, CuratedOperation{
				ToolName:        toolName,
				OperationName:   op.Name,
				OperationType:   opType,
				Description:     desc,
				Document:        src,
				InputSchema:     inputSchema,
				ReadOnlyHint:    isQuery,
				IdempotentHint:  isQuery,
				DestructiveHint: !isQuery,
			})
		}
	}

	sort.Slice(ops, func(i, j int) bool {
		return ops[i].ToolName < ops[j].ToolName
	})
	return ops, nil
}

func buildVariablesSchema(vars ast.VariableDefinitionList, schema *ast.Schema) map[string]any {
	props := make(map[string]any, len(vars))
	var required []string

	for _, v := range vars {
		if v == nil || v.Variable == "" {
			continue
		}
		props[v.Variable] = gqlTypeToJSONSchema(v.Type, schema, 0, map[string]bool{})
		if v.Type != nil && v.Type.NonNull && v.DefaultValue == nil {
			required = append(required, v.Variable)
		}
	}
	sort.Strings(required)

	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func gqlTypeToJSONSchema(t *ast.Type, schema *ast.Schema, depth int, visited map[string]bool) map[string]any {
	if t == nil {
		return map[string]any{}
	}
	if depth >= maxInputTypeDepth {
		return map[string]any{"type": "object"}
	}
	if t.Elem != nil {
		return map[string]any{
			"type":  "array",
			"items": gqlTypeToJSONSchema(t.Elem, schema, depth+1, visited),
		}
	}

	switch t.NamedType {
	case "String", "ID":
		return map[string]any{"type": "string"}
	case "Int":
		return map[string]any{"type": "integer"}
	case "Float":
		return map[string]any{"type": "number"}
	case "Boolean":
		return map[string]any{"type": "boolean"}
	}

	if schema == nil {
		return map[string]any{"type": "string"}
	}

	def := schema.Types[t.NamedType]
	if def == nil {
		return map[string]any{"type": "string"}
	}

	switch def.Kind {
	case ast.Scalar:
		return map[string]any{"type": "string"}
	case ast.Enum:
		vals := make([]string, 0, len(def.EnumValues))
		for _, ev := range def.EnumValues {
			if ev != nil {
				vals = append(vals, ev.Name)
			}
		}
		return map[string]any{
			"type": "string",
			"enum": vals,
		}
	case ast.InputObject:
		if visited[def.Name] {
			return map[string]any{"type": "object"}
		}
		nextVisited := make(map[string]bool, len(visited)+1)
		for k, v := range visited {
			nextVisited[k] = v
		}
		nextVisited[def.Name] = true

		props := make(map[string]any, len(def.Fields))
		var req []string
		for _, f := range def.Fields {
			if f == nil {
				continue
			}
			propSchema := gqlTypeToJSONSchema(f.Type, schema, depth+1, nextVisited)
			if f.Description != "" {
				propSchema["description"] = strings.TrimSpace(f.Description)
			}
			props[f.Name] = propSchema
			if f.Type != nil && f.Type.NonNull && f.DefaultValue == nil {
				req = append(req, f.Name)
			}
		}
		sort.Strings(req)
		out := map[string]any{
			"type":       "object",
			"properties": props,
		}
		if len(req) > 0 {
			out["required"] = req
		}
		return out
	default:
		return map[string]any{"type": "object"}
	}
}

func toSnakeCase(s string) string {
	var b strings.Builder
	runes := []rune(strings.TrimSpace(s))
	prevUnderscore := true

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			if !prevUnderscore {
				b.WriteByte('_')
				prevUnderscore = true
			}
			continue
		}
		if unicode.IsUpper(r) {
			if i > 0 && !prevUnderscore {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
				if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(unicode.ToLower(r))
			prevUnderscore = false
			continue
		}
		b.WriteRune(r)
		prevUnderscore = false
	}

	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "op"
	}
	if unicode.IsDigit(rune(out[0])) {
		out = "op_" + out
	}
	return out
}
