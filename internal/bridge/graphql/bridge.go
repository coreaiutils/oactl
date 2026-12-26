package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/coreaiutils/oactl/internal/bridge"
	"github.com/coreaiutils/oactl/internal/config"
)

// ErrQueryOnlyViolation is returned when a document passed to `query` is not strictly ast.Query operations.
var ErrQueryOnlyViolation = errors.New("graphql query tool only accepts read-only query operations")

// ErrMutationDisabled is returned when `mutate` is invoked while allow_raw_mutation is false.
var ErrMutationDisabled = errors.New("raw GraphQL mutations are disabled (set allow_raw_mutation: true to enable)")

// Options configures a GraphQL MCP bridge.
type Options struct {
	ConnName         string
	URL              string
	SDLPath          string
	OperationsDir    string
	AllowRawMutation bool
	HTTPClient       *http.Client
	CatalogDir       string
	Schema           *LoadedSchema
	MaxResponseBytes int64
}

// Bridge exposes a GraphQL API as MCP tools (query, optional mutate, inspect_type,
// plus curated .graphql operations) and the graphql://<conn>/schema.sdl resource.
type Bridge struct {
	connName         string
	url              string
	sdlPath          string
	operationsDir    string
	allowRawMutation bool
	httpClient       *http.Client
	catalogDir       string
	maxResponseBytes int64

	mu         sync.Mutex
	loaded     *LoadedSchema
	curated    []CuratedOperation
	curatedMap map[string]CuratedOperation
}

var _ bridge.Bridge = (*Bridge)(nil)

// New creates a GraphQL MCP bridge. If opts.Schema is nil, the schema is loaded lazily
// (from local SDL, cache, or introspection) on first use.
func New(opts Options) (*Bridge, error) {
	if strings.TrimSpace(opts.URL) == "" && strings.TrimSpace(opts.SDLPath) == "" && opts.Schema == nil {
		return nil, errors.New("graphql bridge: url, sdl path, or preloaded schema is required")
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = config.DefaultMaxResponseBytes
	}

	b := &Bridge{
		connName:         opts.ConnName,
		url:              opts.URL,
		sdlPath:          opts.SDLPath,
		operationsDir:    opts.OperationsDir,
		allowRawMutation: opts.AllowRawMutation,
		httpClient:       httpClient,
		catalogDir:       opts.CatalogDir,
		maxResponseBytes: maxResp,
		loaded:           opts.Schema,
	}

	if b.loaded != nil && b.operationsDir != "" {
		ops, err := LoadCuratedOperations(b.operationsDir, b.loaded.Schema)
		if err != nil {
			return nil, err
		}
		b.setCurated(ops)
	}
	return b, nil
}

func (b *Bridge) setCurated(ops []CuratedOperation) {
	b.curated = ops
	b.curatedMap = make(map[string]CuratedOperation, len(ops))
	for _, op := range ops {
		b.curatedMap[op.ToolName] = op
	}
}

func (b *Bridge) ensureLoaded(ctx context.Context) (*LoadedSchema, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.loaded != nil {
		if b.operationsDir != "" && b.curatedMap == nil {
			ops, err := LoadCuratedOperations(b.operationsDir, b.loaded.Schema)
			if err != nil {
				return nil, err
			}
			b.setCurated(ops)
		}
		return b.loaded, nil
	}

	loaded, err := LoadSchema(ctx, LoadOptions{
		ConnName:         b.connName,
		URL:              b.url,
		SDLPath:          b.sdlPath,
		HTTPClient:       b.httpClient,
		CatalogDir:       b.catalogDir,
		MaxResponseBytes: b.maxResponseBytes,
	})
	if err != nil {
		return nil, err
	}
	b.loaded = loaded

	if b.operationsDir != "" {
		ops, err := LoadCuratedOperations(b.operationsDir, loaded.Schema)
		if err != nil {
			return nil, err
		}
		b.setCurated(ops)
	}
	return b.loaded, nil
}

// ValidateQueryOnly parses queryDoc with gqlparser/v2 and rejects any document that
// does not consist exclusively of one or more ast.Query operations.
func ValidateQueryOnly(queryDoc string) error {
	if strings.TrimSpace(queryDoc) == "" {
		return fmt.Errorf("%w: empty document", ErrQueryOnlyViolation)
	}
	doc, err := parser.ParseQuery(&ast.Source{
		Name:  "query.graphql",
		Input: queryDoc,
	})
	if err != nil {
		return fmt.Errorf("%w: syntax error: %v", ErrQueryOnlyViolation, err)
	}
	if len(doc.Operations) == 0 {
		return fmt.Errorf("%w: document contains no operations", ErrQueryOnlyViolation)
	}
	for _, op := range doc.Operations {
		if op == nil {
			return fmt.Errorf("%w: operation <nil> (only query allowed)", ErrQueryOnlyViolation)
		}
		if op.Operation != ast.Query {
			return fmt.Errorf("%w: operation %q has type %q (only query allowed)", ErrQueryOnlyViolation, op.Name, op.Operation)
		}
	}
	return nil
}

// ListTools returns query, optional mutate, inspect_type, and any curated .graphql operation tools.
func (b *Bridge) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	if b.operationsDir != "" {
		if _, err := b.ensureLoaded(ctx); err != nil {
			return nil, err
		}
	}

	falseVal := false
	trueVal := true

	tools := []*mcp.Tool{
		{
			Name:        "query",
			Description: "Execute a read-only GraphQL query (AST-validated to reject mutations and subscriptions).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{
						"type":        "string",
						"description": "GraphQL query document containing only query operations.",
					},
					"variables": map[string]any{
						"type":        "object",
						"description": "Optional GraphQL variables object.",
					},
					"operationName": map[string]any{
						"type":        "string",
						"description": "Optional operation name when the document contains multiple queries.",
					},
				},
				"required": []string{"query"},
			},
			Annotations: &mcp.ToolAnnotations{
				Title:           "GraphQL Query",
				ReadOnlyHint:    true,
				IdempotentHint:  true,
				DestructiveHint: &falseVal,
			},
		},
		{
			Name:        "inspect_type",
			Description: "Return the GraphQL SDL definition of a named type from the schema (or list all type names when name is omitted).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "GraphQL type name to inspect (e.g. Query, User, Issue). Omit to list all schema types.",
					},
				},
			},
			Annotations: &mcp.ToolAnnotations{
				Title:           "Inspect GraphQL Type",
				ReadOnlyHint:    true,
				IdempotentHint:  true,
				DestructiveHint: &falseVal,
			},
		},
	}

	if b.allowRawMutation {
		tools = append(tools, &mcp.Tool{
			Name:        "mutate",
			Description: "Execute a GraphQL mutation (enabled because allow_raw_mutation is true).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mutation": map[string]any{
						"type":        "string",
						"description": "GraphQL mutation document.",
					},
					"variables": map[string]any{
						"type":        "object",
						"description": "Optional GraphQL variables object.",
					},
					"operationName": map[string]any{
						"type":        "string",
						"description": "Optional operation name.",
					},
				},
				"required": []string{"mutation"},
			},
			Annotations: &mcp.ToolAnnotations{
				Title:           "GraphQL Mutation",
				ReadOnlyHint:    false,
				IdempotentHint:  false,
				DestructiveHint: &trueVal,
			},
		})
	}

	b.mu.Lock()
	curated := append([]CuratedOperation(nil), b.curated...)
	b.mu.Unlock()

	for _, op := range curated {
		destructive := op.DestructiveHint
		tools = append(tools, &mcp.Tool{
			Name:        op.ToolName,
			Description: op.Description,
			InputSchema: op.InputSchema,
			Annotations: &mcp.ToolAnnotations{
				Title:           op.OperationName,
				ReadOnlyHint:    op.ReadOnlyHint,
				IdempotentHint:  op.IdempotentHint,
				DestructiveHint: &destructive,
			},
		})
	}

	return tools, nil
}

// CallTool executes query, mutate, inspect_type, or a curated .graphql operation tool.
func (b *Bridge) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	switch name {
	case "query":
		queryDoc, _ := args["query"].(string)
		if err := ValidateQueryOnly(queryDoc); err != nil {
			return nil, err
		}
		vars, _ := args["variables"].(map[string]any)
		opName, _ := args["operationName"].(string)
		return b.executeGraphQL(ctx, queryDoc, vars, opName)

	case "mutate":
		if !b.allowRawMutation {
			return nil, ErrMutationDisabled
		}
		mutDoc, _ := args["mutation"].(string)
		if strings.TrimSpace(mutDoc) == "" {
			mutDoc, _ = args["query"].(string)
		}
		if strings.TrimSpace(mutDoc) == "" {
			return nil, errors.New("graphql mutate: mutation document is required")
		}
		if _, err := parser.ParseQuery(&ast.Source{Name: "mutation.graphql", Input: mutDoc}); err != nil {
			return nil, fmt.Errorf("graphql mutate syntax error: %w", err)
		}
		vars, _ := args["variables"].(map[string]any)
		opName, _ := args["operationName"].(string)
		return b.executeGraphQL(ctx, mutDoc, vars, opName)

	case "inspect_type":
		loaded, err := b.ensureLoaded(ctx)
		if err != nil {
			return nil, err
		}
		typeName, _ := args["name"].(string)
		typeName = strings.TrimSpace(typeName)
		text, err := inspectTypeSDL(loaded.Schema, typeName)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: text}},
		}, nil
	}

	// Curated operation lookup.
	if b.operationsDir != "" {
		if _, err := b.ensureLoaded(ctx); err != nil {
			return nil, err
		}
	}
	b.mu.Lock()
	op, ok := b.curatedMap[name]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("graphql tool %q not found", name)
	}
	return b.executeGraphQL(ctx, op.Document, args, op.OperationName)
}

// ListResources exposes graphql://<conn>/schema.sdl.
func (b *Bridge) ListResources(_ context.Context) ([]*mcp.Resource, error) {
	return []*mcp.Resource{
		{
			URI:         b.schemaURI(),
			Name:        b.connName + "-graphql-schema",
			Description: fmt.Sprintf("GraphQL SDL schema for %s", b.connName),
			MIMEType:    "application/graphql",
		},
	}, nil
}

// ReadResource returns the cached or loaded GraphQL SDL for graphql://<conn>/schema.sdl.
func (b *Bridge) ReadResource(ctx context.Context, uri string) ([]byte, string, error) {
	if uri != b.schemaURI() {
		return nil, "", fmt.Errorf("graphql resource %q not found", uri)
	}
	loaded, err := b.ensureLoaded(ctx)
	if err != nil {
		return nil, "", err
	}
	return []byte(loaded.SDL), "application/graphql", nil
}

func (b *Bridge) schemaURI() string {
	return fmt.Sprintf("graphql://%s/schema.sdl", b.connName)
}

func (b *Bridge) executeGraphQL(ctx context.Context, document string, variables map[string]any, operationName string) (*mcp.CallToolResult, error) {
	if strings.TrimSpace(b.url) == "" {
		return nil, errors.New("graphql execute: endpoint URL is required")
	}

	reqBody := map[string]any{
		"query": document,
	}
	if len(variables) > 0 {
		reqBody["variables"] = variables
	}
	if strings.TrimSpace(operationName) != "" {
		reqBody["operationName"] = strings.TrimSpace(operationName)
	}

	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal graphql request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(rawReq))
	if err != nil {
		return nil, fmt.Errorf("build graphql request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("graphql POST %q: %w", b.url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, b.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read graphql response: %w", err)
	}
	if int64(len(body)) > b.maxResponseBytes {
		return nil, fmt.Errorf("graphql response exceeds max_response_bytes (%d)", b.maxResponseBytes)
	}

	isErr := resp.StatusCode >= 400
	if !isErr {
		var envelope struct {
			Data   json.RawMessage   `json:"data"`
			Errors []json.RawMessage `json:"errors"`
		}
		if json.Unmarshal(body, &envelope) == nil && len(envelope.Errors) > 0 && (len(bytes.TrimSpace(envelope.Data)) == 0 || bytes.Equal(bytes.TrimSpace(envelope.Data), []byte("null"))) {
			isErr = true
		}
	}

	text := string(body)
	if resp.StatusCode >= 400 {
		text = fmt.Sprintf("HTTP %d %s\n%s", resp.StatusCode, http.StatusText(resp.StatusCode), text)
	}

	return &mcp.CallToolResult{
		IsError: isErr,
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}, nil
}

func inspectTypeSDL(schema *ast.Schema, typeName string) (string, error) {
	if schema == nil {
		return "", errors.New("graphql schema is not loaded")
	}
	if typeName == "" {
		var names []string
		for name, def := range schema.Types {
			if def == nil || def.BuiltIn || strings.HasPrefix(name, "__") {
				continue
			}
			names = append(names, fmt.Sprintf("%s (%s)", name, def.Kind))
		}
		sort.Strings(names)
		return strings.Join(names, "\n"), nil
	}

	def := schema.Types[typeName]
	if def == nil {
		return "", fmt.Errorf("graphql type %q not found in schema", typeName)
	}

	var buf bytes.Buffer
	f := formatter.NewFormatter(&buf)
	f.FormatSchemaDocument(&ast.SchemaDocument{
		Definitions: ast.DefinitionList{def},
	})
	return strings.TrimSpace(buf.String()) + "\n", nil
}
