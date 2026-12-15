package openapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/coreaiutils/oactl/internal/bridge"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// ErrPathTraversal is returned when a path parameter contains forbidden traversal characters.
var ErrPathTraversal = errors.New("path parameter contains forbidden traversal sequence")

// ErrInsufficientScope is returned when a tool requires OAuth scopes not present in granted_scopes.
var ErrInsufficientScope = errors.New("insufficient_scope")

// IR is the pre-compiled compact OpenAPI intermediate representation loaded on the hot path
// without invoking libopenapi.
type IR struct {
	Version     string    `json:"version"`
	Connection  string    `json:"connection"`
	Title       string    `json:"title,omitempty"`
	SpecVersion string    `json:"spec_version,omitempty"`
	BaseURL     string    `json:"base_url,omitempty"`
	CompiledAt  time.Time `json:"compiled_at"`
	Tools       []IRTool  `json:"tools"`
}

// IRTool describes a single compiled OpenAPI operation exposed as an MCP tool.
type IRTool struct {
	Name            string         `json:"name"`
	OperationID     string         `json:"operation_id,omitempty"`
	Method          string         `json:"method"`
	Path            string         `json:"path"`
	Description     string         `json:"description,omitempty"`
	Tags            []string       `json:"tags,omitempty"`
	InputSchema     json.RawMessage `json:"input_schema"`
	Parameters      []IRParam      `json:"parameters,omitempty"`
	BodyContentType string         `json:"body_content_type,omitempty"`
	BodyRequired    bool           `json:"body_required,omitempty"`
	BodyArgName     string         `json:"body_arg_name,omitempty"`
	RequiredScopes  [][]string     `json:"required_scopes,omitempty"`
	Annotations     IRAnnotations  `json:"annotations"`
}

// IRParam maps an MCP tool argument to an OpenAPI path, query, or header parameter.
type IRParam struct {
	Name     string `json:"name"`
	ArgName  string `json:"arg_name"`
	In       string `json:"in"`
	Required bool   `json:"required,omitempty"`
}

// IRAnnotations stores pre-computed MCP ToolAnnotations for an OpenAPI operation.
type IRAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"read_only_hint"`
	IdempotentHint  bool   `json:"idempotent_hint"`
	DestructiveHint bool   `json:"destructive_hint"`
}

// CachePath returns the canonical compiled IR JSON path for a connection.
func CachePath(catalogDir, connName string) string {
	return filepath.Join(catalogDir, connName+".json")
}

// SpecCachePath returns the cached raw OpenAPI spec path for on-demand resource reads.
func SpecCachePath(catalogDir, connName string) string {
	return filepath.Join(catalogDir, connName+".spec")
}

// LoadIR reads and decodes a compiled OpenAPI IR JSON file without invoking libopenapi.
func LoadIR(path string) (*IR, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read openapi ir %q: %w", path, err)
	}
	var ir IR
	if err := json.Unmarshal(data, &ir); err != nil {
		return nil, fmt.Errorf("decode openapi ir %q: %w", path, err)
	}
	return &ir, nil
}

// ExecutorOptions configures the hot-path OpenAPI MCP bridge.
type ExecutorOptions struct {
	ConnName         string
	BaseURL          string
	HTTPClient       *http.Client
	IR               *IR
	IRPath           string
	SpecPath         string
	MetaPath         string
	GrantedScopes    []string
	MaxResponseBytes int64
}

// Executor serves compiled OpenAPI IR tools over MCP without parsing the raw OpenAPI spec.
type Executor struct {
	connName         string
	baseURL          string
	httpClient       *http.Client
	ir               *IR
	toolsByName      map[string]IRTool
	specPath         string
	metaPath         string
	grantedScopes    []string
	maxResponseBytes int64
}

var _ bridge.Bridge = (*Executor)(nil)

// NewExecutor creates an OpenAPI MCP bridge backed by a pre-compiled IR.
func NewExecutor(opts ExecutorOptions) (*Executor, error) {
	ir := opts.IR
	if ir == nil {
		if opts.IRPath == "" {
			return nil, errors.New("openapi executor: IR or IRPath is required")
		}
		loaded, err := LoadIR(opts.IRPath)
		if err != nil {
			return nil, err
		}
		ir = loaded
	}

	connName := opts.ConnName
	if connName == "" {
		connName = ir.Connection
	}

	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = strings.TrimRight(strings.TrimSpace(ir.BaseURL), "/")
	}
	if baseURL == "" {
		return nil, fmt.Errorf("openapi executor %q: base URL is required", connName)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = config.DefaultMaxResponseBytes
	}

	byName := make(map[string]IRTool, len(ir.Tools))
	for _, t := range ir.Tools {
		byName[t.Name] = t
	}

	return &Executor{
		connName:         connName,
		baseURL:          baseURL,
		httpClient:       httpClient,
		ir:               ir,
		toolsByName:      byName,
		specPath:         opts.SpecPath,
		metaPath:         opts.MetaPath,
		grantedScopes:    append([]string(nil), opts.GrantedScopes...),
		maxResponseBytes: maxResp,
	}, nil
}

// ListTools returns the compiled MCP tools with their resolved inputSchema and ToolAnnotations.
func (e *Executor) ListTools(_ context.Context) ([]*mcp.Tool, error) {
	out := make([]*mcp.Tool, 0, len(e.ir.Tools))
	for _, t := range e.ir.Tools {
		destructive := t.Annotations.DestructiveHint
		var schema any = t.InputSchema
		if len(t.InputSchema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		out = append(out, &mcp.Tool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schema,
			Annotations: &mcp.ToolAnnotations{
				Title:           t.Annotations.Title,
				ReadOnlyHint:    t.Annotations.ReadOnlyHint,
				IdempotentHint:  t.Annotations.IdempotentHint,
				DestructiveHint: &destructive,
			},
		})
	}
	return out, nil
}

// CallTool executes an OpenAPI operation described by the compiled IR.
func (e *Executor) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	tool, ok := e.toolsByName[name]
	if !ok {
		return nil, fmt.Errorf("openapi tool %q not found", name)
	}

	if err := e.checkScopes(tool); err != nil {
		return nil, err
	}

	req, reqURL, err := e.buildRequest(ctx, tool, args)
	if err != nil {
		return nil, err
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("openapi execute %s %s: %w", tool.Method, reqURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, e.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read openapi response: %w", err)
	}
	if int64(len(body)) > e.maxResponseBytes {
		return nil, fmt.Errorf("openapi response exceeds max_response_bytes (%d)", e.maxResponseBytes)
	}

	contentType := resp.Header.Get("Content-Type")
	isError := resp.StatusCode >= 400

	if !isError && isBinaryContentType(contentType, body) {
		mimeType := mediaTypeOnly(contentType)
		if mimeType == "" {
			mimeType = "application/octet-stream"
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.EmbeddedResource{
					Resource: &mcp.ResourceContents{
						URI:      reqURL,
						MIMEType: mimeType,
						Blob:     body,
					},
				},
			},
		}, nil
	}

	text := string(body)
	if isError {
		text = fmt.Sprintf("HTTP %d %s\n%s", resp.StatusCode, http.StatusText(resp.StatusCode), text)
	}
	return &mcp.CallToolResult{
		IsError: isError,
		Content: []mcp.Content{
			&mcp.TextContent{Text: text},
		},
	}, nil
}

// ListResources exposes the OpenAPI specification resource openapi://<conn>/spec.
func (e *Executor) ListResources(_ context.Context) ([]*mcp.Resource, error) {
	return []*mcp.Resource{
		{
			URI:         e.specURI(),
			Name:        e.connName + "-openapi-spec",
			Description: fmt.Sprintf("OpenAPI specification for %s", e.connName),
			MIMEType:    "application/json",
		},
	}, nil
}

// ReadResource serves openapi://<conn>/spec from the cached spec file, falling back to the IR JSON.
func (e *Executor) ReadResource(_ context.Context, uri string) ([]byte, string, error) {
	if uri != e.specURI() {
		return nil, "", fmt.Errorf("openapi resource %q not found", uri)
	}
	if e.specPath != "" {
		if data, err := os.ReadFile(e.specPath); err == nil {
			mime := "application/json"
			trimmed := bytes.TrimSpace(data)
			if len(trimmed) > 0 && trimmed[0] != '{' {
				mime = "application/yaml"
			}
			return data, mime, nil
		}
	}
	data, err := json.MarshalIndent(e.ir, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return data, "application/json", nil
}

func (e *Executor) specURI() string {
	return fmt.Sprintf("openapi://%s/spec", e.connName)
}

func (e *Executor) checkScopes(tool IRTool) error {
	if len(tool.RequiredScopes) == 0 {
		return nil
	}

	granted := e.grantedScopes
	if len(granted) == 0 && e.metaPath != "" {
		meta, err := vault.LoadMetaOrEmpty(e.metaPath)
		if err == nil && len(meta.GrantedScopes) > 0 {
			granted = meta.GrantedScopes
		}
	}
	if len(granted) == 0 {
		return nil
	}

	grantedSet := make(map[string]struct{}, len(granted))
	for _, s := range granted {
		grantedSet[s] = struct{}{}
	}

	for _, reqSet := range tool.RequiredScopes {
		ok := true
		for _, needed := range reqSet {
			if _, has := grantedSet[needed]; !has {
				ok = false
				break
			}
		}
		if ok {
			return nil
		}
	}

	needed := strings.Join(tool.RequiredScopes[0], " ")
	return fmt.Errorf("%w: tool %q requires scope(s) %q; run: oactl login %s --scope %q",
		ErrInsufficientScope, tool.Name, needed, e.connName, needed)
}

func (e *Executor) buildRequest(ctx context.Context, tool IRTool, args map[string]any) (*http.Request, string, error) {
	resolvedPath := tool.Path
	queryVals := url.Values{}
	headers := make(http.Header)

	for _, p := range tool.Parameters {
		val, exists := args[p.ArgName]
		if !exists || val == nil {
			if p.Required {
				return nil, "", fmt.Errorf("missing required %s parameter %q", p.In, p.ArgName)
			}
			continue
		}

		switch p.In {
		case "path":
			strVal := stringifyValue(val)
			if err := validatePathParam(p.Name, strVal); err != nil {
				return nil, "", err
			}
			placeholder := "{" + p.Name + "}"
			resolvedPath = strings.ReplaceAll(resolvedPath, placeholder, url.PathEscape(strVal))
		case "query":
			addQueryParam(queryVals, p.Name, val)
		case "header":
			headers.Set(p.Name, stringifyValue(val))
		}
	}

	fullURL := e.baseURL
	if !strings.HasPrefix(resolvedPath, "/") {
		fullURL += "/"
	}
	fullURL += resolvedPath
	if encoded := queryVals.Encode(); encoded != "" {
		if strings.Contains(fullURL, "?") {
			fullURL += "&" + encoded
		} else {
			fullURL += "?" + encoded
		}
	}

	var bodyReader io.Reader
	var contentType string
	if tool.BodyArgName != "" {
		bodyVal, exists := args[tool.BodyArgName]
		if (!exists || bodyVal == nil) && tool.BodyRequired {
			return nil, "", fmt.Errorf("missing required request body %q", tool.BodyArgName)
		}
		if exists && bodyVal != nil {
			ct := tool.BodyContentType
			if ct == "" {
				ct = "application/json"
			}
			switch {
			case strings.Contains(ct, "x-www-form-urlencoded"):
				form := url.Values{}
				if m, ok := bodyVal.(map[string]any); ok {
					for k, v := range m {
						addQueryParam(form, k, v)
					}
				} else {
					form.Set("value", stringifyValue(bodyVal))
				}
				bodyReader = strings.NewReader(form.Encode())
				contentType = ct
			case strings.HasPrefix(ct, "text/"):
				bodyReader = strings.NewReader(stringifyValue(bodyVal))
				contentType = ct
			default:
				raw, err := json.Marshal(bodyVal)
				if err != nil {
					return nil, "", fmt.Errorf("marshal request body: %w", err)
				}
				bodyReader = bytes.NewReader(raw)
				contentType = ct
			}
		}
	}

	req, err := http.NewRequestWithContext(ctx, tool.Method, fullURL, bodyReader)
	if err != nil {
		return nil, "", fmt.Errorf("build request: %w", err)
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, fullURL, nil
}

// validatePathParam enforces strict rejection of path traversal and encoded slash sequences.
func validatePathParam(name, val string) error {
	if val == "" {
		return fmt.Errorf("%w: %q is empty", ErrPathTraversal, name)
	}
	lower := strings.ToLower(val)
	if strings.Contains(val, "..") ||
		strings.Contains(val, "/") ||
		strings.Contains(val, `\`) ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.ContainsRune(val, 0) {
		return fmt.Errorf("%w: parameter %q value %q", ErrPathTraversal, name, val)
	}
	return nil
}

func addQueryParam(q url.Values, name string, val any) {
	switch v := val.(type) {
	case []any:
		for _, item := range v {
			q.Add(name, stringifyValue(item))
		}
	case []string:
		for _, item := range v {
			q.Add(name, item)
		}
	default:
		q.Add(name, stringifyValue(val))
	}
}

func stringifyValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprint(v)
		}
		return string(b)
	}
}

func mediaTypeOnly(ct string) string {
	mt := strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = strings.TrimSpace(mt[:idx])
	}
	return mt
}

func isBinaryContentType(ct string, data []byte) bool {
	mt := mediaTypeOnly(ct)
	switch {
	case strings.HasPrefix(mt, "text/"),
		mt == "application/json",
		mt == "application/xml",
		mt == "application/yaml",
		mt == "application/x-yaml",
		mt == "application/javascript",
		strings.HasSuffix(mt, "+json"),
		strings.HasSuffix(mt, "+xml"):
		return false
	case mt == "":
		return !utf8.Valid(data) || bytes.ContainsRune(data, 0)
	default:
		return true
	}
}
