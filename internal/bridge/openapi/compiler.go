package openapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/pb33f/libopenapi"
	"github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/coreaiutils/oactl/internal/config"
)

const (
	// IRVersion is the schema version of compiled OpenAPI IR JSON files.
	IRVersion = "1"

	// MaxSpecBytes caps raw OpenAPI spec size (32 MiB).
	MaxSpecBytes = 32 << 20

	// MaxRefDepth caps nested $ref resolution depth.
	MaxRefDepth = 16
)

// CompileOptions configures OpenAPI 3.0/3.1 compilation to compact IR JSON.
type CompileOptions struct {
	ConnName   string
	Conn       *config.Connection
	HTTPClient *http.Client
	CatalogDir string
}

// Compile loads the OpenAPI spec (local file or HTTP/HTTPS URL via HTTPClient),
// compiles it into a compact IR, and atomically writes the IR JSON (and raw spec cache)
// into CatalogDir when CatalogDir is non-empty.
func Compile(ctx context.Context, opts CompileOptions) (*IR, error) {
	if opts.Conn == nil {
		return nil, errors.New("openapi compile: connection is nil")
	}
	specSource := strings.TrimSpace(opts.Conn.Spec)
	if specSource == "" {
		return nil, fmt.Errorf("openapi compile %q: spec path or URL is required", opts.ConnName)
	}

	raw, err := loadSpecBytes(ctx, specSource, opts.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("openapi compile %q: %w", opts.ConnName, err)
	}

	ir, err := CompileBytes(opts.ConnName, opts.Conn, raw)
	if err != nil {
		return nil, err
	}

	if opts.CatalogDir != "" {
		if err := SaveIR(CachePath(opts.CatalogDir, opts.ConnName), ir); err != nil {
			return nil, fmt.Errorf("save openapi ir %q: %w", opts.ConnName, err)
		}
		// Persist raw spec separately for on-demand openapi://<conn>/spec resource reads
		// without bloating the hot-path IR JSON.
		_ = writeFileAtomic(SpecCachePath(opts.CatalogDir, opts.ConnName), raw, 0o600)
	}
	return ir, nil
}

// CompileBytes parses raw OpenAPI 3.0/3.1 YAML or JSON bytes into a compact IR.
func CompileBytes(connName string, conn *config.Connection, specBytes []byte) (*IR, error) {
	if conn == nil {
		conn = &config.Connection{Kind: config.KindOpenAPI}
	}
	if len(specBytes) == 0 {
		return nil, errors.New("openapi spec is empty")
	}
	if len(specBytes) > MaxSpecBytes {
		return nil, fmt.Errorf("openapi spec exceeds maximum size of %d bytes", MaxSpecBytes)
	}

	doc, err := libopenapi.NewDocument(specBytes)
	if err != nil {
		return nil, fmt.Errorf("parse openapi document: %w", err)
	}
	v3Model, err := doc.BuildV3Model()
	if err != nil {
		return nil, fmt.Errorf("build openapi v3 model: %w", err)
	}
	if v3Model == nil {
		return nil, errors.New("openapi document did not produce a v3 model")
	}

	model := &v3Model.Model
	baseURL := strings.TrimSpace(conn.URL)
	if baseURL == "" && len(model.Servers) > 0 && model.Servers[0] != nil {
		baseURL = strings.TrimSpace(model.Servers[0].URL)
	}

	title := ""
	if model.Info != nil {
		title = model.Info.Title
	}

	filters := newCompileFilters(conn)
	var candidates []IRTool

	if model.Paths != nil && model.Paths.PathItems != nil {
		for pathStr, pathItem := range model.Paths.PathItems.FromOldest() {
			if pathItem == nil {
				continue
			}
			if !filters.matchPath(pathStr) {
				continue
			}

			ops := pathItem.GetOperations()
			if ops == nil {
				continue
			}
			for methodLower, op := range ops.FromOldest() {
				if op == nil {
					continue
				}
				method := strings.ToUpper(strings.TrimSpace(methodLower))
				if !isSupportedHTTPMethod(method) {
					continue
				}
				if !filters.matchMethod(method) {
					continue
				}
				if !filters.matchTags(op.Tags) {
					continue
				}

				toolName := deriveToolName(op.OperationId, method, pathStr)
				if filters.isDenied(op.OperationId, toolName) {
					continue
				}

				tool := compileOperation(method, pathStr, toolName, pathItem, op, model.Security, filters.isReadOnlyOverride(op.OperationId, toolName))
				candidates = append(candidates, tool)
			}
		}
	}

	// Deterministic ordering by tool name, then method, then path.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Name != candidates[j].Name {
			return candidates[i].Name < candidates[j].Name
		}
		if candidates[i].Method != candidates[j].Method {
			return candidates[i].Method < candidates[j].Method
		}
		return candidates[i].Path < candidates[j].Path
	})

	// Deduplicate any colliding tool names deterministically.
	seenNames := make(map[string]int, len(candidates))
	for i := range candidates {
		name := candidates[i].Name
		if count, exists := seenNames[name]; exists {
			seenNames[name] = count + 1
			candidates[i].Name = fmt.Sprintf("%s_%d", name, count+1)
		} else {
			seenNames[name] = 1
		}
	}

	maxTools := conn.EffectiveMaxTools()
	if maxTools > 0 && len(candidates) > maxTools {
		candidates = candidates[:maxTools]
	}

	return &IR{
		Version:     IRVersion,
		Connection:  connName,
		Title:       title,
		SpecVersion: model.Version,
		BaseURL:     baseURL,
		CompiledAt:  time.Now().UTC(),
		Tools:       candidates,
	}, nil
}

func compileOperation(
	method, pathStr, toolName string,
	pathItem *v3.PathItem,
	op *v3.Operation,
	globalSecurity []*base.SecurityRequirement,
	readOnlyOverride bool,
) IRTool {
	desc := strings.TrimSpace(op.Summary)
	if op.Description != "" && op.Description != desc {
		if desc != "" {
			desc += "\n\n" + strings.TrimSpace(op.Description)
		} else {
			desc = strings.TrimSpace(op.Description)
		}
	}
	if desc == "" {
		desc = fmt.Sprintf("%s %s", method, pathStr)
	}

	// Merge path-level and operation-level parameters (operation overrides path on same name+in).
	mergedParams := mergeParameters(pathItem.Parameters, op.Parameters)

	props := make(map[string]any)
	var required []string
	var irParams []IRParam
	usedArgNames := make(map[string]bool)

	for _, p := range mergedParams {
		if p == nil {
			continue
		}
		in := strings.ToLower(strings.TrimSpace(p.In))
		if in != "path" && in != "query" && in != "header" {
			continue
		}
		argName := sanitizeArgName(p.Name, usedArgNames)
		usedArgNames[argName] = true

		isReq := in == "path" || (p.Required != nil && *p.Required)
		irParams = append(irParams, IRParam{
			Name:     p.Name,
			ArgName:  argName,
			In:       in,
			Required: isReq,
		})

		paramSchema := resolveSchemaProxy(p.Schema, 0, map[string]bool{})
		if len(paramSchema) == 0 {
			paramSchema = map[string]any{"type": "string"}
		}
		if p.Description != "" {
			if _, exists := paramSchema["description"]; !exists {
				paramSchema["description"] = strings.TrimSpace(p.Description)
			}
		}
		props[argName] = paramSchema
		if isReq {
			required = append(required, argName)
		}
	}

	var bodyContentType string
	var bodyRequired bool
	var bodyArgName string

	if op.RequestBody != nil && op.RequestBody.Content != nil {
		ct, mt := pickRequestBodyMediaType(op.RequestBody)
		if mt != nil {
			bodyContentType = ct
			bodyRequired = op.RequestBody.Required != nil && *op.RequestBody.Required
			bodyArgName = sanitizeArgName("body", usedArgNames)
			usedArgNames[bodyArgName] = true

			bodySchema := resolveSchemaProxy(mt.Schema, 0, map[string]bool{})
			if len(bodySchema) == 0 {
				bodySchema = map[string]any{"type": "object"}
			}
			if op.RequestBody.Description != "" {
				if _, exists := bodySchema["description"]; !exists {
					bodySchema["description"] = strings.TrimSpace(op.RequestBody.Description)
				}
			}
			props[bodyArgName] = bodySchema
			if bodyRequired {
				required = append(required, bodyArgName)
			}
		}
	}

	sort.Strings(required)

	inputSchema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		inputSchema["required"] = required
	}
	rawInputSchema, _ := json.Marshal(inputSchema)

	scopes := extractScopes(op.Security, globalSecurity)
	annotations := annotationsForMethod(method, op.Summary, readOnlyOverride)

	return IRTool{
		Name:            toolName,
		OperationID:     op.OperationId,
		Method:          method,
		Path:            pathStr,
		Description:     desc,
		Tags:            append([]string(nil), op.Tags...),
		InputSchema:     json.RawMessage(rawInputSchema),
		Parameters:      irParams,
		BodyContentType: bodyContentType,
		BodyRequired:    bodyRequired,
		BodyArgName:     bodyArgName,
		RequiredScopes:  scopes,
		Annotations:     annotations,
	}
}

func annotationsForMethod(method, title string, readOnlyOverride bool) IRAnnotations {
	ann := IRAnnotations{Title: strings.TrimSpace(title)}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		ann.ReadOnlyHint = true
		ann.IdempotentHint = true
		ann.DestructiveHint = false
	case http.MethodPut:
		ann.ReadOnlyHint = false
		ann.IdempotentHint = true
		ann.DestructiveHint = false
	case http.MethodPost, http.MethodPatch:
		ann.ReadOnlyHint = false
		ann.IdempotentHint = false
		ann.DestructiveHint = false
	case http.MethodDelete:
		ann.ReadOnlyHint = false
		ann.IdempotentHint = true
		ann.DestructiveHint = true
	default:
		ann.ReadOnlyHint = false
		ann.IdempotentHint = false
		ann.DestructiveHint = false
	}
	if readOnlyOverride {
		ann.ReadOnlyHint = true
		ann.DestructiveHint = false
	}
	return ann
}

func mergeParameters(pathParams, opParams []*v3.Parameter) []*v3.Parameter {
	type key struct{ name, in string }
	idx := make(map[key]int)
	var out []*v3.Parameter
	for _, p := range pathParams {
		if p == nil {
			continue
		}
		k := key{p.Name, strings.ToLower(p.In)}
		idx[k] = len(out)
		out = append(out, p)
	}
	for _, p := range opParams {
		if p == nil {
			continue
		}
		k := key{p.Name, strings.ToLower(p.In)}
		if pos, exists := idx[k]; exists {
			out[pos] = p
		} else {
			idx[k] = len(out)
			out = append(out, p)
		}
	}
	return out
}

func pickRequestBodyMediaType(rb *v3.RequestBody) (string, *v3.MediaType) {
	if rb == nil || rb.Content == nil {
		return "", nil
	}
	preferred := []string{
		"application/json",
		"application/merge-patch+json",
		"application/x-www-form-urlencoded",
		"text/plain",
	}
	for _, ct := range preferred {
		if mt, ok := rb.Content.Get(ct); ok && mt != nil {
			return ct, mt
		}
	}
	for ct, mt := range rb.Content.FromOldest() {
		if mt != nil {
			return ct, mt
		}
	}
	return "", nil
}

func extractScopes(opSec, globalSec []*base.SecurityRequirement) [][]string {
	reqs := opSec
	if reqs == nil {
		reqs = globalSec
	}
	var out [][]string
	for _, req := range reqs {
		if req == nil || req.Requirements == nil {
			continue
		}
		var set []string
		for _, scopes := range req.Requirements.FromOldest() {
			set = append(set, scopes...)
		}
		if len(set) > 0 {
			sort.Strings(set)
			out = append(out, set)
		}
	}
	return out
}

func resolveSchemaProxy(sp *base.SchemaProxy, depth int, visited map[string]bool) map[string]any {
	if sp == nil {
		return nil
	}
	if depth >= MaxRefDepth {
		return map[string]any{
			"type":        "object",
			"description": "schema depth limit reached",
		}
	}

	ref := sp.GetReference()
	if ref != "" {
		if visited[ref] {
			return map[string]any{
				"type":        "object",
				"description": fmt.Sprintf("cyclic reference to %s", ref),
			}
		}
		visited = cloneVisited(visited)
		visited[ref] = true
	}

	schema := sp.Schema()
	if schema == nil {
		return nil
	}
	return resolveSchema(schema, depth+1, visited)
}

func resolveSchema(s *base.Schema, depth int, visited map[string]bool) map[string]any {
	if s == nil {
		return nil
	}
	out := make(map[string]any)

	// Handle OpenAPI 3.0 nullable and 3.1 type arrays.
	types := make([]string, 0, len(s.Type))
	for _, t := range s.Type {
		if t != "" {
			types = append(types, t)
		}
	}
	if s.Nullable != nil && *s.Nullable {
		hasNull := false
		for _, t := range types {
			if t == "null" {
				hasNull = true
				break
			}
		}
		if !hasNull && len(types) > 0 {
			types = append(types, "null")
		}
	}
	if len(types) == 1 {
		out["type"] = types[0]
	} else if len(types) > 1 {
		out["type"] = types
	}

	if s.Title != "" {
		out["title"] = s.Title
	}
	if s.Description != "" {
		out["description"] = s.Description
	}
	if s.Format != "" {
		out["format"] = s.Format
	}
	if s.Pattern != "" {
		out["pattern"] = s.Pattern
	}
	if s.Minimum != nil {
		out["minimum"] = *s.Minimum
	}
	if s.Maximum != nil {
		out["maximum"] = *s.Maximum
	}
	if s.MinLength != nil {
		out["minLength"] = *s.MinLength
	}
	if s.MaxLength != nil {
		out["maxLength"] = *s.MaxLength
	}
	if s.MinItems != nil {
		out["minItems"] = *s.MinItems
	}
	if s.MaxItems != nil {
		out["maxItems"] = *s.MaxItems
	}

	if len(s.Enum) > 0 {
		vals := make([]any, 0, len(s.Enum))
		for _, n := range s.Enum {
			if n == nil {
				continue
			}
			var v any
			if err := n.Decode(&v); err == nil {
				vals = append(vals, v)
			} else {
				vals = append(vals, n.Value)
			}
		}
		if len(vals) > 0 {
			out["enum"] = vals
		}
	}

	if s.Default != nil {
		var v any
		if err := s.Default.Decode(&v); err == nil {
			out["default"] = v
		}
	}

	if s.Properties != nil && s.Properties.Len() > 0 {
		props := make(map[string]any, s.Properties.Len())
		for k, propProxy := range s.Properties.FromOldest() {
			if resolved := resolveSchemaProxy(propProxy, depth, visited); len(resolved) > 0 {
				props[k] = resolved
			}
		}
		if len(props) > 0 {
			out["properties"] = props
			if _, hasType := out["type"]; !hasType {
				out["type"] = "object"
			}
		}
	}

	if len(s.Required) > 0 {
		req := append([]string(nil), s.Required...)
		sort.Strings(req)
		out["required"] = req
	}

	if s.Items != nil && s.Items.IsA() && s.Items.A != nil {
		if itemSchema := resolveSchemaProxy(s.Items.A, depth, visited); len(itemSchema) > 0 {
			out["items"] = itemSchema
		}
	}

	if s.AdditionalProperties != nil {
		if s.AdditionalProperties.IsA() && s.AdditionalProperties.A != nil {
			if addSchema := resolveSchemaProxy(s.AdditionalProperties.A, depth, visited); len(addSchema) > 0 {
				out["additionalProperties"] = addSchema
			}
		} else if s.AdditionalProperties.IsB() {
			out["additionalProperties"] = s.AdditionalProperties.B
		}
	}

	if len(s.AllOf) > 0 {
		allOf := make([]any, 0, len(s.AllOf))
		for _, sub := range s.AllOf {
			if resolved := resolveSchemaProxy(sub, depth, visited); len(resolved) > 0 {
				allOf = append(allOf, resolved)
			}
		}
		if len(allOf) > 0 {
			out["allOf"] = allOf
		}
	}
	if len(s.OneOf) > 0 {
		oneOf := make([]any, 0, len(s.OneOf))
		for _, sub := range s.OneOf {
			if resolved := resolveSchemaProxy(sub, depth, visited); len(resolved) > 0 {
				oneOf = append(oneOf, resolved)
			}
		}
		if len(oneOf) > 0 {
			out["oneOf"] = oneOf
		}
	}
	if len(s.AnyOf) > 0 {
		anyOf := make([]any, 0, len(s.AnyOf))
		for _, sub := range s.AnyOf {
			if resolved := resolveSchemaProxy(sub, depth, visited); len(resolved) > 0 {
				anyOf = append(anyOf, resolved)
			}
		}
		if len(anyOf) > 0 {
			out["anyOf"] = anyOf
		}
	}

	return out
}

func cloneVisited(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func loadSpecBytes(ctx context.Context, specSource string, httpClient *http.Client) ([]byte, error) {
	lower := strings.ToLower(specSource)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		if httpClient == nil {
			httpClient = &http.Client{Timeout: 30 * time.Second}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, specSource, nil)
		if err != nil {
			return nil, fmt.Errorf("create spec request: %w", err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch spec %q: %w", specSource, err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("fetch spec %q: HTTP %d", specSource, resp.StatusCode)
		}
		return readLimited(resp.Body, MaxSpecBytes)
	}

	f, err := os.Open(specSource)
	if err != nil {
		return nil, fmt.Errorf("open spec file %q: %w", specSource, err)
	}
	defer func() { _ = f.Close() }()
	return readLimited(f, MaxSpecBytes)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("spec exceeds maximum size of %d bytes", limit)
	}
	return data, nil
}

// SaveIR atomically writes ir as compact JSON to path with 0600 permissions.
func SaveIR(path string, ir *IR) error {
	if ir == nil {
		return errors.New("ir is nil")
	}
	data, err := json.Marshal(ir)
	if err != nil {
		return fmt.Errorf("marshal openapi ir: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".oactl-openapi-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type compileFilters struct {
	includeTags    map[string]struct{}
	excludeTags    map[string]struct{}
	includePaths   []string
	excludePaths   []string
	includeMethods map[string]struct{}
	denyOps        map[string]struct{}
	readOnlyOps    map[string]struct{}
}

func newCompileFilters(conn *config.Connection) compileFilters {
	f := compileFilters{
		includeTags:    toLowerSet(conn.IncludeTags),
		excludeTags:    toLowerSet(conn.ExcludeTags),
		includePaths:   conn.IncludePaths,
		excludePaths:   conn.ExcludePaths,
		includeMethods: toUpperSet(conn.IncludeMethods),
		denyOps:        toLowerSet(conn.DenyOps),
		readOnlyOps:    toLowerSet(conn.ReadOnlyOps),
	}
	return f
}

func (f compileFilters) matchTags(tags []string) bool {
	if len(f.excludeTags) > 0 {
		for _, t := range tags {
			if _, excluded := f.excludeTags[strings.ToLower(strings.TrimSpace(t))]; excluded {
				return false
			}
		}
	}
	if len(f.includeTags) == 0 {
		return true
	}
	for _, t := range tags {
		if _, ok := f.includeTags[strings.ToLower(strings.TrimSpace(t))]; ok {
			return true
		}
	}
	return false
}

func (f compileFilters) matchPath(p string) bool {
	for _, pat := range f.excludePaths {
		if matchPathPattern(pat, p) {
			return false
		}
	}
	if len(f.includePaths) == 0 {
		return true
	}
	for _, pat := range f.includePaths {
		if matchPathPattern(pat, p) {
			return true
		}
	}
	return false
}

func matchPathPattern(pattern, target string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == target {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if strings.HasSuffix(pattern, "*") && !strings.ContainsAny(strings.TrimSuffix(pattern, "*"), "*?[") {
		return strings.HasPrefix(target, strings.TrimSuffix(pattern, "*"))
	}
	matched, err := path.Match(pattern, target)
	return err == nil && matched
}

func (f compileFilters) matchMethod(method string) bool {
	if len(f.includeMethods) == 0 {
		return true
	}
	_, ok := f.includeMethods[strings.ToUpper(method)]
	return ok
}

func (f compileFilters) isDenied(opID, toolName string) bool {
	if _, ok := f.denyOps[strings.ToLower(toolName)]; ok {
		return true
	}
	if opID != "" {
		if _, ok := f.denyOps[strings.ToLower(opID)]; ok {
			return true
		}
	}
	return false
}

func (f compileFilters) isReadOnlyOverride(opID, toolName string) bool {
	if _, ok := f.readOnlyOps[strings.ToLower(toolName)]; ok {
		return true
	}
	if opID != "" {
		if _, ok := f.readOnlyOps[strings.ToLower(opID)]; ok {
			return true
		}
	}
	return false
}

func toLowerSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		if trimmed := strings.ToLower(strings.TrimSpace(s)); trimmed != "" {
			m[trimmed] = struct{}{}
		}
	}
	return m
}

func toUpperSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		if trimmed := strings.ToUpper(strings.TrimSpace(s)); trimmed != "" {
			m[trimmed] = struct{}{}
		}
	}
	return m
}

func isSupportedHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func deriveToolName(operationID, method, pathStr string) string {
	if strings.TrimSpace(operationID) != "" {
		return toSnakeCase(operationID)
	}
	// Build deterministic snake_case from method + path segments.
	raw := strings.ToLower(method) + "_" + pathStr
	return toSnakeCase(raw)
}

func sanitizeArgName(name string, used map[string]bool) string {
	base := name
	if base == "" {
		base = "arg"
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

// toSnakeCase converts CamelCase, kebab-case, dot.case, or path strings into deterministic snake_case.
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
