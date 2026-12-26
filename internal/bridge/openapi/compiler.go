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
	"sort"
	"strings"
	"time"

	"github.com/pb33f/libopenapi"
	"github.com/pb33f/libopenapi/datamodel/high/base"
	v3 "github.com/pb33f/libopenapi/datamodel/high/v3"

	"github.com/coreaiutils/oactl/internal/bridge"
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
		_ = config.WriteFileAtomic(SpecCachePath(opts.CatalogDir, opts.ConnName), raw, 0o600)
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
	sc := newSchemaCompiler()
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

				tool := compileOperation(method, pathStr, toolName, pathItem, op, model.Security, filters.isReadOnlyOverride(op.OperationId, toolName), sc)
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

	// Deduplicate any colliding tool names deterministically, recording suffixed names
	// so inputs like ["foo", "foo", "foo_2"] never produce duplicate "foo_2" tools.
	seenNames := make(map[string]bool, len(candidates))
	for i := range candidates {
		name := candidates[i].Name
		if !seenNames[name] {
			seenNames[name] = true
			continue
		}
		for suffix := 2; ; suffix++ {
			cand := fmt.Sprintf("%s_%d", name, suffix)
			if !seenNames[cand] {
				seenNames[cand] = true
				candidates[i].Name = cand
				break
			}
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
	sc *schemaCompiler,
) IRTool {
	sc.resetOp()
	desc := strings.TrimSpace(op.Summary)
	opDesc := strings.TrimSpace(op.Description)
	if opDesc != "" && opDesc != desc {
		if desc != "" {
			desc += "\n\n" + opDesc
		} else {
			desc = opDesc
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

		paramSchema, _, _ := sc.resolveSchemaProxy(p.Schema, 0, map[string]bool{})
		if paramSchema == nil {
			paramSchema = map[string]any{"type": "string"}
		}
		if p.Description != "" {
			if _, exists := paramSchema["description"]; !exists {
				paramSchema = cloneShallowMap(paramSchema)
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

			bodySchema, _, _ := sc.resolveSchemaProxy(mt.Schema, 0, map[string]bool{})
			if bodySchema == nil {
				bodySchema = map[string]any{"type": "object"}
			}
			if op.RequestBody.Description != "" {
				if _, exists := bodySchema["description"]; !exists {
					bodySchema = cloneShallowMap(bodySchema)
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
	if len(sc.defs) > 0 {
		inputSchema["$defs"] = sc.defs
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
		k := key{p.Name, strings.ToLower(strings.TrimSpace(p.In))}
		idx[k] = len(out)
		out = append(out, p)
	}
	for _, p := range opParams {
		if p == nil {
			continue
		}
		k := key{p.Name, strings.ToLower(strings.TrimSpace(p.In))}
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
	for _, ct := range preferred {
		for k, mt := range rb.Content.FromOldest() {
			if mt != nil && bridge.MediaTypeOnly(k) == ct {
				return k, mt
			}
		}
	}
	for k, mt := range rb.Content.FromOldest() {
		if mt != nil && strings.HasSuffix(bridge.MediaTypeOnly(k), "+json") {
			return k, mt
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
		if req == nil || req.Requirements == nil || req.Requirements.Len() == 0 {
			// Empty security requirement object {} explicitly permits anonymous access.
			return nil
		}
		var set []string
		for _, scopes := range req.Requirements.FromOldest() {
			set = append(set, scopes...)
		}
		if len(set) == 0 {
			// Scheme requiring zero scopes (e.g., apiKey: []) satisfies the OR-alternative.
			return nil
		}
		sort.Strings(set)
		out = append(out, set)
	}
	return out
}

func cloneShallowMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

type cachedSchema struct {
	schema map[string]any
	deps   []string
}

type schemaCompiler struct {
	memo      map[string]cachedSchema
	defNames  map[string]string
	usedNames map[string]bool
	defs      map[string]any
}

func newSchemaCompiler() *schemaCompiler {
	return &schemaCompiler{
		memo:      make(map[string]cachedSchema),
		defNames:  make(map[string]string),
		usedNames: make(map[string]bool),
	}
}

func (sc *schemaCompiler) resetOp() {
	sc.defs = make(map[string]any)
}

func (sc *schemaCompiler) defNameFor(ref string) string {
	if name, ok := sc.defNames[ref]; ok {
		return name
	}
	rawName := ref
	if idx := strings.LastIndexByte(ref, '/'); idx >= 0 && idx+1 < len(ref) {
		rawName = ref[idx+1:]
	}
	baseName := sanitizeDefName(rawName)
	name := baseName
	if sc.usedNames[name] {
		for suffix := 2; ; suffix++ {
			cand := fmt.Sprintf("%s_%d", baseName, suffix)
			if !sc.usedNames[cand] {
				name = cand
				break
			}
		}
	}
	sc.usedNames[name] = true
	sc.defNames[ref] = name
	return name
}

func sanitizeDefName(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if isSafe {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "def"
	}
	return out
}

func (sc *schemaCompiler) includeCachedDeps(deps []string) {
	for _, depRef := range deps {
		depName := sc.defNameFor(depRef)
		if _, exists := sc.defs[depName]; exists {
			continue
		}
		if c, ok := sc.memo[depRef]; ok {
			sc.defs[depName] = c.schema
		}
	}
}

func (sc *schemaCompiler) resolveSchemaProxy(sp *base.SchemaProxy, depth int, visited map[string]bool) (map[string]any, bool, []string) {
	if sp == nil {
		return nil, true, nil
	}
	if depth >= MaxRefDepth {
		return map[string]any{
			"type":        "object",
			"description": "schema depth limit reached",
		}, false, nil
	}

	ref := sp.GetReference()
	if ref != "" {
		if visited[ref] {
			return map[string]any{
				"type":        "object",
				"description": fmt.Sprintf("cyclic reference to %s", ref),
			}, false, nil
		}
		if cached, ok := sc.memo[ref]; ok {
			if depth > 0 {
				defName := sc.defNameFor(ref)
				sc.defs[defName] = cached.schema
				sc.includeCachedDeps(cached.deps)
				deps := append([]string{ref}, cached.deps...)
				return map[string]any{"$ref": "#/$defs/" + defName}, true, deps
			}
			sc.includeCachedDeps(cached.deps)
			return cached.schema, true, cached.deps
		}
		visited[ref] = true
		defer delete(visited, ref)
	}

	schema := sp.Schema()
	if schema == nil {
		return nil, true, nil
	}
	out, cacheable, deps := sc.resolveSchema(schema, depth+1, visited)
	// Only hoist cacheable (cycle-free, within-depth) schemas into shared $defs so
	// mutually recursive sibling refs (e.g. A->B->A and B->A->B) never overwrite each other.
	if ref != "" && out != nil && cacheable {
		sc.memo[ref] = cachedSchema{schema: out, deps: deps}
		if depth > 0 {
			defName := sc.defNameFor(ref)
			sc.defs[defName] = out
			allDeps := append([]string{ref}, deps...)
			return map[string]any{"$ref": "#/$defs/" + defName}, true, allDeps
		}
	}
	return out, cacheable, deps
}

func (sc *schemaCompiler) resolveSchema(s *base.Schema, depth int, visited map[string]bool) (map[string]any, bool, []string) {
	if s == nil {
		return nil, true, nil
	}
	out := make(map[string]any)
	cacheable := true
	var deps []string
	var seenDep map[string]bool
	addDeps := func(sub []string) {
		for _, d := range sub {
			if seenDep == nil {
				seenDep = make(map[string]bool, len(sub))
			}
			if !seenDep[d] {
				seenDep[d] = true
				deps = append(deps, d)
			}
		}
	}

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
			resolved, ok, subDeps := sc.resolveSchemaProxy(propProxy, depth, visited)
			if !ok {
				cacheable = false
			}
			addDeps(subDeps)
			if resolved != nil {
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
		itemSchema, ok, subDeps := sc.resolveSchemaProxy(s.Items.A, depth, visited)
		if !ok {
			cacheable = false
		}
		addDeps(subDeps)
		if itemSchema != nil {
			out["items"] = itemSchema
		}
	}

	if s.AdditionalProperties != nil {
		if s.AdditionalProperties.IsA() && s.AdditionalProperties.A != nil {
			addSchema, ok, subDeps := sc.resolveSchemaProxy(s.AdditionalProperties.A, depth, visited)
			if !ok {
				cacheable = false
			}
			addDeps(subDeps)
			if addSchema != nil {
				out["additionalProperties"] = addSchema
			}
		} else if s.AdditionalProperties.IsB() {
			out["additionalProperties"] = s.AdditionalProperties.B
		}
	}

	for _, kw := range []struct {
		name string
		list []*base.SchemaProxy
	}{
		{"allOf", s.AllOf},
		{"oneOf", s.OneOf},
		{"anyOf", s.AnyOf},
	} {
		if len(kw.list) == 0 {
			continue
		}
		items := make([]any, 0, len(kw.list))
		for _, sub := range kw.list {
			resolved, ok, subDeps := sc.resolveSchemaProxy(sub, depth, visited)
			if !ok {
				cacheable = false
			}
			addDeps(subDeps)
			if resolved != nil {
				items = append(items, resolved)
			}
		}
		if len(items) > 0 {
			out[kw.name] = items
		}
	}

	return out, cacheable, deps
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
	return config.WriteFileAtomic(path, data, 0o600)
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
		return bridge.ToSnakeCase(operationID)
	}
	// Build deterministic snake_case from method + path segments.
	raw := strings.ToLower(method) + "_" + pathStr
	return bridge.ToSnakeCase(raw)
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
