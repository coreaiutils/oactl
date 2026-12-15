package mcpproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/bridge"
	"github.com/coreaiutils/oactl/internal/config"
)

// ErrReauthRequired indicates upstream authentication has expired or been revoked
// and requires interactive re-authentication via `oactl login <conn>`.
var ErrReauthRequired = errors.New("reauth_required")

// ReauthPayload is the structured JSON error returned from CallTool when auth has expired.
type ReauthPayload struct {
	Error       string `json:"error"`
	Connection  string `json:"connection"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// Options configures a Remote MCP proxy bridge.
type Options struct {
	ConnName           string
	URL                string
	Transport          string // "http" (Streamable HTTP, default) or "sse"
	HTTPClient         *http.Client
	CachePath          string
	OnToolsListChanged func()
}

// CachePath returns the canonical catalog cache file path for a Remote MCP connection.
func CachePath(catalogDir, connName string) string {
	return filepath.Join(catalogDir, connName+".mcp.json")
}

type toolCatalogCache struct {
	Connection string      `json:"connection"`
	UpdatedAt  time.Time   `json:"updated_at"`
	Tools      []*mcp.Tool `json:"tools"`
}

// Bridge proxies a remote MCP server over Streamable HTTP or SSE using an injected *http.Client.
// It implements bridge.Bridge and propagates tools, resources, ping, tools/list_changed, and ToolAnnotations.
type Bridge struct {
	connName           string
	url                string
	transport          string
	httpClient         *http.Client
	cachePath          string
	onToolsListChanged func()

	mu      sync.Mutex
	client  *mcp.Client
	session *mcp.ClientSession
}

var _ bridge.Bridge = (*Bridge)(nil)

// New creates a new Remote MCP proxy bridge. Connection to the remote server is lazy
// and happens on the first RPC call.
func New(opts Options) (*Bridge, error) {
	if strings.TrimSpace(opts.URL) == "" {
		return nil, errors.New("mcpproxy: url is required")
	}
	transport := strings.TrimSpace(opts.Transport)
	if transport == "" {
		transport = config.TransportHTTP
	}
	if transport != config.TransportHTTP && transport != config.TransportSSE {
		return nil, fmt.Errorf("mcpproxy: unsupported transport %q (want %q or %q)", transport, config.TransportHTTP, config.TransportSSE)
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	b := &Bridge{
		connName:           opts.ConnName,
		url:                opts.URL,
		transport:          transport,
		httpClient:         httpClient,
		cachePath:          opts.CachePath,
		onToolsListChanged: opts.OnToolsListChanged,
	}

	b.client = mcp.NewClient(&mcp.Implementation{
		Name:    "oactl-mcpproxy",
		Version: "1.0.0",
	}, &mcp.ClientOptions{
		ToolListChangedHandler: func(_ context.Context, _ *mcp.ToolListChangedRequest) {
			if b.onToolsListChanged != nil {
				b.onToolsListChanged()
			}
		},
	})

	return b, nil
}

// Close closes any active upstream MCP session.
func (b *Bridge) Close() error {
	b.mu.Lock()
	sess := b.session
	b.session = nil
	b.mu.Unlock()
	if sess != nil {
		return sess.Close()
	}
	return nil
}

func (b *Bridge) resetSession(sess *mcp.ClientSession) {
	b.mu.Lock()
	if b.session == sess {
		b.session = nil
	}
	b.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

func (b *Bridge) connect(ctx context.Context) (*mcp.ClientSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.session != nil {
		return b.session, nil
	}

	var transport mcp.Transport
	switch b.transport {
	case config.TransportSSE:
		transport = &mcp.SSEClientTransport{
			Endpoint:   b.url,
			HTTPClient: b.httpClient,
		}
	default:
		transport = &mcp.StreamableClientTransport{
			Endpoint:   b.url,
			HTTPClient: b.httpClient,
		}
	}

	sess, err := b.client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("mcpproxy connect %q: %w", b.connName, err)
	}
	b.session = sess
	return sess, nil
}

// ListTools fetches tools from the remote MCP server (propagating ToolAnnotations) and
// persists the catalog cache. If authentication has expired (reauth_required), it falls back
// to the last cached tool catalog so mcpgw does not crash-loop.
func (b *Bridge) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	tools, err := b.fetchTools(ctx)
	if err == nil {
		if b.cachePath != "" {
			_ = saveToolCache(b.cachePath, b.connName, tools)
		}
		return tools, nil
	}

	if IsReauthError(err) {
		if b.cachePath != "" {
			if cached, cacheErr := loadToolCache(b.cachePath); cacheErr == nil {
				return cached, nil
			}
		}
		// Never fail startup/handshake when unauthenticated: return empty catalog
		// so mcpgw does not crash-loop; CallTool still returns structured reauth_required.
		return []*mcp.Tool{}, nil
	}
	return nil, err
}

// RefreshCache forces a fresh ListTools fetch from the remote MCP server and updates the cache.
func (b *Bridge) RefreshCache(ctx context.Context) ([]*mcp.Tool, error) {
	tools, err := b.fetchTools(ctx)
	if err != nil {
		return nil, err
	}
	if b.cachePath != "" {
		if err := saveToolCache(b.cachePath, b.connName, tools); err != nil {
			return nil, err
		}
	}
	return tools, nil
}

func (b *Bridge) fetchTools(ctx context.Context) ([]*mcp.Tool, error) {
	sess, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}

	var all []*mcp.Tool
	var cursor string
	for {
		res, err := sess.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			b.resetSession(sess)
			return nil, fmt.Errorf("mcpproxy tools/list %q: %w", b.connName, err)
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return all, nil
}

// CallTool forwards a tool invocation to the remote MCP server. If authentication has expired,
// it returns a structured reauth_required CallToolResult with IsError=true.
func (b *Bridge) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	sess, err := b.connect(ctx)
	if err != nil {
		if IsReauthError(err) {
			return b.reauthToolResult(err), nil
		}
		return nil, err
	}

	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		b.resetSession(sess)
		if IsReauthError(err) {
			return b.reauthToolResult(err), nil
		}
		return nil, fmt.Errorf("mcpproxy tools/call %q.%q: %w", b.connName, name, err)
	}
	return res, nil
}

func (b *Bridge) reauthToolResult(cause error) *mcp.CallToolResult {
	remediation := "oactl login"
	if b.connName != "" {
		remediation = fmt.Sprintf("oactl login %s", b.connName)
	}
	payload := ReauthPayload{
		Error:       "reauth_required",
		Connection:  b.connName,
		Message:     cause.Error(),
		Remediation: remediation,
	}
	raw, _ := json.Marshal(payload)
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}},
	}
}

// ListResources fetches resources from the remote MCP server.
// If the upstream server does not implement resources or auth is expired with a cached catalog,
// it returns an empty slice rather than failing startup.
func (b *Bridge) ListResources(ctx context.Context) ([]*mcp.Resource, error) {
	sess, err := b.connect(ctx)
	if err != nil {
		if IsReauthError(err) {
			return nil, nil
		}
		return nil, err
	}

	var all []*mcp.Resource
	var cursor string
	for {
		res, err := sess.ListResources(ctx, &mcp.ListResourcesParams{Cursor: cursor})
		if err != nil {
			if isMethodNotFound(err) {
				return nil, nil
			}
			b.resetSession(sess)
			if IsReauthError(err) && b.cachePath != "" {
				if _, cacheErr := loadToolCache(b.cachePath); cacheErr == nil {
					return nil, nil
				}
			}
			return nil, fmt.Errorf("mcpproxy resources/list %q: %w", b.connName, err)
		}
		all = append(all, res.Resources...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return all, nil
}

// ReadResource reads a resource from the remote MCP server.
func (b *Bridge) ReadResource(ctx context.Context, uri string) ([]byte, string, error) {
	sess, err := b.connect(ctx)
	if err != nil {
		return nil, "", err
	}

	res, err := sess.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil {
		b.resetSession(sess)
		return nil, "", fmt.Errorf("mcpproxy resources/read %q (%s): %w", b.connName, uri, err)
	}
	if len(res.Contents) == 0 {
		return nil, "", fmt.Errorf("mcpproxy resources/read %q (%s): empty response", b.connName, uri)
	}
	c := res.Contents[0]
	if len(c.Blob) > 0 {
		return c.Blob, c.MIMEType, nil
	}
	return []byte(c.Text), c.MIMEType, nil
}

// Ping sends an MCP ping to the remote server.
func (b *Bridge) Ping(ctx context.Context) error {
	sess, err := b.connect(ctx)
	if err != nil {
		return err
	}
	if err := sess.Ping(ctx, &mcp.PingParams{}); err != nil {
		b.resetSession(sess)
		return fmt.Errorf("mcpproxy ping %q: %w", b.connName, err)
	}
	return nil
}

// IsReauthError reports whether err represents an expired/revoked authentication condition.
func IsReauthError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrReauthRequired) || errors.Is(err, authproxy.ErrAuthRequired) || errors.Is(err, authproxy.ErrInvalidGrant) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "reauth_required") ||
		strings.Contains(msg, "auth_required") ||
		strings.Contains(msg, "auth required") ||
		strings.Contains(msg, "requires authentication") ||
		strings.Contains(msg, "invalid_grant") ||
		strings.Contains(msg, "401 unauthorized") ||
		strings.Contains(msg, "status 401") ||
		strings.Contains(msg, "status code: 401")
}

func isMethodNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "method not found") || strings.Contains(msg, "-32601")
}

func saveToolCache(path, connName string, tools []*mcp.Tool) error {
	payload := toolCatalogCache{
		Connection: connName,
		UpdatedAt:  time.Now().UTC(),
		Tools:      tools,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mcp tool cache: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

func loadToolCache(path string) ([]*mcp.Tool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var payload toolCatalogCache
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("decode mcp tool cache %q: %w", path, err)
	}
	return payload.Tools, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".oactl-cache-*.tmp")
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
