package mcpproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/coreaiutils/oactl/internal/config"
)

func newMockRemoteMCPServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "remote-mock",
		Version: "1.0.0",
	}, nil)

	destructive := false
	srv.AddTool(&mcp.Tool{
		Name:        "get_status",
		Description: "Return service status",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"verbose": map[string]any{"type": "boolean"},
			},
		},
		Annotations: &mcp.ToolAnnotations{
			Title:           "Get Status",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: &destructive,
		},
	}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: `{"status":"ok"}`},
			},
		}, nil
	})

	srv.AddResource(&mcp.Resource{
		URI:      "mock://info/version",
		Name:     "version",
		MIMEType: "application/json",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: "application/json",
					Text:     `{"version":"2.0.0"}`,
				},
			},
		}, nil
	})

	return srv
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestStreamableHTTPBridgeAndReauthFallback(t *testing.T) {
	t.Parallel()

	remoteSrv := newMockRemoteMCPServer()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return remoteSrv
	}, nil)

	var expired atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expired.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	cachePath := CachePath(t.TempDir(), "linear")
	b, err := New(Options{
		ConnName:   "linear",
		URL:        ts.URL,
		Transport:  config.TransportHTTP,
		HTTPClient: ts.Client(),
		CachePath:  cachePath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Ping
	if err := b.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// 2. ListTools propagates ToolAnnotations and caches catalog.
	tools, err := b.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "get_status" {
		t.Fatalf("unexpected tools: %+v", tools)
	}
	if tools[0].Annotations == nil || !tools[0].Annotations.ReadOnlyHint || !tools[0].Annotations.IdempotentHint {
		t.Fatalf("expected ReadOnlyHint & IdempotentHint preserved, got %+v", tools[0].Annotations)
	}

	// 3. CallTool
	res, err := b.CallTool(ctx, "get_status", map[string]any{"verbose": true})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError || len(res.Content) != 1 {
		t.Fatalf("unexpected CallToolResult: %+v", res)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok || tc.Text != `{"status":"ok"}` {
		t.Fatalf("unexpected text content: %+v", res.Content[0])
	}

	// 4. ListResources & ReadResource
	resources, err := b.ListResources(ctx)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	if len(resources) != 1 || resources[0].URI != "mock://info/version" {
		t.Fatalf("unexpected resources: %+v", resources)
	}
	data, mime, err := b.ReadResource(ctx, "mock://info/version")
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if mime != "application/json" || string(data) != `{"version":"2.0.0"}` {
		t.Fatalf("unexpected resource data=(%q) mime=(%q)", string(data), mime)
	}

	// 5. Simulate expired auth: ListTools must serve from cache, CallTool must return structured reauth_required.
	_ = b.Close()
	expired.Store(true)

	// Also simulate an AuthTransport returning ErrReauthRequired directly.
	bExpired, err := New(Options{
		ConnName:  "linear",
		URL:       ts.URL,
		Transport: config.TransportHTTP,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("reauth_required: invalid_grant")
			}),
		},
		CachePath: cachePath,
	})
	if err != nil {
		t.Fatalf("New expired bridge: %v", err)
	}

	cachedTools, err := bExpired.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools should fall back to cache on reauth_required, got err: %v", err)
	}
	if len(cachedTools) != 1 || cachedTools[0].Name != "get_status" || cachedTools[0].Annotations == nil || !cachedTools[0].Annotations.ReadOnlyHint {
		t.Fatalf("unexpected cached tools: %+v", cachedTools)
	}

	// ListResources should not fail startup when cache exists and auth expired.
	if _, err := bExpired.ListResources(ctx); err != nil {
		t.Fatalf("ListResources should degrade gracefully on reauth_required with cache: %v", err)
	}

	callRes, err := bExpired.CallTool(ctx, "get_status", nil)
	if err != nil {
		t.Fatalf("CallTool should return structured IsError result, not transport error: %v", err)
	}
	if !callRes.IsError || len(callRes.Content) == 0 {
		t.Fatalf("expected IsError=true, got %+v", callRes)
	}
	errTC, ok := callRes.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var payload ReauthPayload
	if err := json.Unmarshal([]byte(errTC.Text), &payload); err != nil {
		t.Fatalf("unmarshal ReauthPayload: %v (raw: %s)", err, errTC.Text)
	}
	if payload.Error != "reauth_required" || payload.Connection != "linear" {
		t.Fatalf("unexpected reauth payload: %+v", payload)
	}
}

func TestSSEBridge(t *testing.T) {
	t.Parallel()

	remoteSrv := newMockRemoteMCPServer()
	sseHandler := mcp.NewSSEHandler(func(*http.Request) *mcp.Server {
		return remoteSrv
	}, nil)
	ts := httptest.NewServer(sseHandler)
	t.Cleanup(ts.Close)

	b, err := New(Options{
		ConnName:   "sse_mock",
		URL:        ts.URL,
		Transport:  config.TransportSSE,
		HTTPClient: ts.Client(),
		CachePath:  CachePath(t.TempDir(), "sse_mock"),
	})
	if err != nil {
		t.Fatalf("New SSE: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tools, err := b.ListTools(ctx)
	if err != nil {
		t.Fatalf("SSE ListTools: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "get_status" {
		t.Fatalf("unexpected SSE tools: %+v", tools)
	}
}
