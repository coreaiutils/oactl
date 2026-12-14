package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Bridge is the common protocol-adapter interface implemented by Remote MCP,
// OpenAPI 3.x, and GraphQL bridges.
type Bridge interface {
	ListTools(ctx context.Context) ([]*mcp.Tool, error)
	CallTool(ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, error)
	ListResources(ctx context.Context) ([]*mcp.Resource, error)
	ReadResource(ctx context.Context, uri string) ([]byte, string, error)
}

// NewMCPServer constructs a go-sdk *mcp.Server backed by b.
// When readOnly is true, only tools explicitly annotated with ReadOnlyHint == true are exposed.
func NewMCPServer(ctx context.Context, connName string, b Bridge, readOnly bool) (*mcp.Server, error) {
	if b == nil {
		return nil, errors.New("bridge is nil")
	}
	serverName := "oactl"
	if strings.TrimSpace(connName) != "" {
		serverName = "oactl-" + connName
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: "1.0.0",
	}, nil)

	tools, err := b.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tools for %q: %w", connName, err)
	}
	for _, t := range tools {
		if t == nil {
			continue
		}
		if readOnly && (t.Annotations == nil || !t.Annotations.ReadOnlyHint) {
			continue
		}
		toolCopy := *t
		if toolCopy.InputSchema == nil {
			toolCopy.InputSchema = map[string]any{"type": "object"}
		}
		toolName := toolCopy.Name
		srv.AddTool(&toolCopy, func(callCtx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args, err := decodeArguments(req)
			if err != nil {
				return &mcp.CallToolResult{
					IsError: true,
					Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
				}, nil
			}
			return b.CallTool(callCtx, toolName, args)
		})
	}

	resources, err := b.ListResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("list resources for %q: %w", connName, err)
	}
	for _, r := range resources {
		if r == nil {
			continue
		}
		resCopy := *r
		srv.AddResource(&resCopy, func(readCtx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			uri := resCopy.URI
			if req != nil && req.Params != nil && req.Params.URI != "" {
				uri = req.Params.URI
			}
			data, mimeType, err := b.ReadResource(readCtx, uri)
			if err != nil {
				return nil, err
			}
			rc := &mcp.ResourceContents{
				URI:      uri,
				MIMEType: mimeType,
			}
			if isTextPayload(mimeType, data) {
				rc.Text = string(data)
			} else {
				rc.Blob = data
			}
			return &mcp.ReadResourceResult{
				Contents: []*mcp.ResourceContents{rc},
			}, nil
		})
	}

	return srv, nil
}

// ServeMCP exposes b as an MCP server over the selected transport:
//   - "stdio" (or ""): serves over stdin/stdout (mcpgw default)
//   - "http" or "http:<addr>": serves Streamable HTTP on <addr> (defaults to 127.0.0.1:8080)
func ServeMCP(ctx context.Context, connName string, b Bridge, transport string, readOnly bool) error {
	srv, err := NewMCPServer(ctx, connName, b, readOnly)
	if err != nil {
		return err
	}

	t := strings.TrimSpace(transport)
	switch {
	case t == "", t == "stdio":
		return srv.Run(ctx, &mcp.StdioTransport{})
	case t == "http", strings.HasPrefix(t, "http:"):
		addr := "127.0.0.1:8080"
		if rest, ok := strings.CutPrefix(t, "http:"); ok && strings.TrimSpace(rest) != "" {
			addr = strings.TrimSpace(rest)
		}
		return serveStreamableHTTP(ctx, srv, addr)
	default:
		return fmt.Errorf("unsupported mcp transport %q (want stdio or http)", transport)
	}
}

func serveStreamableHTTP(ctx context.Context, srv *mcp.Server, addr string) error {
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, nil)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		<-errCh
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func decodeArguments(req *mcp.CallToolRequest) (map[string]any, error) {
	if req == nil || req.Params == nil || len(bytes.TrimSpace(req.Params.Arguments)) == 0 {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return nil, fmt.Errorf("invalid tool arguments: %w", err)
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func isTextPayload(mimeType string, data []byte) bool {
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = strings.TrimSpace(mt[:idx])
	}
	switch {
	case strings.HasPrefix(mt, "text/"),
		mt == "application/json",
		mt == "application/yaml",
		mt == "application/x-yaml",
		mt == "application/xml",
		mt == "application/graphql",
		strings.HasSuffix(mt, "+json"),
		strings.HasSuffix(mt, "+xml"):
		return true
	case mt == "":
		return utf8.Valid(data) && !bytes.ContainsRune(data, 0)
	default:
		return false
	}
}
