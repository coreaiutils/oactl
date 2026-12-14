package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubBridge struct {
	tools     []*mcp.Tool
	resources []*mcp.Resource
	calls     map[string]map[string]any
	resData   map[string][]byte
	resMIME   map[string]string
}

func (s *stubBridge) ListTools(context.Context) ([]*mcp.Tool, error) {
	return s.tools, nil
}

func (s *stubBridge) CallTool(_ context.Context, name string, args map[string]any) (*mcp.CallToolResult, error) {
	if s.calls == nil {
		s.calls = make(map[string]map[string]any)
	}
	s.calls[name] = args
	b, _ := json.Marshal(args)
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: name + ":" + string(b)}},
	}, nil
}

func (s *stubBridge) ListResources(context.Context) ([]*mcp.Resource, error) {
	return s.resources, nil
}

func (s *stubBridge) ReadResource(_ context.Context, uri string) ([]byte, string, error) {
	data, ok := s.resData[uri]
	if !ok {
		return nil, "", errors.New("resource not found")
	}
	return data, s.resMIME[uri], nil
}

func TestNewMCPServerToolsAndResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	b := &stubBridge{
		tools: []*mcp.Tool{
			{
				Name:        "get_item",
				Description: "Read an item",
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id": map[string]any{"type": "string"},
					},
				},
			},
			{
				Name:        "delete_item",
				Description: "Delete an item",
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false},
			},
		},
		resources: []*mcp.Resource{
			{URI: "openapi://demo/spec", Name: "OpenAPI Spec", MIMEType: "application/json"},
			{URI: "openapi://demo/bin", Name: "Binary Blob", MIMEType: "application/octet-stream"},
		},
		resData: map[string][]byte{
			"openapi://demo/spec": []byte(`{"openapi":"3.1.0"}`),
			"openapi://demo/bin":  {0x00, 0x01, 0x02, 0xff},
		},
		resMIME: map[string]string{
			"openapi://demo/spec": "application/json",
			"openapi://demo/bin":  "application/octet-stream",
		},
	}

	srv, err := NewMCPServer(ctx, "demo", b, false)
	if err != nil {
		t.Fatalf("NewMCPServer() error: %v", err)
	}

	ct, st := mcp.NewInMemoryTransports()
	srvSession, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("srv.Connect() error: %v", err)
	}
	defer srvSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cliSession, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect() error: %v", err)
	}
	defer cliSession.Close()

	// tools/list returns both tools.
	listRes, err := cliSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}
	if len(listRes.Tools) != 2 {
		t.Fatalf("ListTools() = %d tools, want 2", len(listRes.Tools))
	}

	// tools/call forwards args cleanly.
	callRes, err := cliSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_item",
		Arguments: map[string]any{"id": "42"},
	})
	if err != nil {
		t.Fatalf("CallTool() error: %v", err)
	}
	if len(callRes.Content) != 1 {
		t.Fatalf("CallTool() content len = %d, want 1", len(callRes.Content))
	}
	tc, ok := callRes.Content[0].(*mcp.TextContent)
	if !ok || tc.Text != `get_item:{"id":"42"}` {
		t.Fatalf("CallTool() unexpected content: %#v", callRes.Content[0])
	}

	// resources/list + resources/read (text and binary).
	resList, err := cliSession.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources() error: %v", err)
	}
	if len(resList.Resources) != 2 {
		t.Fatalf("ListResources() = %d, want 2", len(resList.Resources))
	}

	textRead, err := cliSession.ReadResource(ctx, &mcp.ReadResourceParams{URI: "openapi://demo/spec"})
	if err != nil {
		t.Fatalf("ReadResource(spec) error: %v", err)
	}
	if len(textRead.Contents) != 1 || textRead.Contents[0].Text != `{"openapi":"3.1.0"}` {
		t.Fatalf("ReadResource(spec) = %+v", textRead.Contents)
	}

	binRead, err := cliSession.ReadResource(ctx, &mcp.ReadResourceParams{URI: "openapi://demo/bin"})
	if err != nil {
		t.Fatalf("ReadResource(bin) error: %v", err)
	}
	if len(binRead.Contents) != 1 || len(binRead.Contents[0].Blob) != 4 {
		t.Fatalf("ReadResource(bin) = %+v", binRead.Contents)
	}
}

func TestNewMCPServerReadOnlyFiltersMutatingTools(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	b := &stubBridge{
		tools: []*mcp.Tool{
			{Name: "read_op", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
			{Name: "write_op", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false}},
			{Name: "unannotated_op"},
		},
	}

	srv, err := NewMCPServer(ctx, "demo", b, true)
	if err != nil {
		t.Fatalf("NewMCPServer() error: %v", err)
	}

	ct, st := mcp.NewInMemoryTransports()
	srvSession, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("srv.Connect() error: %v", err)
	}
	defer srvSession.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cliSession, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect() error: %v", err)
	}
	defer cliSession.Close()

	listRes, err := cliSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error: %v", err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "read_op" {
		t.Fatalf("readOnly ListTools() = %+v, want only [read_op]", listRes.Tools)
	}
}
