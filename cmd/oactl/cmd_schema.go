package main

import (
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/coreaiutils/oactl/internal/bridge/graphql"
	"github.com/coreaiutils/oactl/internal/bridge/mcpproxy"
	"github.com/coreaiutils/oactl/internal/bridge/openapi"
	"github.com/coreaiutils/oactl/internal/config"
)

// SchemaCmd groups schema compilation and tool inspection subcommands.
type SchemaCmd struct {
	Refresh SchemaRefreshCmd `cmd:"" help:"Fetch and compile/cache schema for a connection."`
	Tools   SchemaToolsCmd   `cmd:"" help:"List compiled/cached MCP tools for a connection."`
}

// SchemaRefreshCmd compiles OpenAPI IR, refreshes GraphQL SDL, or caches Remote MCP tools.
type SchemaRefreshCmd struct {
	Name string `arg:"" help:"Connection identifier."`
	JSON bool   `help:"Emit machine-readable JSON output."`
}

func (c *SchemaRefreshCmd) Run(app *AppContext) error {
	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	httpClient, closeClient, err := buildConnectionHTTPClient(app, c.Name, conn)
	if err != nil {
		return err
	}
	defer closeClient()

	switch conn.Kind {
	case config.KindOpenAPI:
		ir, err := openapi.Compile(app.Ctx, openapi.CompileOptions{
			ConnName:   c.Name,
			Conn:       conn,
			HTTPClient: httpClient,
			CatalogDir: app.Paths.CatalogDir(),
		})
		if err != nil {
			return err
		}
		if c.JSON {
			return writeJSON(app.Stdout, map[string]any{
				"connection": c.Name,
				"kind":       conn.Kind,
				"tool_count": len(ir.Tools),
				"cache_path": openapi.CachePath(app.Paths.CatalogDir(), c.Name),
			})
		}
		fmt.Fprintf(app.Stdout, "compiled OpenAPI schema for %q: %d tools -> %s\n",
			c.Name, len(ir.Tools), openapi.CachePath(app.Paths.CatalogDir(), c.Name))
		return nil

	case config.KindGraphQL:
		loaded, err := graphql.RefreshSchema(app.Ctx, graphql.LoadOptions{
			ConnName:         c.Name,
			URL:              conn.URL,
			SDLPath:          conn.SDL,
			HTTPClient:       httpClient,
			CatalogDir:       app.Paths.CatalogDir(),
			ForceRefresh:     true,
			MaxResponseBytes: conn.EffectiveMaxResponseBytes(),
		})
		if err != nil {
			return err
		}
		if c.JSON {
			return writeJSON(app.Stdout, map[string]any{
				"connection": c.Name,
				"kind":       conn.Kind,
				"sdl_bytes":  len(loaded.SDL),
				"cache_path": graphql.CachePath(app.Paths.CatalogDir(), c.Name),
			})
		}
		fmt.Fprintf(app.Stdout, "refreshed GraphQL schema for %q (%d bytes) -> %s\n",
			c.Name, len(loaded.SDL), graphql.CachePath(app.Paths.CatalogDir(), c.Name))
		return nil

	case config.KindMCP:
		b, err := mcpproxy.New(mcpproxy.Options{
			ConnName:   c.Name,
			URL:        conn.URL,
			Transport:  conn.Transport,
			HTTPClient: httpClient,
			CachePath:  mcpproxy.CachePath(app.Paths.CatalogDir(), c.Name),
		})
		if err != nil {
			return err
		}
		defer func() { _ = b.Close() }()

		tools, err := b.RefreshCache(app.Ctx)
		if err != nil {
			return err
		}
		if c.JSON {
			return writeJSON(app.Stdout, map[string]any{
				"connection": c.Name,
				"kind":       conn.Kind,
				"tool_count": len(tools),
				"cache_path": mcpproxy.CachePath(app.Paths.CatalogDir(), c.Name),
			})
		}
		fmt.Fprintf(app.Stdout, "refreshed MCP tool catalog for %q: %d tools -> %s\n",
			c.Name, len(tools), mcpproxy.CachePath(app.Paths.CatalogDir(), c.Name))
		return nil

	default:
		return usageErr(fmt.Errorf("unsupported connection kind %q", conn.Kind))
	}
}

// SchemaToolsCmd lists the MCP tools exposed by a connection.
type SchemaToolsCmd struct {
	Name string `arg:"" help:"Connection identifier."`
	JSON bool   `help:"Emit machine-readable JSON output."`
}

func (c *SchemaToolsCmd) Run(app *AppContext) error {
	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	b, closeBridge, err := buildBridge(app, c.Name, conn)
	if err != nil {
		return err
	}
	defer closeBridge()

	tools, err := b.ListTools(app.Ctx)
	if err != nil {
		return err
	}

	if c.JSON {
		if tools == nil {
			tools = []*mcp.Tool{}
		}
		return writeJSON(app.Stdout, tools)
	}

	if len(tools) == 0 {
		fmt.Fprintf(app.Stdout, "no tools for %q\n", c.Name)
		return nil
	}

	for _, t := range tools {
		mode := "mutating"
		if t.Annotations != nil && t.Annotations.ReadOnlyHint {
			mode = "read-only"
		} else if t.Annotations != nil && t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
			mode = "destructive"
		}
		fmt.Fprintf(app.Stdout, "%-32s [%s] %s\n", t.Name, mode, t.Description)
	}
	return nil
}
