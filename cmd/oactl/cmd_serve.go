package main

import (
	"fmt"
	"strings"

	"github.com/coreaiutils/oactl/internal/bridge"
	"github.com/coreaiutils/oactl/internal/vault"
)

// ServeCmd exposes a single configured connection as an MCP server (stdio or http).
// By design there is NO --all flag so mcpgw preserves per-server policy, deny_tools, and cache isolation.
type ServeCmd struct {
	Name      string `arg:"" help:"Connection identifier to serve."`
	Transport string `default:"stdio" help:"MCP server transport: stdio, http, or http:<addr>."`
	ReadOnly  bool   `help:"Expose only tools annotated with ReadOnlyHint=true."`
}

func (c *ServeCmd) Run(app *AppContext) error {
	t := strings.TrimSpace(c.Transport)
	if t != "" && t != "stdio" && t != "http" && !strings.HasPrefix(t, "http:") {
		return usageErr(fmt.Errorf("unsupported transport %q (want stdio or http[:addr])", c.Transport))
	}

	// Clean orphaned UDS sockets from dead processes on startup.
	if removed, err := vault.CleanStaleSockets(app.Paths.RunDir()); err != nil {
		app.Logger.Warn("failed cleaning stale UDS sockets", "err", err)
	} else if len(removed) > 0 {
		app.Logger.Debug("cleaned stale UDS sockets", "count", len(removed))
	}

	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	b, closeBridge, err := buildBridge(app, c.Name, conn)
	if err != nil {
		return err
	}
	defer closeBridge()

	return bridge.ServeMCP(app.Ctx, c.Name, b, t, c.ReadOnly)
}
