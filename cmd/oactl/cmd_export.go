package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/mcpgw"
)

// ExportCmd groups export subcommands.
type ExportCmd struct {
	MCPGW ExportMCPGWCmd `cmd:"mcpgw" help:"Export connections as mcpgw v5.0 stdio upstream_servers YAML."`
}

// ExportMCPGWCmd renders or merges mcpgw v5.0 YAML for configured connections.
type ExportMCPGWCmd struct {
	Names          []string `arg:"" optional:"" help:"Connection identifiers to export (defaults to all configured connections)."`
	Stdout         bool     `default:"true" negatable:"" help:"Print rendered YAML to stdout (default true unless --write is set)."`
	Write          bool     `help:"Merge directly into gateway_manifest.yaml preserving comments and manual overrides."`
	Manifest       string   `default:"~/.mcp_gateway/gateway_manifest.yaml" help:"Target mcpgw manifest path when --write is used."`
	Command        string   `default:"oactl" help:"Binary name/path emitted in each upstream_servers entry."`
	ReadOnly       bool     `help:"Append --read-only to each exported oactl serve invocation."`
	IdleTimeout    string   `default:"5m0s" help:"mcpgw idle_timeout duration."`
	StartupTimeout string   `default:"15s" help:"mcpgw startup_timeout duration."`
}

func (c *ExportMCPGWCmd) Run(app *AppContext) error {
	cfg, err := config.LoadOrEmpty(app.Paths.ConnectionsFile())
	if err != nil {
		return usageErr(err)
	}

	names := c.Names
	if len(names) == 0 {
		for k := range cfg.Connections {
			names = append(names, k)
		}
		sort.Strings(names)
	} else {
		for _, n := range names {
			if !config.IsValidIdentifier(n) {
				return usageErr(fmt.Errorf("invalid connection name %q: must match %s", n, config.ValidIdentifier.String()))
			}
			if _, ok := cfg.Connections[n]; !ok {
				return usageErr(fmt.Errorf("connection %q not found in %s", n, app.Paths.ConnectionsFile()))
			}
		}
	}

	if len(names) == 0 {
		return usageErr(fmt.Errorf("no connections to export (add one with `oactl add`)"))
	}

	opts := mcpgw.ExportOptions{
		Command:        c.Command,
		ReadOnly:       c.ReadOnly,
		IdleTimeout:    c.IdleTimeout,
		StartupTimeout: c.StartupTimeout,
	}

	if c.Write {
		manifestPath, err := expandHomePath(c.Manifest)
		if err != nil {
			return usageErr(err)
		}
		if err := mcpgw.WriteManifest(manifestPath, names, opts); err != nil {
			return err
		}
		if c.Stdout {
			fmt.Fprintf(app.Stdout, "updated %s with %d connection(s): %s\n", manifestPath, len(names), strings.Join(names, ", "))
		}
		return nil
	}

	if !c.Stdout {
		return nil
	}
	rendered, err := mcpgw.RenderYAML(names, opts)
	if err != nil {
		return err
	}
	_, err = app.Stdout.Write(rendered)
	return err
}

func expandHomePath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return mcpgw.DefaultManifestPath()
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, trimmed[2:]), nil
	}
	return filepath.Clean(trimmed), nil
}
