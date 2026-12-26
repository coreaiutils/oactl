package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/coreaiutils/oactl/internal/bridge/graphql"
	"github.com/coreaiutils/oactl/internal/bridge/mcpproxy"
	"github.com/coreaiutils/oactl/internal/bridge/openapi"
	"github.com/coreaiutils/oactl/internal/config"
)

// AddCmd adds or updates a connection entry in connections.yaml.
type AddCmd struct {
	Name string `arg:"" help:"Connection identifier (matches ^[A-Za-z_][A-Za-z0-9_]*$)."`

	Kind      string `required:"" enum:"mcp,openapi,graphql" help:"Connection kind: mcp, openapi, or graphql."`
	URL       string `required:"" help:"Upstream service base URL."`
	Transport string `enum:",http,sse" default:"" help:"MCP transport (http or sse; only for kind=mcp)."`

	// OpenAPI options.
	Spec           string   `help:"OpenAPI 3.0/3.1 spec path or HTTPS URL (kind=openapi)."`
	IncludeTags    []string `help:"Comma-separated OpenAPI tags to include."`
	ExcludeTags    []string `help:"Comma-separated OpenAPI tags to exclude."`
	IncludePaths   []string `help:"Comma-separated OpenAPI path prefixes/globs to include."`
	ExcludePaths   []string `help:"Comma-separated OpenAPI path prefixes/globs to exclude."`
	IncludeMethods []string `help:"Comma-separated HTTP methods to include."`
	DenyOps        []string `help:"Comma-separated operationIds or tool names to deny."`
	ReadOnlyOps    []string `help:"Comma-separated operationIds or tool names forced read-only."`
	MaxTools       int      `help:"Maximum compiled OpenAPI tools (default 100)."`

	// GraphQL options.
	SDL              string `help:"Local GraphQL SDL file path (kind=graphql)."`
	OperationsDir    string `help:"Directory of curated .graphql operation files (kind=graphql)."`
	AllowRawMutation bool   `help:"Expose raw GraphQL mutate tool (opt-in, default false)."`

	// Non-secret auth options.
	AuthType          string   `name:"auth" enum:"none,oauth2,bearer,api_key,basic" default:"none" help:"Authentication type: none, oauth2, bearer, api_key, or basic."`
	Flow              string   `enum:",auto,pkce,device,client-credentials,api-key" default:"" help:"Preferred login flow."`
	Issuer            string   `help:"OAuth 2.1 issuer URL override."`
	ClientID          string   `help:"Pre-registered OAuth client_id."`
	ClientMetadataURL string   `help:"OAuth Client ID Metadata Document (CIMD) URL."`
	Scopes            []string `name:"scope" help:"OAuth scopes (space- or comma-separated, repeatable)."`
	Resource          string   `help:"RFC 8707 resource indicator URL."`
	APIKeyIn          string   `enum:",header,query" default:"" help:"Where to send api_key credential (header or query)."`
	APIKeyName        string   `help:"Header or query parameter name for api_key auth."`
	BasicUsername     string   `help:"Non-secret username for HTTP Basic auth."`
	MaxResponseBytes  int64    `help:"Maximum upstream response body bytes (default 10 MiB)."`
}

func (c *AddCmd) Run(app *AppContext) error {
	if !config.IsValidIdentifier(c.Name) {
		return usageErr(fmt.Errorf("invalid connection name %q: must match %s", c.Name, config.ValidIdentifier.String()))
	}

	cfg, err := config.LoadOrEmpty(app.Paths.ConnectionsFile())
	if err != nil {
		return usageErr(err)
	}

	conn := &config.Connection{
		Kind:             c.Kind,
		URL:              strings.TrimSpace(c.URL),
		Transport:        strings.TrimSpace(c.Transport),
		Spec:             strings.TrimSpace(c.Spec),
		IncludeTags:      splitCSVFlags(c.IncludeTags),
		ExcludeTags:      splitCSVFlags(c.ExcludeTags),
		IncludePaths:     splitCSVFlags(c.IncludePaths),
		ExcludePaths:     splitCSVFlags(c.ExcludePaths),
		IncludeMethods:   splitCSVFlags(c.IncludeMethods),
		DenyOps:          splitCSVFlags(c.DenyOps),
		ReadOnlyOps:      splitCSVFlags(c.ReadOnlyOps),
		MaxTools:         c.MaxTools,
		SDL:              strings.TrimSpace(c.SDL),
		OperationsDir:    strings.TrimSpace(c.OperationsDir),
		AllowRawMutation: c.AllowRawMutation,
		MaxResponseBytes: c.MaxResponseBytes,
	}

	if c.AuthType != config.AuthNone || c.Issuer != "" || c.ClientID != "" || c.ClientMetadataURL != "" || len(c.Scopes) > 0 || c.Flow != "" || c.Resource != "" || c.APIKeyIn != "" || c.APIKeyName != "" || c.BasicUsername != "" {
		authType := c.AuthType
		if authType == config.AuthNone {
			switch {
			case c.Issuer != "" || c.ClientID != "" || c.ClientMetadataURL != "" || len(c.Scopes) > 0 || c.Resource != "":
				authType = config.AuthOAuth2
			case c.APIKeyIn != "" || c.APIKeyName != "" || strings.TrimSpace(c.Flow) == config.FlowAPIKey:
				authType = config.AuthAPIKey
			case c.BasicUsername != "":
				authType = config.AuthBasic
			case strings.TrimSpace(c.Flow) != "":
				authType = config.AuthOAuth2
			}
		}
		conn.Auth = &config.AuthConfig{
			Type:              authType,
			Flow:              strings.TrimSpace(c.Flow),
			Issuer:            strings.TrimSpace(c.Issuer),
			ClientID:          strings.TrimSpace(c.ClientID),
			ClientMetadataURL: strings.TrimSpace(c.ClientMetadataURL),
			Scopes:            splitScopes(c.Scopes),
			Resource:          strings.TrimSpace(c.Resource),
			APIKeyIn:          strings.TrimSpace(c.APIKeyIn),
			APIKeyName:        strings.TrimSpace(c.APIKeyName),
			BasicUsername:     strings.TrimSpace(c.BasicUsername),
		}
	}

	if cfg.Connections == nil {
		cfg.Connections = make(map[string]*config.Connection)
	}
	cfg.Connections[c.Name] = conn

	if err := config.Save(app.Paths.ConnectionsFile(), cfg); err != nil {
		return usageErr(err)
	}

	fmt.Fprintf(app.Stdout, "saved connection %q (%s -> %s)\n", c.Name, conn.Kind, conn.URL)
	return nil
}

// RemoveCmd removes a connection from connections.yaml and optionally revokes/purges credentials.
type RemoveCmd struct {
	Name   string `arg:"" help:"Connection identifier to remove."`
	Revoke bool   `help:"Revoke tokens in opq (and at the AS via RFC 7009 if configured) before removing."`
	Purge  bool   `help:"Delete all opq secrets, metadata, lock, and cached catalog files for this connection."`
}

func (c *RemoveCmd) Run(app *AppContext) error {
	if !config.IsValidIdentifier(c.Name) {
		return usageErr(fmt.Errorf("invalid connection name %q: must match %s", c.Name, config.ValidIdentifier.String()))
	}

	cfg, err := config.Load(app.Paths.ConnectionsFile())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return usageErr(fmt.Errorf("connection %q not found", c.Name))
		}
		return usageErr(err)
	}
	if _, ok := cfg.Connections[c.Name]; !ok {
		return usageErr(fmt.Errorf("connection %q not found", c.Name))
	}

	if c.Revoke || c.Purge {
		if err := revokeAndClearCredentials(app, c.Name, c.Purge); err != nil {
			app.Logger.Warn("credential cleanup had errors", "conn", c.Name, "err", err)
		}
	}

	if c.Purge {
		for _, p := range []string{
			app.Paths.LockPath(c.Name),
			openapi.CachePath(app.Paths.CatalogDir(), c.Name),
			openapi.SpecCachePath(app.Paths.CatalogDir(), c.Name),
			graphql.CachePath(app.Paths.CatalogDir(), c.Name),
			mcpproxy.CachePath(app.Paths.CatalogDir(), c.Name),
		} {
			_ = os.Remove(p)
		}
	}

	delete(cfg.Connections, c.Name)
	if err := config.Save(app.Paths.ConnectionsFile(), cfg); err != nil {
		return err
	}

	fmt.Fprintf(app.Stdout, "removed connection %q\n", c.Name)
	return nil
}
