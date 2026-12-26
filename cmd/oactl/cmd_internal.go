package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/awnumar/memguard"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/oauth"
	"github.com/coreaiutils/oactl/internal/vault"
)

// InternalAuthProxyCmd is the hidden `_auth-proxy` subcommand launched under `opq exec`.
type InternalAuthProxyCmd struct {
	Sock string `name:"sock" required:"" help:"Unix domain socket path (0600)."`
	Conn string `name:"conn" required:"" help:"Connection identifier."`
}

func (c *InternalAuthProxyCmd) Run(app *AppContext) error {
	// Rely on main.go's signal.NotifyContext for SIGINT/SIGTERM so graceful drain
	// and deferred memguard.Purge() execute instead of memguard.CatchInterrupt()'s signal.Reset().
	defer memguard.Purge()

	_, conn, err := loadConfigAndConn(app, c.Conn)
	if err != nil {
		return err
	}

	authType := conn.EffectiveAuthType()
	envVar := authproxy.EnvAccessToken
	if authType != config.AuthOAuth2 {
		envVar = authproxy.EnvStaticSecret
	}

	opts := authproxy.ProxyOptions{
		SocketPath:       c.Sock,
		TargetURL:        conn.URL,
		AuthType:         authType,
		MaxResponseBytes: conn.EffectiveMaxResponseBytes(),
		Stdin:            app.Stdin,
		EnvVar:           envVar,
	}
	if conn.Auth != nil {
		opts.APIKeyIn = conn.Auth.APIKeyIn
		opts.APIKeyName = conn.Auth.APIKeyName
		opts.BasicUsername = conn.Auth.BasicUsername
	}

	return authproxy.RunProxy(app.Ctx, opts)
}

// InternalRefreshCmd is the hidden `_internal-refresh` subcommand launched under `opq exec`.
type InternalRefreshCmd struct {
	Name       string `arg:"" help:"Connection identifier."`
	Force      bool   `help:"Bypass cooldown/generation checks."`
	RevokeOnly bool   `name:"revoke-only" hidden:"" help:"Run RFC 7009 token revocation using OACTL_REVOKE_TOKEN env var."`
	TokenHint  string `name:"token-hint" hidden:"" help:"RFC 7009 token_type_hint (access_token or refresh_token)."`
}

func (c *InternalRefreshCmd) Run(app *AppContext) error {
	defer memguard.Purge()

	if !config.IsValidIdentifier(c.Name) {
		return usageErr(fmt.Errorf("invalid connection name %q", c.Name))
	}

	if c.RevokeOnly {
		return c.runRevokeOnly(app)
	}

	_, err := oauth.Refresh(app.Ctx, oauth.RefreshOptions{
		ConnName:   c.Name,
		Paths:      app.Paths,
		Store:      app.Store,
		Force:      c.Force,
		HTTPClient: app.HTTPClient,
		Now:        app.now,
	})
	return err
}

func (c *InternalRefreshCmd) runRevokeOnly(app *AppContext) error {
	token := os.Getenv("OACTL_REVOKE_TOKEN")
	_ = os.Unsetenv("OACTL_REVOKE_TOKEN")
	clientSecret := os.Getenv(oauth.EnvClientSecret)
	_ = os.Unsetenv(oauth.EnvClientSecret)

	if strings.TrimSpace(token) == "" {
		return nil
	}
	// Hold secret in memguard LockedBuffer until request completes.
	tokenBuf := memguard.NewBufferFromBytes([]byte(token))
	defer tokenBuf.Destroy()

	meta, err := vault.LoadMeta(app.Paths.MetaPath(c.Name))
	if err != nil || strings.TrimSpace(meta.RevocationEndpoint) == "" {
		return nil
	}

	return oauth.RevokeToken(app.Ctx, oauth.RevokeOptions{
		Endpoint:      meta.RevocationEndpoint,
		Token:         tokenBuf.String(),
		TokenTypeHint: c.TokenHint,
		ClientID:      meta.ClientID,
		ClientSecret:  clientSecret,
		AuthMethod:    meta.TokenEndpointAuthMethod,
		HTTPClient:    app.HTTPClient,
	})
}
