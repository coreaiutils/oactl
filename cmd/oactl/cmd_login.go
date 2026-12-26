package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/oauth"
	"github.com/coreaiutils/oactl/internal/vault"
)

// LoginCmd authenticates a connection via OAuth 2.1 or stores a static credential in opq.
type LoginCmd struct {
	Name           string   `arg:"" help:"Connection identifier."`
	Flow           string   `enum:"auto,pkce,device,client-credentials,api-key" default:"auto" help:"Login flow: auto, pkce, device, client-credentials, or api-key."`
	Scope          []string `name:"scope" help:"Override or add OAuth scopes (repeatable or space/comma-separated)."`
	NoBrowser      bool     `help:"Do not automatically open a browser; print the authorization URL instead."`
	ManualCallback bool     `help:"Prompt for pasting the full redirect URL instead of starting a loopback listener."`
}

func (c *LoginCmd) Run(app *AppContext) error {
	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	authType := conn.EffectiveAuthType()
	flow := c.Flow
	if flow == config.FlowAuto && conn.Auth != nil && conn.Auth.Flow != "" {
		flow = conn.Auth.Flow
	}

	// Static credential flow (api-key, bearer, basic).
	if flow == config.FlowAPIKey || authType == config.AuthBearer || authType == config.AuthAPIKey || authType == config.AuthBasic {
		return c.loginStaticSecret(app, conn)
	}

	if authType == config.AuthNone {
		return usageErr(fmt.Errorf("connection %q has auth.type=none; update connection auth before logging in", c.Name))
	}

	var clientSecret string
	if flow == config.FlowClientCredentials {
		fmt.Fprintf(app.Stderr, "Enter OAuth client_secret for %q: ", c.Name)
		secretBytes, readErr := readSecretLine(app.Stdin)
		if readErr != nil {
			return fmt.Errorf("read client_secret: %w", readErr)
		}
		clientSecret = string(secretBytes)
		clear(secretBytes)
	}

	res, err := oauth.Login(app.Ctx, oauth.LoginOptions{
		ConnName:       c.Name,
		Conn:           conn,
		Paths:          app.Paths,
		Store:          app.Store,
		Flow:           flow,
		Scopes:         splitScopes(c.Scope),
		ClientSecret:   clientSecret,
		NoBrowser:      c.NoBrowser,
		ManualCallback: c.ManualCallback,
		In:             app.Stdin,
		Out:            app.Stderr,
		HTTPClient:     app.HTTPClient,
		Now:            app.now,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(app.Stdout, "logged in to %q via %s (expires %s)\n",
		c.Name, res.Flow, res.AccessTokenExpiry.UTC().Format(time.RFC3339))
	return nil
}

func (c *LoginCmd) loginStaticSecret(app *AppContext, _ *config.Connection) error {
	fmt.Fprintf(app.Stderr, "Enter secret for %q (stored in opq as %s): ", c.Name, vault.StaticSecretKey(c.Name))
	secretBytes, err := readSecretLine(app.Stdin)
	if err != nil {
		return fmt.Errorf("read secret: %w", err)
	}
	defer clear(secretBytes)

	if len(secretBytes) == 0 {
		return usageErr(errors.New("secret value is empty"))
	}

	if err := app.Store.Set(app.Ctx, vault.StaticSecretKey(c.Name), secretBytes, 0); err != nil {
		return err
	}

	meta, err := vault.LoadMetaOrEmpty(app.Paths.MetaPath(c.Name))
	if err != nil {
		return fmt.Errorf("load meta for %q: %w", c.Name, err)
	}
	meta.Generation++
	meta.UpdatedAt = app.now().UTC()
	meta.InvalidGrantUntil = nil
	if err := vault.SaveMeta(app.Paths.MetaPath(c.Name), meta); err != nil {
		return err
	}

	fmt.Fprintf(app.Stdout, "stored static credential for %q in opq (%s)\n", c.Name, vault.StaticSecretKey(c.Name))
	return nil
}

// LogoutCmd revokes remote tokens (RFC 7009 best-effort), revokes/deletes opq secrets, and clears local metadata.
type LogoutCmd struct {
	Name  string `arg:"" help:"Connection identifier."`
	Purge bool   `help:"Delete secrets from opq instead of leaving revoked tombstones."`
}

func (c *LogoutCmd) Run(app *AppContext) error {
	if !config.IsValidIdentifier(c.Name) {
		return usageErr(fmt.Errorf("invalid connection name %q: must match %s", c.Name, config.ValidIdentifier.String()))
	}

	if err := revokeAndClearCredentials(app, c.Name, c.Purge); err != nil {
		return err
	}

	action := "revoked"
	if c.Purge {
		action = "purged"
	}
	fmt.Fprintf(app.Stdout, "logged out of %q (%s)\n", c.Name, action)
	return nil
}

func revokeAndClearCredentials(app *AppContext, connName string, purge bool) error {
	metaPath := app.Paths.MetaPath(connName)
	meta, _ := vault.LoadMetaOrEmpty(metaPath)

	// Best-effort RFC 7009 remote revocation via opq exec so tokens never enter supervisor RAM.
	if meta != nil && strings.TrimSpace(meta.RevocationEndpoint) != "" {
		bestEffortRemoteRevoke(app, connName, meta)
	}

	var errs []error
	for _, key := range vault.AllKeys(connName) {
		var err error
		if purge {
			err = app.Store.Delete(app.Ctx, key)
		} else {
			err = app.Store.Revoke(app.Ctx, key)
		}
		if err != nil && !errors.Is(err, vault.ErrSecretNotFound) {
			errs = append(errs, err)
		}
	}

	if err := vault.DeleteMeta(metaPath); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func bestEffortRemoteRevoke(app *AppContext, connName string, meta *vault.ConnMeta) {
	// If we have an active refresh_token or access_token, attempt RFC 7009 revocation
	// only if the secret exists in opq. We never read plaintext into the supervisor;
	// if opq info fails or secret is absent, skip quietly.
	ctx, cancel := context.WithTimeout(app.Ctx, oauth.DefaultRevokeTimeout)
	defer cancel()

	// Check client_secret once instead of on every token revocation iteration.
	var clientSecretKey string
	if csInfo, csErr := app.Store.Info(ctx, vault.ClientSecretKey(connName)); csErr == nil && csInfo != nil && csInfo.IsActive(app.now()) {
		clientSecretKey = vault.ClientSecretKey(connName)
	}

	// Check which tokens exist before attempting best-effort revocation.
	for _, item := range []struct {
		key  string
		hint string
	}{
		{vault.RefreshTokenKey(connName), "refresh_token"},
		{vault.AccessTokenKey(connName), "access_token"},
	} {
		info, err := app.Store.Info(ctx, item.key)
		if err != nil || info == nil || !info.IsActive(app.now()) {
			continue
		}
		if app.SelfBinary == "" {
			continue
		}
		// Run RFC 7009 revocation inside a short-lived opq exec child so the supervisor never touches plaintext.
		envMap := map[string]string{
			"OACTL_REVOKE_TOKEN": item.key,
		}
		if clientSecretKey != "" {
			envMap[oauth.EnvClientSecret] = clientSecretKey
		}
		cmd := app.Store.ExecCmd(ctx, envMap, app.SelfBinary, "_internal-refresh", "--revoke-only", "--token-hint", item.hint, connName)
		if out, err := cmd.CombinedOutput(); err != nil {
			app.Logger.Debug("best-effort RFC 7009 revocation failed", "conn", connName, "hint", item.hint, "err", err, "out", strings.TrimSpace(string(out)))
		}
	}
}

// RefreshCmd refreshes OAuth 2.1 tokens for a connection via flock + opq exec _internal-refresh.
type RefreshCmd struct {
	Name  string `arg:"" help:"Connection identifier."`
	Force bool   `help:"Force token refresh even if the current access token is still valid or cooldown is active."`
}

func (c *RefreshCmd) Run(app *AppContext) error {
	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}
	if conn.EffectiveAuthType() != config.AuthOAuth2 {
		return usageErr(fmt.Errorf("connection %q uses auth=%s; refresh only applies to oauth2 connections", c.Name, conn.EffectiveAuthType()))
	}

	if !c.Force {
		info, infoErr := app.Store.Info(app.Ctx, vault.AccessTokenKey(c.Name))
		if infoErr == nil && info != nil && info.IsActive(app.now()) && !info.ExpiresWithin(app.now(), 60*time.Second) {
			fmt.Fprintf(app.Stdout, "token for %q is still valid (use --force to refresh anyway)\n", c.Name)
			return nil
		}
	}

	gen, err := runLockedRefresh(app, c.Name, c.Force)
	if err != nil {
		return err
	}
	fmt.Fprintf(app.Stdout, "refreshed tokens for %q (generation %d)\n", c.Name, gen)
	return nil
}

// runLockedRefresh acquires the per-connection flock and executes `_internal-refresh` under `opq exec`.
// It never writes to app.Stdout so callers like `oactl exec` keep stdout clean for pipelines.
func runLockedRefresh(app *AppContext, connName string, force bool) (int64, error) {
	fl, err := vault.AcquireLock(app.Ctx, app.Paths.LockPath(connName))
	if err != nil {
		return 0, err
	}
	defer func() { _ = fl.Unlock() }()

	if app.SelfBinary == "" {
		return 0, errors.New("cannot resolve oactl executable path for _internal-refresh")
	}

	envMap := map[string]string{
		oauth.EnvRefreshToken: vault.RefreshTokenKey(connName),
	}
	if csInfo, csErr := app.Store.Info(app.Ctx, vault.ClientSecretKey(connName)); csErr == nil && csInfo != nil && csInfo.IsActive(app.now()) {
		envMap[oauth.EnvClientSecret] = vault.ClientSecretKey(connName)
	}

	refCtx, cancel := context.WithTimeout(app.Ctx, 20*time.Second)
	defer cancel()

	args := []string{"_internal-refresh"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, connName)

	cmd := app.Store.ExecCmd(refCtx, envMap, app.SelfBinary, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(strings.ToLower(msg), "invalid_grant") {
			return 0, authErr(fmt.Errorf("refresh failed for %q (invalid_grant): run `oactl login %s`", connName, connName))
		}
		if vault.IsNotFoundMessage(msg) {
			return 0, authErr(fmt.Errorf("no refresh token stored for %q: run `oactl login %s`", connName, connName))
		}
		return 0, fmt.Errorf("refresh %q failed: %w (%s)", connName, err, msg)
	}

	meta, err := vault.LoadMetaOrEmpty(app.Paths.MetaPath(connName))
	if err != nil || meta == nil {
		return 0, nil
	}
	return meta.Generation, nil
}

func readSecretLine(r io.Reader) ([]byte, error) {
	if r == nil {
		r = os.Stdin
	}
	br := bufio.NewReader(r)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return bytes.TrimSpace(line), nil
}
