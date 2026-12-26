package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// StatusCmd displays non-secret metadata and opq token status for one or all connections.
type StatusCmd struct {
	Name string `arg:"" optional:"" help:"Optional connection identifier (defaults to all connections)."`
	JSON bool   `help:"Emit machine-readable JSON output."`
}

type connectionStatus struct {
	Name              string            `json:"name"`
	Kind              string            `json:"kind"`
	URL               string            `json:"url"`
	AuthType          string            `json:"auth_type"`
	TokenStatus       string            `json:"token_status"`
	ExpiresAt         *time.Time        `json:"expires_at,omitempty"`
	HasRefreshToken   bool              `json:"has_refresh_token,omitempty"`
	GrantedScopes     []string          `json:"granted_scopes,omitempty"`
	Issuer            string            `json:"issuer,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	InvalidGrantUntil *time.Time        `json:"invalid_grant_until,omitempty"`
	Secrets           map[string]string `json:"secrets,omitempty"`
}

func (c *StatusCmd) Run(app *AppContext) error {
	cfg, err := config.LoadOrEmpty(app.Paths.ConnectionsFile())
	if err != nil {
		return usageErr(err)
	}

	var names []string
	if c.Name != "" {
		if !config.IsValidIdentifier(c.Name) {
			return usageErr(fmt.Errorf("invalid connection name %q: must match %s", c.Name, config.ValidIdentifier.String()))
		}
		if _, ok := cfg.Connections[c.Name]; !ok {
			return usageErr(fmt.Errorf("connection %q not found", c.Name))
		}
		names = []string{c.Name}
	} else {
		names = slices.Sorted(maps.Keys(cfg.Connections))
	}

	var preloaded map[string]vault.SecretInfo
	if len(names) > 1 {
		if list, listErr := app.Store.List(app.Ctx, "oactl."); listErr == nil {
			preloaded = indexSecrets(list)
		}
	}

	now := app.now()
	results := make([]connectionStatus, 0, len(names))
	for _, name := range names {
		conn := cfg.Connections[name]
		st := inspectConnectionStatus(app, name, conn, now, preloaded)
		results = append(results, st)
	}

	if c.JSON {
		if c.Name != "" && len(results) == 1 {
			return writeJSON(app.Stdout, results[0])
		}
		return writeJSON(app.Stdout, results)
	}

	if len(results) == 0 {
		fmt.Fprintln(app.Stdout, "no connections configured")
		return nil
	}

	for _, st := range results {
		exp := ""
		if st.ExpiresAt != nil {
			exp = " expires=" + st.ExpiresAt.UTC().Format(time.RFC3339)
		}
		scopes := ""
		if len(st.GrantedScopes) > 0 {
			scopes = " scopes=" + strings.Join(st.GrantedScopes, ",")
		}
		fmt.Fprintf(app.Stdout, "%-16s kind=%-8s auth=%-7s status=%s%s%s\n",
			st.Name, st.Kind, st.AuthType, st.TokenStatus, exp, scopes)
	}
	return nil
}

func indexSecrets(list []vault.SecretInfo) map[string]vault.SecretInfo {
	m := make(map[string]vault.SecretInfo, len(list))
	for _, item := range list {
		m[item.Name] = item
	}
	return m
}

func lookupSecretInfo(app *AppContext, key string, preloaded map[string]vault.SecretInfo) (*vault.SecretInfo, error) {
	if preloaded != nil {
		if info, ok := preloaded[key]; ok {
			copyInfo := info
			return &copyInfo, nil
		}
		return nil, vault.ErrSecretNotFound
	}
	return app.Store.Info(app.Ctx, key)
}

func inspectConnectionStatus(app *AppContext, name string, conn *config.Connection, now time.Time, preloaded map[string]vault.SecretInfo) connectionStatus {
	authType := conn.EffectiveAuthType()
	st := connectionStatus{
		Name:     name,
		Kind:     conn.Kind,
		URL:      conn.URL,
		AuthType: authType,
		Secrets:  make(map[string]string),
	}

	meta, err := vault.LoadMetaOrEmpty(app.Paths.MetaPath(name))
	if err == nil && meta != nil {
		st.Issuer = meta.Issuer
		st.GrantedScopes = meta.GrantedScopes
		st.Generation = meta.Generation
		if meta.InInvalidGrantCooldown(now) {
			st.InvalidGrantUntil = meta.InvalidGrantUntil
		}
	}

	if authType == config.AuthNone {
		st.TokenStatus = "none"
		return st
	}

	primaryKey := vault.AccessTokenKey(name)
	if authType != config.AuthOAuth2 {
		primaryKey = vault.StaticSecretKey(name)
	}

	info, err := lookupSecretInfo(app, primaryKey, preloaded)
	switch {
	case err == nil && info != nil:
		st.Secrets[primaryKey] = info.NormalizedStatus()
		st.ExpiresAt = info.ExpiresAt
		switch {
		case info.IsRevoked():
			st.TokenStatus = "revoked"
		case info.IsExpired(now):
			st.TokenStatus = "expired"
		case info.IsActive(now):
			st.TokenStatus = "active"
		default:
			st.TokenStatus = info.NormalizedStatus()
		}
	case errors.Is(err, vault.ErrSecretNotFound):
		st.TokenStatus = "missing"
	default:
		st.TokenStatus = "error"
		app.Logger.Debug("opq info failed", "key", primaryKey, "err", err)
	}

	if authType == config.AuthOAuth2 {
		if rInfo, rErr := lookupSecretInfo(app, vault.RefreshTokenKey(name), preloaded); rErr == nil && rInfo != nil {
			st.Secrets[vault.RefreshTokenKey(name)] = rInfo.NormalizedStatus()
			st.HasRefreshToken = rInfo.IsActive(now)
		}
		if cInfo, cErr := lookupSecretInfo(app, vault.ClientSecretKey(name), preloaded); cErr == nil && cInfo != nil {
			st.Secrets[vault.ClientSecretKey(name)] = cInfo.NormalizedStatus()
		}
		if st.InvalidGrantUntil != nil {
			st.TokenStatus = "invalid_grant_cooldown"
		}
	}

	if len(st.Secrets) == 0 {
		st.Secrets = nil
	}
	return st
}

// helper used by doctor to check if a file exists without failing on ENOENT.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
