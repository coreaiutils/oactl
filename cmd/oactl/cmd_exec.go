package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// ExecCmd ensures a fresh token and delegates execution to `opq exec --env <VAR>=oactl.<conn>.<key> -- <cmd> [args...]`.
type ExecCmd struct {
	Name string   `arg:"" help:"Connection identifier."`
	Env  string   `name:"env" default:"" help:"Environment variable name injected by opq exec (default OACTL_ACCESS_TOKEN or OACTL_STATIC_SECRET)."`
	Args []string `arg:"" passthrough:"" help:"Command and arguments to execute (preceded by --)."`
}

func (c *ExecCmd) Run(app *AppContext) error {
	cmdArgs := c.Args
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		return usageErr(errors.New("exec requires a command after -- (e.g. oactl exec <name> -- curl ...)"))
	}

	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	authType := conn.EffectiveAuthType()
	if authType == config.AuthNone {
		return usageErr(fmt.Errorf("connection %q has auth.type=none; no secret to inject", c.Name))
	}

	secretKey := vault.AccessTokenKey(c.Name)
	envVar := strings.TrimSpace(c.Env)
	if authType != config.AuthOAuth2 {
		secretKey = vault.StaticSecretKey(c.Name)
		if envVar == "" {
			envVar = authproxy.EnvStaticSecret
		}
	} else if envVar == "" {
		envVar = authproxy.EnvAccessToken
	}

	now := app.now()
	info, err := app.Store.Info(app.Ctx, secretKey)
	if authType == config.AuthOAuth2 {
		needsRefresh := err != nil || info == nil || !info.IsActive(now) || info.ExpiresWithin(now, 60*time.Second)
		if needsRefresh {
			if _, refErr := runLockedRefresh(app, c.Name, true); refErr != nil {
				return refErr
			}
		}
	} else if err != nil && !errors.Is(err, vault.ErrSecretNotFound) {
		return fmt.Errorf("cannot check credential %q: %w", secretKey, err)
	} else if err != nil || info == nil || !info.IsActive(now) {
		return authErr(fmt.Errorf("credential %q is missing or inactive: run `oactl login %s`", secretKey, c.Name))
	}

	envMap := map[string]string{
		envVar: secretKey,
	}
	cmd := app.Store.ExecCmd(app.Ctx, envMap, cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = app.Stdin
	cmd.Stdout = app.Stdout
	cmd.Stderr = app.Stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &exitError{code: exitErr.ExitCode(), silent: true}
		}
		return fmt.Errorf("opq exec: %w", err)
	}
	return nil
}
