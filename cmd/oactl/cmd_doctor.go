package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreaiutils/oactl/internal/bridge/graphql"
	"github.com/coreaiutils/oactl/internal/bridge/mcpproxy"
	"github.com/coreaiutils/oactl/internal/bridge/openapi"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// DoctorCmd validates local runtime dependencies, keyring health, sockets, config, tokens, and caches.
type DoctorCmd struct {
	Live bool `help:"Perform live upstream checks (ListTools/Ping) against configured connections."`
	JSON bool `help:"Emit machine-readable JSON output."`
}

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | fail
	Message string `json:"message"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

var semverRe = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)

func (c *DoctorCmd) Run(app *AppContext) error {
	report := doctorReport{OK: true}
	add := func(name, status, msg string) {
		if status == "fail" {
			report.OK = false
		}
		report.Checks = append(report.Checks, doctorCheck{
			Name:    name,
			Status:  status,
			Message: msg,
		})
	}

	// 1. Validate opq binary >= 1.5.1.
	opqBin := app.Store.Binary()
	if opqPath, err := exec.LookPath(opqBin); err != nil {
		add("opq_binary", "fail", fmt.Sprintf("opq binary %q not found on PATH: %v", opqBin, err))
	} else {
		verCtx, cancel := context.WithTimeout(app.Ctx, 5*time.Second)
		out, verErr := exec.CommandContext(verCtx, opqPath, "--version").CombinedOutput()
		cancel()
		verText := strings.TrimSpace(string(out))
		if verErr != nil {
			add("opq_version", "warn", fmt.Sprintf("found %s, but `--version` failed (%v): %s", opqPath, verErr, verText))
		} else if ok, parsed := checkMinVersion(verText, 1, 5, 1); !ok {
			add("opq_version", "fail", fmt.Sprintf("opq version %q is below required 1.5.1", parsed))
		} else {
			add("opq_version", "ok", fmt.Sprintf("%s (%s)", opqPath, parsed))
		}
	}

	// 2. Validate keyring / D-Bus health via `opq list --json` (also reused for per-connection status).
	var preloadedSecrets map[string]vault.SecretInfo
	listCtx, listCancel := context.WithTimeout(app.Ctx, 5*time.Second)
	secrets, listErr := app.Store.List(listCtx, "oactl.")
	listCancel()
	if listErr != nil {
		dbusHint := ""
		if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
			dbusHint = " (DBUS_SESSION_BUS_ADDRESS is unset; keyring may be locked in SSH/headless session)"
		}
		add("keyring_health", "fail", fmt.Sprintf("opq list failed: %v%s", listErr, dbusHint))
	} else {
		preloadedSecrets = indexSecrets(secrets)
		add("keyring_health", "ok", fmt.Sprintf("opq keyring accessible (%d oactl.* secret(s))", len(secrets)))
	}

	// 3. Validate mcpgw binary (optional companion).
	if mcpgwPath, err := exec.LookPath("mcpgw"); err != nil {
		add("mcpgw_binary", "warn", "mcpgw binary not found on PATH (optional unless exporting to mcpgw)")
	} else {
		add("mcpgw_binary", "ok", mcpgwPath)
	}

	// 4. Clean stale UDS sockets in run/.
	if removed, err := vault.CleanStaleSockets(app.Paths.RunDir()); err != nil {
		add("stale_sockets", "fail", fmt.Sprintf("failed inspecting %s: %v", app.Paths.RunDir(), err))
	} else if len(removed) > 0 {
		add("stale_sockets", "ok", fmt.Sprintf("removed %d stale socket(s) from %s", len(removed), app.Paths.RunDir()))
	} else {
		add("stale_sockets", "ok", fmt.Sprintf("no stale sockets in %s", app.Paths.RunDir()))
	}

	// 5. Validate connections.yaml config.
	cfgPath := app.Paths.ConnectionsFile()
	cfg, cfgErr := config.Load(cfgPath)
	switch {
	case cfgErr == nil:
		add("config", "ok", fmt.Sprintf("%s valid (%d connection(s))", cfgPath, len(cfg.Connections)))
	case errors.Is(cfgErr, os.ErrNotExist):
		add("config", "ok", fmt.Sprintf("%s not created yet (0 connections)", cfgPath))
		cfg = &config.Config{Version: config.CurrentVersion, Connections: map[string]*config.Connection{}}
	default:
		add("config", "fail", fmt.Sprintf("%s invalid: %v", cfgPath, cfgErr))
		cfg = nil
	}

	// 6. Validate per-connection tokens, caches, and optional --live checks.
	if cfg != nil {
		names := slices.Sorted(maps.Keys(cfg.Connections))

		now := app.now()
		for _, name := range names {
			conn := cfg.Connections[name]
			var st connectionStatus
			if listErr != nil {
				st = connectionStatus{Name: name, Kind: conn.Kind, URL: conn.URL, AuthType: conn.EffectiveAuthType(), TokenStatus: "error"}
				if st.AuthType == config.AuthNone {
					st.TokenStatus = "none"
				}
			} else {
				st = inspectConnectionStatus(app, name, conn, now, preloadedSecrets)
			}
			switch st.TokenStatus {
			case "none", "active":
				add("token:"+name, "ok", fmt.Sprintf("auth=%s status=%s", st.AuthType, st.TokenStatus))
			case "expired", "missing", "revoked", "invalid_grant_cooldown":
				add("token:"+name, "warn", fmt.Sprintf("auth=%s status=%s (run `oactl login %s`)", st.AuthType, st.TokenStatus, name))
			default:
				add("token:"+name, "fail", fmt.Sprintf("auth=%s status=%s", st.AuthType, st.TokenStatus))
			}

			// Cache checks.
			switch conn.Kind {
			case config.KindOpenAPI:
				irPath := openapi.CachePath(app.Paths.CatalogDir(), name)
				if _, err := openapi.LoadIR(irPath); err != nil {
					add("cache:"+name, "warn", fmt.Sprintf("OpenAPI IR missing/unreadable at %s (run `oactl schema refresh %s`)", irPath, name))
				} else {
					add("cache:"+name, "ok", fmt.Sprintf("OpenAPI IR ready (%s)", irPath))
				}
			case config.KindGraphQL:
				sdlPath := graphql.CachePath(app.Paths.CatalogDir(), name)
				if fileExists(sdlPath) || (conn.SDL != "" && fileExists(conn.SDL)) {
					add("cache:"+name, "ok", "GraphQL SDL available")
				} else {
					add("cache:"+name, "warn", fmt.Sprintf("GraphQL SDL not cached (run `oactl schema refresh %s`)", name))
				}
			case config.KindMCP:
				mcpCache := mcpproxy.CachePath(app.Paths.CatalogDir(), name)
				if fileExists(mcpCache) {
					add("cache:"+name, "ok", fmt.Sprintf("MCP tool catalog cached (%s)", mcpCache))
				} else {
					add("cache:"+name, "ok", "MCP tool catalog will populate on first connect")
				}
			}

			if c.Live {
				liveCtx, liveCancel := context.WithTimeout(app.Ctx, 15*time.Second)
				b, closeBridge, err := buildBridge(app, name, conn)
				if err != nil {
					liveCancel()
					add("live:"+name, "fail", err.Error())
					continue
				}
				tools, listToolsErr := b.ListTools(liveCtx)
				closeBridge()
				liveCancel()
				if listToolsErr != nil {
					add("live:"+name, "fail", listToolsErr.Error())
				} else {
					add("live:"+name, "ok", fmt.Sprintf("reachable (%d tool(s))", len(tools)))
				}
			}
		}
	}

	if c.JSON {
		if err := writeJSON(app.Stdout, report); err != nil {
			return err
		}
	} else {
		for _, chk := range report.Checks {
			fmt.Fprintf(app.Stdout, "[%-4s] %-24s %s\n", strings.ToUpper(chk.Status), chk.Name, chk.Message)
		}
	}

	if !report.OK {
		return &exitError{code: ExitError, err: errors.New("doctor reported one or more failing checks"), silent: true}
	}
	return nil
}

func checkMinVersion(raw string, minMaj, minMin, minPatch int) (bool, string) {
	m := semverRe.FindStringSubmatch(raw)
	if len(m) != 4 {
		return false, raw
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	patch, _ := strconv.Atoi(m[3])
	parsed := fmt.Sprintf("%d.%d.%d", maj, min, patch)

	if maj != minMaj {
		return maj > minMaj, parsed
	}
	if min != minMin {
		return min > minMin, parsed
	}
	return patch >= minPatch, parsed
}
