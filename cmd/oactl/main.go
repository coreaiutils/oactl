package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/bridge"
	"github.com/coreaiutils/oactl/internal/bridge/graphql"
	"github.com/coreaiutils/oactl/internal/bridge/mcpproxy"
	"github.com/coreaiutils/oactl/internal/bridge/openapi"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/oauth"
	"github.com/coreaiutils/oactl/internal/vault"
)

// Version is the semantic version of oactl (overridable via -ldflags).
var Version = "0.1.0"

// Deterministic CLI exit codes.
const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitAuthRequired = 3
	ExitForbidden    = 4
)

// CLI is the root Kong command tree for oactl.
type CLI struct {
	Verbose bool             `short:"v" help:"Enable debug logging to stderr (never stdout)."`
	Version kong.VersionFlag `name:"version" help:"Print oactl version and exit."`
	OPQBin  string           `name:"opq-bin" env:"OACTL_OPQ_BIN" default:"opq" help:"Path to the opq binary."`

	Add        AddCmd        `cmd:"" help:"Add or update a connection in connections.yaml."`
	Remove     RemoveCmd     `cmd:"" help:"Remove a connection from connections.yaml."`
	Login      LoginCmd      `cmd:"" help:"Authenticate a connection (OAuth 2.1 or static credential)."`
	Logout     LogoutCmd     `cmd:"" help:"Revoke and clear stored credentials for a connection."`
	Refresh    RefreshCmd    `cmd:"" help:"Refresh OAuth 2.1 tokens for a connection."`
	Status     StatusCmd     `cmd:"" help:"Show connection metadata and token status from opq."`
	Schema     SchemaCmd     `cmd:"" help:"Refresh or inspect compiled OpenAPI/GraphQL/MCP tool schemas."`
	Serve      ServeCmd      `cmd:"" help:"Expose a single connection as an MCP server (stdio or http)."`
	Call       CallCmd       `cmd:"" help:"Invoke a single MCP tool on a connection."`
	Exec       ExecCmd       `cmd:"" help:"Ensure a fresh token and run a command via opq exec."`
	Export     ExportCmd     `cmd:"" help:"Export connection definitions for downstream gateways."`
	Doctor     DoctorCmd     `cmd:"" help:"Validate opq, keyring, mcpgw, config, sockets, tokens, and caches."`
	Completion CompletionCmd `cmd:"" help:"Generate shell completion scripts (bash, zsh, fish)."`

	// Hidden internal subcommands invoked under opq exec.
	AuthProxy       InternalAuthProxyCmd `cmd:"" name:"_auth-proxy" hidden:"" help:"Internal UDS authenticated reverse proxy."`
	InternalRefresh InternalRefreshCmd   `cmd:"" name:"_internal-refresh" hidden:"" help:"Internal OAuth 2.1 token refresher."`
}

// AppContext carries shared runtime dependencies into every subcommand.
type AppContext struct {
	Ctx        context.Context
	Logger     *slog.Logger
	Paths      config.Paths
	Store      vault.Store
	SelfBinary string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	HTTPClient *http.Client
	Now        func() time.Time
}

func (a *AppContext) now() time.Time {
	if a != nil && a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

type exitError struct {
	code   int
	err    error
	silent bool
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitError) Unwrap() error { return e.err }

func usageErr(err error) error {
	return &exitError{code: ExitUsage, err: err}
}

func authErr(err error) error {
	return &exitError{code: ExitAuthRequired, err: err}
}

func forbiddenErr(err error) error {
	return &exitError{code: ExitForbidden, err: err}
}

type kongExitSentinel struct {
	code int
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	os.Exit(runCLI(ctx, os.Args[1:], nil))
}

func runCLI(ctx context.Context, args []string, override *AppContext) (exitCode int) {
	stderr := io.Writer(os.Stderr)
	stdout := io.Writer(os.Stdout)
	stdin := io.Reader(os.Stdin)
	if override != nil {
		if override.Stderr != nil {
			stderr = override.Stderr
		}
		if override.Stdout != nil {
			stdout = override.Stdout
		}
		if override.Stdin != nil {
			stdin = override.Stdin
		}
	}

	// Configure slog on stderr BEFORE parsing so no diagnostic byte ever pollutes stdout.
	levelVar := new(slog.LevelVar)
	levelVar.Set(slog.LevelInfo)
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{
		Level: levelVar,
	}))
	slog.SetDefault(logger)

	var cli CLI
	parser, err := kong.New(&cli,
		kong.Name("oactl"),
		kong.Description("OAuth 2.1 and API-to-MCP CLI bridge backed by opq and pluggable into mcpgw."),
		kong.UsageOnError(),
		kong.Writers(stdout, stderr),
		kong.Vars{"version": Version},
		kong.Exit(func(code int) {
			panic(kongExitSentinel{code: code})
		}),
	)
	if err != nil {
		fmt.Fprintf(stderr, "oactl: internal parser error: %v\n", err)
		return ExitError
	}

	defer func() {
		if r := recover(); r != nil {
			if ke, ok := r.(kongExitSentinel); ok {
				if ke.code == 0 {
					exitCode = ExitOK
				} else {
					exitCode = ExitUsage
				}
				return
			}
			panic(r)
		}
	}()

	kctx, parseErr := parser.Parse(args)
	if parseErr != nil {
		parser.Errorf("%s", parseErr)
		return ExitUsage
	}

	if cli.Verbose {
		levelVar.Set(slog.LevelDebug)
	}

	app := &AppContext{
		Ctx:    ctx,
		Logger: logger,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
		Now:    time.Now,
	}

	if override != nil && override.Paths.ConfigDir != "" {
		app.Paths = override.Paths
	} else {
		paths, err := config.DefaultPaths()
		if err != nil {
			fmt.Fprintf(stderr, "oactl: resolve XDG paths: %v\n", err)
			return ExitUsage
		}
		app.Paths = paths
	}

	if override != nil && override.Store != nil {
		app.Store = override.Store
	} else {
		app.Store = vault.NewOPQStore(cli.OPQBin)
	}

	if override != nil && override.SelfBinary != "" {
		app.SelfBinary = override.SelfBinary
	} else if exe, exeErr := os.Executable(); exeErr == nil {
		app.SelfBinary = exe
	}

	if override != nil && override.HTTPClient != nil {
		app.HTTPClient = override.HTTPClient
	}
	if override != nil && override.Now != nil {
		app.Now = override.Now
	}

	if err := kctx.Run(app); err != nil {
		return handleCommandError(stderr, err)
	}
	return ExitOK
}

func handleCommandError(stderr io.Writer, err error) int {
	if errors.Is(err, context.Canceled) {
		return ExitOK
	}

	var ee *exitError
	if errors.As(err, &ee) {
		if !ee.silent && ee.err != nil {
			fmt.Fprintf(stderr, "oactl: error: %v\n", ee.err)
		}
		return ee.code
	}

	code := classifyExitCode(err)
	fmt.Fprintf(stderr, "oactl: error: %v\n", err)
	return code
}

func classifyExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var scopeErr *authproxy.InsufficientScopeError
	if errors.As(err, &scopeErr) || errors.Is(err, openapi.ErrInsufficientScope) {
		return ExitForbidden
	}
	var authReqErr *authproxy.AuthRequiredError
	if errors.As(err, &authReqErr) ||
		errors.Is(err, authproxy.ErrAuthRequired) ||
		errors.Is(err, authproxy.ErrInvalidGrant) ||
		errors.Is(err, oauth.ErrInvalidGrant) ||
		errors.Is(err, mcpproxy.ErrReauthRequired) ||
		errors.Is(err, vault.ErrSecretNotFound) {
		return ExitAuthRequired
	}
	return ExitError
}

func loadConfigAndConn(app *AppContext, name string) (*config.Config, *config.Connection, error) {
	if !config.IsValidIdentifier(name) {
		return nil, nil, usageErr(fmt.Errorf("invalid connection name %q: must match %s", name, config.ValidIdentifier.String()))
	}
	cfg, err := config.Load(app.Paths.ConnectionsFile())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, usageErr(fmt.Errorf("connection %q not found (no connections.yaml at %s)", name, app.Paths.ConnectionsFile()))
		}
		return nil, nil, usageErr(err)
	}
	conn, ok := cfg.Connections[name]
	if !ok || conn == nil {
		return nil, nil, usageErr(fmt.Errorf("connection %q not found in %s", name, app.Paths.ConnectionsFile()))
	}
	return cfg, conn, nil
}

func buildConnectionHTTPClient(app *AppContext, connName string, conn *config.Connection) (*http.Client, func(), error) {
	if app.HTTPClient != nil {
		return app.HTTPClient, func() {}, nil
	}
	if conn.EffectiveAuthType() == config.AuthNone {
		return &http.Client{
			CheckRedirect: authproxy.CheckSameOrigin,
		}, func() {}, nil
	}
	tr, err := authproxy.NewAuthTransport(authproxy.AuthTransportConfig{
		ConnName:   connName,
		Conn:       conn,
		Paths:      app.Paths,
		Store:      app.Store,
		SelfBinary: app.SelfBinary,
		Stderr:     app.Stderr,
		Now:        app.now,
	})
	if err != nil {
		return nil, nil, err
	}
	return authproxy.NewHTTPClient(tr), func() { _ = tr.Close() }, nil
}

func buildBridge(app *AppContext, connName string, conn *config.Connection) (bridge.Bridge, func(), error) {
	httpClient, closeClient, err := buildConnectionHTTPClient(app, connName, conn)
	if err != nil {
		return nil, nil, err
	}

	switch conn.Kind {
	case config.KindMCP:
		b, err := mcpproxy.New(mcpproxy.Options{
			ConnName:   connName,
			URL:        conn.URL,
			Transport:  conn.Transport,
			HTTPClient: httpClient,
			CachePath:  mcpproxy.CachePath(app.Paths.CatalogDir(), connName),
		})
		if err != nil {
			closeClient()
			return nil, nil, err
		}
		return b, func() {
			_ = b.Close()
			closeClient()
		}, nil

	case config.KindOpenAPI:
		irPath := openapi.CachePath(app.Paths.CatalogDir(), connName)
		ir, err := openapi.LoadIR(irPath)
		if err != nil {
			closeClient()
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil, usageErr(fmt.Errorf("compiled OpenAPI catalog not found for %q: run `oactl schema refresh %s` first", connName, connName))
			}
			return nil, nil, fmt.Errorf("load OpenAPI catalog for %q: %w", connName, err)
		}
		b, err := openapi.NewExecutor(openapi.ExecutorOptions{
			ConnName:         connName,
			BaseURL:          conn.URL,
			HTTPClient:       httpClient,
			IR:               ir,
			SpecPath:         openapi.SpecCachePath(app.Paths.CatalogDir(), connName),
			MetaPath:         app.Paths.MetaPath(connName),
			MaxResponseBytes: conn.EffectiveMaxResponseBytes(),
		})
		if err != nil {
			closeClient()
			return nil, nil, err
		}
		return b, closeClient, nil

	case config.KindGraphQL:
		b, err := graphql.New(graphql.Options{
			ConnName:         connName,
			URL:              conn.URL,
			SDLPath:          conn.SDL,
			OperationsDir:    conn.OperationsDir,
			AllowRawMutation: conn.AllowRawMutation,
			HTTPClient:       httpClient,
			CatalogDir:       app.Paths.CatalogDir(),
			MaxResponseBytes: conn.EffectiveMaxResponseBytes(),
		})
		if err != nil {
			closeClient()
			return nil, nil, err
		}
		return b, closeClient, nil

	default:
		closeClient()
		return nil, nil, usageErr(fmt.Errorf("unsupported connection kind %q", conn.Kind))
	}
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func splitCSVFlags(items []string) []string {
	var out []string
	for _, raw := range items {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func splitScopes(items []string) []string {
	var out []string
	for _, raw := range items {
		for _, part := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}
