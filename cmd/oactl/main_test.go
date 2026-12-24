package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"

	"github.com/coreaiutils/oactl/internal/authproxy"
	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

// buildFakeOPQ creates a faithful fake `opq` v1.5.1 executable in dir backed by JSON files.
// It supports: --version, set --trim [--ttl], info --json, list --json, revoke, delete, exec --env VAR=KEY -- cmd...
func buildFakeOPQ(t *testing.T, dir string) (string, string) {
	t.Helper()
	storeDir := filepath.Join(dir, "opq-store")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatalf("mkdir opq-store: %v", err)
	}

	scriptPath := filepath.Join(dir, "opq")
	script := `#!/usr/bin/env bash
set -euo pipefail
STORE_DIR="` + storeDir + `"
mkdir -p "$STORE_DIR"

cmd="${1:-}"
shift || true

case "$cmd" in
  --version|version)
    echo "opq v1.5.1"
    exit 0
    ;;
  set)
    key="$1"; shift
    ttl=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --trim) shift ;;
        --ttl) ttl="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    val="$(cat)"
    val="$(printf '%s' "$val" | tr -d '\r\n')"
    printf '%s' "$val" > "$STORE_DIR/$key.val"
    printf 'active' > "$STORE_DIR/$key.status"
    exit 0
    ;;
  info)
    key="$1"; shift
    if [[ ! -f "$STORE_DIR/$key.status" ]]; then
      echo "secret \"$key\" not found" >&2
      exit 1
    fi
    st="$(cat "$STORE_DIR/$key.status")"
    printf '{"name":"%s","backend":"fake","status":"%s","has_value":true}\n' "$key" "$st"
    exit 0
    ;;
  list)
    printf '['
    first=1
    for f in "$STORE_DIR"/*.status; do
      [[ -e "$f" ]] || continue
      base="$(basename "$f" .status)"
      st="$(cat "$f")"
      if [[ $first -eq 0 ]]; then printf ','; fi
      first=0
      printf '{"name":"%s","backend":"fake","status":"%s","has_value":true}' "$base" "$st"
    done
    printf ']\n'
    exit 0
    ;;
  revoke)
    key="$1"
    if [[ ! -f "$STORE_DIR/$key.status" ]]; then
      echo "secret \"$key\" not found" >&2
      exit 1
    fi
    rm -f "$STORE_DIR/$key.val"
    printf 'revoked' > "$STORE_DIR/$key.status"
    exit 0
    ;;
  delete)
    for key in "$@"; do
      rm -f "$STORE_DIR/$key.val" "$STORE_DIR/$key.status"
    done
    exit 0
    ;;
  exec)
    declare -a envs=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --env)
          envs+=("$2")
          shift 2
          ;;
        --)
          shift
          break
          ;;
        *)
          break
          ;;
      esac
    done
    for pair in "${envs[@]}"; do
      var="${pair%%=*}"
      key="${pair#*=}"
      if [[ ! -f "$STORE_DIR/$key.val" ]]; then
        echo "secret \"$key\" not found" >&2
        exit 1
      fi
      val="$(cat "$STORE_DIR/$key.val")"
      export "$var=$val"
    done
    exec "$@"
    ;;
  *)
    echo "unsupported fake opq command: $cmd" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake opq: %v", err)
	}
	return scriptPath, storeDir
}

func testPaths(t *testing.T) config.Paths {
	t.Helper()
	base := t.TempDir()
	return config.Paths{
		ConfigDir: filepath.Join(base, "config"),
		StateDir:  filepath.Join(base, "state"),
		CacheDir:  filepath.Join(base, "cache"),
	}
}

// shortTempDir replaces t.TempDir for Unix sockets: macOS caps socket paths at 103 bytes,
// and t.TempDir includes the test name under an already long $TMPDIR.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "oactl-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func buildTestOactlBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "oactl")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build oactl test binary: %v\n%s", err, string(out))
	}
	return bin
}

const sampleOpenAPISpec = `openapi: 3.0.3
info:
  title: Petstore Test
  version: 1.0.0
paths:
  /pets/{petId}:
    get:
      operationId: getPet
      summary: Get a pet by ID
      parameters:
        - name: petId
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
  /pets:
    post:
      operationId: createPet
      summary: Create a pet
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
      responses:
        "201":
          description: created
`

func TestExecReportsOPQFailure(t *testing.T) {
	opq := filepath.Join(t.TempDir(), "opq")
	if err := os.WriteFile(opq, []byte("#!/bin/sh\necho 'Local Vault unavailable' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	paths := testPaths(t)
	run := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(t.Context(), args, &AppContext{Paths: paths, Store: vault.NewOPQStore(opq), Stdout: &stdout, Stderr: &stderr})
		return code, stderr.String()
	}
	if code, out := run("add", "demo", "--kind", "openapi", "--url", "https://api.example.com", "--auth", "bearer"); code != ExitOK {
		t.Fatalf("add: code=%d %s", code, out)
	}
	code, out := run("exec", "demo", "--", "true")
	if code != ExitError || !strings.Contains(out, "Local Vault unavailable") || strings.Contains(out, "oactl login") {
		t.Fatalf("exec: code=%d %s", code, out)
	}
}

func TestExitCodesAndUsage(t *testing.T) {
	paths := testPaths(t)
	fakeOPQ, _ := buildFakeOPQ(t, t.TempDir())
	store := vault.NewOPQStore(fakeOPQ)

	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), args, &AppContext{
			Paths:  paths,
			Store:  store,
			Stdout: &stdout,
			Stderr: &stderr,
		})
		return code, stdout.String(), stderr.String()
	}

	// Exit 0 on --help and --version.
	if code, out, _ := run("--help"); code != ExitOK || !strings.Contains(out, "oactl") {
		t.Fatalf("--help: code=%d out=%q", code, out)
	}
	if code, out, _ := run("--version"); code != ExitOK || !strings.Contains(out, Version) {
		t.Fatalf("--version: code=%d out=%q", code, out)
	}

	// Exit 2 on usage/config errors, including disallowed `serve --all`.
	if code, _, _ := run("serve", "--all"); code != ExitUsage {
		t.Fatalf("serve --all: want exit %d, got %d", ExitUsage, code)
	}
	if code, _, _ := run("add", "bad-name!", "--kind", "openapi", "--url", "https://example.com"); code != ExitUsage {
		t.Fatalf("invalid identifier: want exit %d, got %d", ExitUsage, code)
	}
	if code, _, _ := run("status", "nonexistent"); code != ExitUsage {
		t.Fatalf("unknown conn: want exit %d, got %d", ExitUsage, code)
	}

	// Exit 3 on auth required / secret missing.
	if code := classifyExitCode(&authproxy.AuthRequiredError{ConnName: "demo"}); code != ExitAuthRequired {
		t.Fatalf("AuthRequiredError: want %d, got %d", ExitAuthRequired, code)
	}
	if code := classifyExitCode(vault.ErrSecretNotFound); code != ExitAuthRequired {
		t.Fatalf("ErrSecretNotFound: want %d, got %d", ExitAuthRequired, code)
	}

	// Exit 4 on insufficient_scope.
	if code := classifyExitCode(&authproxy.InsufficientScopeError{ConnName: "demo", RequiredScopes: []string{"pets:write"}}); code != ExitForbidden {
		t.Fatalf("InsufficientScopeError: want %d, got %d", ExitForbidden, code)
	}

	// Completion scripts exit 0.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		if code, out, _ := run("completion", sh); code != ExitOK || !strings.Contains(out, "oactl") {
			t.Fatalf("completion %s: code=%d out=%q", sh, code, out)
		}
	}
}

func TestE2EServeStdioWithFakeOPQAndAuthProxy(t *testing.T) {
	const secretToken = "sk-live-super-secret-token-9876543210"

	// Mock upstream HTTP API requiring Bearer auth and echoing the token back
	// to prove _auth-proxy injects auth AND scrubs the token from responses.
	var sawAuthHeader atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Oactl-Nonce") != "" {
			http.Error(w, "nonce leaked to upstream", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+secretToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sawAuthHeader.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"%s","status":"ok","echo":"%s"}`, strings.TrimPrefix(r.URL.Path, "/pets/"), secretToken)
	}))
	defer srv.Close()

	workDir := t.TempDir()
	fakeOPQ, _ := buildFakeOPQ(t, workDir)
	oactlBin := buildTestOactlBinary(t)

	specPath := filepath.Join(workDir, "petstore.yaml")
	if err := os.WriteFile(specPath, []byte(sampleOpenAPISpec), 0o600); err != nil {
		t.Fatalf("write spec: %v", err)
	}

	xdgConfig := filepath.Join(workDir, "xdg-config")
	xdgState := shortTempDir(t)
	xdgCache := filepath.Join(workDir, "xdg-cache")

	runBin := func(stdin string, args ...string) (string, string, error) {
		cmd := exec.Command(oactlBin, args...)
		cmd.Env = append(os.Environ(),
			"XDG_CONFIG_HOME="+xdgConfig,
			"XDG_STATE_HOME="+xdgState,
			"XDG_CACHE_HOME="+xdgCache,
			"OACTL_OPQ_BIN="+fakeOPQ,
		)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var out, errBuf bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errBuf
		err := cmd.Run()
		return out.String(), errBuf.String(), err
	}

	// 1. Add OpenAPI connection with bearer auth.
	if out, errOut, err := runBin("", "add", "petstore",
		"--kind", "openapi",
		"--url", srv.URL,
		"--spec", specPath,
		"--auth", "bearer",
	); err != nil {
		t.Fatalf("add failed: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}

	// 2. Login via api-key flow (reads secret from stdin, stores in fake opq).
	if out, errOut, err := runBin(secretToken+"\n", "login", "petstore", "--flow", "api-key"); err != nil {
		t.Fatalf("login failed: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}

	// 3. Verify `status --json` reports active token.
	statusOut, statusErr, err := runBin("", "status", "petstore", "--json")
	if err != nil {
		t.Fatalf("status failed: %v\nstderr=%s", err, statusErr)
	}
	var st connectionStatus
	if err := json.Unmarshal([]byte(statusOut), &st); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, statusOut)
	}
	if st.TokenStatus != "active" {
		t.Fatalf("want token_status=active, got %q", st.TokenStatus)
	}

	// 4. Compile OpenAPI IR via `schema refresh`.
	if out, errOut, err := runBin("", "schema", "refresh", "petstore", "--json"); err != nil {
		t.Fatalf("schema refresh failed: %v\nstdout=%s\nstderr=%s", err, out, errOut)
	}

	// 5. Place a stale socket file in run/ to confirm `serve` cleans it on startup.
	runDir := filepath.Join(xdgState, "oactl", "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}
	staleSock := filepath.Join(runDir, "999999-1.sock")
	if err := os.WriteFile(staleSock, nil, 0o600); err != nil {
		t.Fatalf("write stale sock: %v", err)
	}

	// 6. Connect to `oactl serve petstore` over MCP stdio using go-sdk Client!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	serveCmd := exec.CommandContext(ctx, oactlBin, "serve", "petstore", "--read-only")
	serveCmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+xdgConfig,
		"XDG_STATE_HOME="+xdgState,
		"XDG_CACHE_HOME="+xdgCache,
		"OACTL_OPQ_BIN="+fakeOPQ,
	)

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: serveCmd}, nil)
	if err != nil {
		t.Fatalf("mcp stdio connect failed: %v", err)
	}
	defer func() { _ = session.Close() }()

	// Stale socket should have been removed on startup.
	if _, statErr := os.Stat(staleSock); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale socket %s to be cleaned on serve startup", staleSock)
	}

	// List tools: --read-only should expose get_pet and omit create_pet.
	toolsRes, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("tools/list failed: %v", err)
	}
	if len(toolsRes.Tools) != 1 || toolsRes.Tools[0].Name != "get_pet" {
		t.Fatalf("expected only [get_pet] in --read-only mode, got %+v", toolsRes.Tools)
	}

	// Call tool: triggers lazy _auth-proxy startup under fake opq exec, injects Bearer token,
	// forwards to mock server, and scrubs echoed secret from response body!
	callRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_pet",
		Arguments: map[string]any{"petId": "42"},
	})
	if err != nil {
		t.Fatalf("tools/call failed: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("unexpected tool error result: %+v", callRes.Content)
	}
	if sawAuthHeader.Load() != 1 {
		t.Fatalf("expected upstream to receive Authorization header once, got %d", sawAuthHeader.Load())
	}

	var gotText string
	for _, c := range callRes.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			gotText += tc.Text
		}
	}
	if !strings.Contains(gotText, `"id":"42"`) {
		t.Fatalf("expected pet id 42 in tool response, got %q", gotText)
	}
	if strings.Contains(gotText, secretToken) {
		t.Fatalf("secret token leaked in tool response: %q", gotText)
	}
}

func TestExportMCPGWRoundTrip(t *testing.T) {
	paths := testPaths(t)
	fakeOPQ, _ := buildFakeOPQ(t, t.TempDir())
	store := vault.NewOPQStore(fakeOPQ)

	// Seed two connections.
	for _, name := range []string{"stripe", "github"} {
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), []string{
			"add", name, "--kind", "openapi", "--url", "https://api.example.com", "--spec", "/tmp/spec.yaml",
		}, &AppContext{Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr})
		if code != ExitOK {
			t.Fatalf("add %s failed: code=%d stderr=%s", name, code, stderr.String())
		}
	}

	// 1. --stdout export.
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{"export", "mcpgw", "--stdout"}, &AppContext{
		Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr,
	})
	if code != ExitOK {
		t.Fatalf("export --stdout failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `version: "5.0"`) || !strings.Contains(stdout.String(), "stripe:") {
		t.Fatalf("unexpected exported YAML:\n%s", stdout.String())
	}

	// 2. --write into existing manifest preserving comments & manual overrides.
	manifestPath := filepath.Join(t.TempDir(), "gateway_manifest.yaml")
	existing := `# Custom user header comment
version: "5.0"
upstream_servers:
  stripe:
    transport: stdio
    command: old-bin
    policy:
      deny_tools:
        - delete_customer
    cache_ttl: 120s
`
	if err := os.WriteFile(manifestPath, []byte(existing), 0o600); err != nil {
		t.Fatalf("write existing manifest: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"export", "mcpgw", "--write", "--manifest", manifestPath,
	}, &AppContext{Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("export --write failed: code=%d stderr=%s", code, stderr.String())
	}

	updated, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read updated manifest: %v", err)
	}
	text := string(updated)
	if !strings.Contains(text, "# Custom user header comment") {
		t.Fatalf("expected comment to be preserved:\n%s", text)
	}
	if !strings.Contains(text, "delete_customer") || !strings.Contains(text, "cache_ttl: 120s") {
		t.Fatalf("expected manual overrides to be preserved:\n%s", text)
	}

	// Validate parsed YAML matches mcpgw v5.0 schema rules.
	var parsed struct {
		Version         string `yaml:"version"`
		UpstreamServers map[string]struct {
			Transport      string   `yaml:"transport"`
			Mode           string   `yaml:"mode"`
			Command        string   `yaml:"command"`
			Args           []string `yaml:"args"`
			IdleTimeout    string   `yaml:"idle_timeout"`
			StartupTimeout string   `yaml:"startup_timeout"`
		} `yaml:"upstream_servers"`
	}
	if err := yaml.Unmarshal(updated, &parsed); err != nil {
		t.Fatalf("unmarshal updated manifest: %v", err)
	}
	if parsed.Version != "5.0" {
		t.Fatalf("want manifest version 5.0, got %q", parsed.Version)
	}
	for _, name := range []string{"stripe", "github"} {
		srv, ok := parsed.UpstreamServers[name]
		if !ok {
			t.Fatalf("missing upstream_servers.%s", name)
		}
		if srv.Transport != "stdio" || srv.Mode != "live" || srv.Command != "oactl" {
			t.Fatalf("unexpected server entry %s: %+v", name, srv)
		}
		if len(srv.Args) != 2 || srv.Args[0] != "serve" || srv.Args[1] != name {
			t.Fatalf("unexpected args for %s: %+v", name, srv.Args)
		}
		if srv.IdleTimeout != "5m0s" || srv.StartupTimeout != "15s" {
			t.Fatalf("unexpected timeouts for %s: idle=%q startup=%q", name, srv.IdleTimeout, srv.StartupTimeout)
		}
	}
}

func TestExecAndDoctorJSON(t *testing.T) {
	paths := testPaths(t)
	fakeOPQ, _ := buildFakeOPQ(t, t.TempDir())
	store := vault.NewOPQStore(fakeOPQ)

	// Add bearer connection & store secret.
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), []string{
		"add", "demo", "--kind", "openapi", "--url", "https://api.example.com", "--auth", "bearer",
	}, &AppContext{Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("add failed: %d %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"login", "demo", "--flow", "api-key",
	}, &AppContext{Paths: paths, Store: store, Stdin: strings.NewReader("tok-123\n"), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("login failed: %d %s", code, stderr.String())
	}

	// Test `oactl exec demo --env MY_TOK -- sh -c 'printf %s "$MY_TOK"'`
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{
		"exec", "demo", "--env", "MY_TOK", "--", "sh", "-c", `printf '%s' "$MY_TOK"`,
	}, &AppContext{Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("exec failed: %d %s", code, stderr.String())
	}
	if stdout.String() != "tok-123" {
		t.Fatalf("exec stdout: want tok-123, got %q", stdout.String())
	}

	// Test `oactl doctor --json` with fake opq >= 1.5.1.
	stdout.Reset()
	stderr.Reset()
	code = runCLI(context.Background(), []string{"doctor", "--json"}, &AppContext{
		Paths: paths, Store: store, Stdout: &stdout, Stderr: &stderr,
	})
	if code != ExitOK {
		t.Fatalf("doctor --json failed: %d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor report: %v\n%s", err, stdout.String())
	}
	if !rep.OK {
		t.Fatalf("expected doctor OK=true, got %+v", rep)
	}
}

func TestExecAutoRefreshCleanStdout(t *testing.T) {
	// Mock OAuth token endpoint returning a refreshed access token.
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"refreshed-tok-999","refresh_token":"rot-ref-2","token_type":"Bearer","expires_in":3600}`))
	}))
	defer tokenSrv.Close()

	workDir := t.TempDir()
	fakeOPQ, _ := buildFakeOPQ(t, workDir)
	oactlBin := buildTestOactlBinary(t)

	xdgConfig := filepath.Join(workDir, "xdg-config")
	xdgState := filepath.Join(workDir, "xdg-state")
	xdgCache := filepath.Join(workDir, "xdg-cache")
	paths := config.Paths{
		ConfigDir: filepath.Join(xdgConfig, "oactl"),
		StateDir:  filepath.Join(xdgState, "oactl"),
		CacheDir:  filepath.Join(xdgCache, "oactl"),
	}

	// Add OAuth2 connection, seed refresh_token in fake opq (access_token missing -> triggers auto-refresh),
	// and write non-secret meta pointing to mock token endpoint.
	store := vault.NewOPQStore(fakeOPQ)
	if err := config.Save(paths.ConnectionsFile(), &config.Config{
		Version: config.CurrentVersion,
		Connections: map[string]*config.Connection{
			"oauthdemo": {
				Kind: config.KindOpenAPI,
				URL:  tokenSrv.URL,
				Auth: &config.AuthConfig{Type: config.AuthOAuth2},
			},
		},
	}); err != nil {
		t.Fatalf("save config: %v", err)
	}
	if err := vault.SaveMeta(paths.MetaPath("oauthdemo"), &vault.ConnMeta{
		Issuer:        tokenSrv.URL,
		TokenEndpoint: tokenSrv.URL + "/token",
		ClientID:      "client-1",
		Generation:    1,
		UpdatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("save meta: %v", err)
	}
	if err := store.Set(context.Background(), vault.RefreshTokenKey("oauthdemo"), []byte("initial-ref-1"), 0); err != nil {
		t.Fatalf("seed refresh_token: %v", err)
	}

	// Run `oactl exec oauthdemo --env MY_TOK -- sh -c 'printf %s "$MY_TOK"'` using the real binary.
	cmd := exec.Command(oactlBin, "exec", "oauthdemo", "--env", "MY_TOK", "--", "sh", "-c", `printf '%s' "$MY_TOK"`)
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+xdgConfig,
		"XDG_STATE_HOME="+xdgState,
		"XDG_CACHE_HOME="+xdgCache,
		"OACTL_OPQ_BIN="+fakeOPQ,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("exec with auto-refresh failed: %v\nstdout=%q\nstderr=%q", err, stdout.String(), stderr.String())
	}
	if stdout.String() != "refreshed-tok-999" {
		t.Fatalf("stdout polluted during auto-refresh: want exact %q, got %q", "refreshed-tok-999", stdout.String())
	}
}
