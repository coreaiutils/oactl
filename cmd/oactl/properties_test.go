package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreaiutils/oactl/internal/config"
	"github.com/coreaiutils/oactl/internal/vault"
)

func TestAddPersistsAuthFlagsWithoutExplicitAuth(t *testing.T) {
	paths := testPaths(t)
	var stdout, stderr bytes.Buffer
	code := runCLI(t.Context(), []string{
		"add", "apikey_conn",
		"--kind", "openapi",
		"--url", "https://api.example.com",
		"--api-key-in", "header",
		"--api-key-name", "X-Custom-Key",
	}, &AppContext{Paths: paths, Store: vault.NewOPQStore("opq"), Stdout: &stdout, Stderr: &stderr})
	if code != ExitOK {
		t.Fatalf("add exited %d: %s", code, stderr.String())
	}
	cfg, err := config.Load(paths.ConnectionsFile())
	if err != nil {
		t.Fatal(err)
	}
	conn := cfg.Connections["apikey_conn"]
	if conn.Auth == nil || conn.Auth.Type != config.AuthAPIKey || conn.Auth.APIKeyName != "X-Custom-Key" {
		t.Fatalf("auth flags dropped: %+v", conn.Auth)
	}
}

func TestExportMCPGW_NoStdoutSuppressesOutput(t *testing.T) {
	paths := testPaths(t)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(t.Context(), args, &AppContext{Paths: paths, Store: vault.NewOPQStore("opq"), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String(), stderr.String()
	}
	if code, _, errOut := run("add", "demo", "--kind", "openapi", "--url", "https://api.example.com"); code != ExitOK {
		t.Fatalf("add failed: %d %s", code, errOut)
	}
	code, out, errOut := run("export", "mcpgw", "--no-stdout")
	if code != ExitOK {
		t.Fatalf("export --no-stdout failed: %d %s", code, errOut)
	}
	if out != "" {
		t.Fatalf("expected empty stdout with --no-stdout, got %q", out)
	}
}

func TestCompletion_ZshUsesLine1AndBashGuardsCWord(t *testing.T) {
	paths := testPaths(t)
	var zshOut, bashOut, stderr bytes.Buffer
	if code := runCLI(t.Context(), []string{"completion", "zsh"}, &AppContext{Paths: paths, Stdout: &zshOut, Stderr: &stderr}); code != ExitOK {
		t.Fatalf("zsh completion failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(zshOut.String(), "case $line[1] in") {
		t.Fatalf("zsh completion still broken:\n%s", zshOut.String())
	}
	if code := runCLI(t.Context(), []string{"completion", "bash"}, &AppContext{Paths: paths, Stdout: &bashOut, Stderr: &stderr}); code != ExitOK {
		t.Fatalf("bash completion failed: %d %s", code, stderr.String())
	}
	if !strings.Contains(bashOut.String(), "COMP_CWORD} -eq 2") {
		t.Fatalf("bash completion missing COMP_CWORD guard:\n%s", bashOut.String())
	}
}

func TestLoginStaticSecret_CorruptMetaDoesNotPanic(t *testing.T) {
	paths := testPaths(t)
	fakeOPQ, _ := buildFakeOPQ(t, t.TempDir())
	metaPath := paths.MetaPath("demo")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	app := &AppContext{Paths: paths, Store: vault.NewOPQStore(fakeOPQ), Stdin: strings.NewReader("my-secret\n"), Stdout: &stdout, Stderr: &stderr}
	if code := runCLI(t.Context(), []string{"add", "demo", "--kind", "openapi", "--url", "https://api.example.com", "--auth", "bearer"}, app); code != ExitOK {
		t.Fatalf("add failed: %d %s", code, stderr.String())
	}
	app.Stdin = strings.NewReader("my-secret\n")
	code := runCLI(t.Context(), []string{"login", "demo", "--flow", "api-key"}, app)
	if code == ExitOK {
		t.Fatalf("expected non-zero exit on corrupt meta.json, got 0")
	}
}

func TestStatusAndDoctor_UseSingleOPQList(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	opqScript := filepath.Join(dir, "opq")
	script := `#!/bin/sh
echo "$1" >> "` + logFile + `"
case "$1" in
  --version) echo "opq 1.5.1" ;;
  list) echo '[{"name":"oactl.c1.access_token","status":"active"},{"name":"oactl.c2.access_token","status":"active"}]' ;;
  info) echo "unexpected info call" >&2; exit 1 ;;
  *) exit 0 ;;
esac
`
	if err := os.WriteFile(opqScript, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	paths := testPaths(t)
	run := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := runCLI(t.Context(), args, &AppContext{Paths: paths, Store: vault.NewOPQStore(opqScript), Stdout: &stdout, Stderr: &stderr})
		return code, stdout.String() + stderr.String()
	}
	for _, name := range []string{"c1", "c2", "c3"} {
		if code, out := run("add", name, "--kind", "openapi", "--url", "https://api.example.com", "--auth", "oauth2"); code != ExitOK {
			t.Fatalf("add %s failed: %d %s", name, code, out)
		}
	}

	// Reset log and run status across all 3 connections.
	_ = os.WriteFile(logFile, nil, 0o600)
	if code, out := run("status", "--json"); code != ExitOK {
		t.Fatalf("status failed: %d %s", code, out)
	}
	raw, _ := os.ReadFile(logFile)
	if strings.Contains(string(raw), "info") {
		t.Fatalf("status spawned opq info instead of reusing opq list:\n%s", raw)
	}

	// Reset log and run doctor.
	_ = os.WriteFile(logFile, nil, 0o600)
	if code, out := run("doctor", "--json"); code != ExitOK {
		t.Fatalf("doctor failed: %d %s", code, out)
	}
	raw, _ = os.ReadFile(logFile)
	if strings.Contains(string(raw), "info") {
		t.Fatalf("doctor spawned opq info instead of reusing opq list:\n%s", raw)
	}
}
