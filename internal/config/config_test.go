package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidConfigAndDefaults(t *testing.T) {
	t.Parallel()

	raw := `
version: "1"
connections:
  stripe:
    kind: openapi
    url: https://api.stripe.com
    spec: /tmp/stripe.yaml
    include_tags: [customers, invoices]
    include_methods: [GET, POST]
    max_tools: 50
    auth:
      type: oauth2
      issuer: https://auth.stripe.com
      client_id: cli_123
      scopes: [read_write]
      resource: https://api.stripe.com
  linear:
    kind: graphql
    url: https://api.linear.app/graphql
    operations_dir: /tmp/ops
    auth:
      type: bearer
  remote_mcp:
    kind: mcp
    url: https://mcp.example.com/mcp
    auth:
      type: api_key
      api_key_name: X-API-Key
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}
	if cfg.Version != "1" {
		t.Fatalf("Version = %q, want 1", cfg.Version)
	}
	if got := cfg.Connections["remote_mcp"].Transport; got != TransportHTTP {
		t.Errorf("remote_mcp.Transport = %q, want %q", got, TransportHTTP)
	}
	if got := cfg.Connections["remote_mcp"].Auth.APIKeyIn; got != "header" {
		t.Errorf("remote_mcp.Auth.APIKeyIn = %q, want header", got)
	}
	if got := cfg.Connections["stripe"].Auth.Flow; got != FlowAuto {
		t.Errorf("stripe.Auth.Flow = %q, want %q", got, FlowAuto)
	}
	if got := cfg.Connections["linear"].AllowRawMutation; got {
		t.Errorf("linear.AllowRawMutation = true, want false")
	}
	if got := cfg.Connections["linear"].EffectiveMaxResponseBytes(); got != DefaultMaxResponseBytes {
		t.Errorf("EffectiveMaxResponseBytes = %d, want %d", got, DefaultMaxResponseBytes)
	}
}

func TestParseRejectsUnknownAndSecretKeys(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "unknown top-level key",
			yaml:    "version: '1'\nextra_root: true\nconnections: {}\n",
			wantErr: `unknown key "extra_root"`,
		},
		{
			name: "unknown connection key",
			yaml: `
version: "1"
connections:
  svc:
    kind: mcp
    url: https://example.com
    bogus_field: 123
`,
			wantErr: `unknown key "bogus_field"`,
		},
		{
			name: "forbidden client_secret in auth",
			yaml: `
version: "1"
connections:
  svc:
    kind: mcp
    url: https://example.com
    auth:
      type: oauth2
      client_id: cid
      client_secret: supersecret
`,
			wantErr: `secret key "client_secret" is forbidden`,
		},
		{
			name: "forbidden token in auth",
			yaml: `
version: "1"
connections:
  svc:
    kind: mcp
    url: https://example.com
    auth:
      type: bearer
      token: sk_live_123
`,
			wantErr: `secret key "token" is forbidden`,
		},
		{
			name: "credentials embedded in url",
			yaml: `
version: "1"
connections:
  svc:
    kind: openapi
    url: https://user:pass@api.example.com
`,
			wantErr: "must not embed credentials",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestIdentifierValidation(t *testing.T) {
	t.Parallel()

	valid := []string{"stripe", "github_v3", "_private", "A1_b2"}
	for _, id := range valid {
		if !IsValidIdentifier(id) {
			t.Errorf("IsValidIdentifier(%q) = false, want true", id)
		}
	}

	invalid := []string{"", "1abc", "my-svc", "my.svc", "a b", "a/b"}
	for _, id := range invalid {
		if IsValidIdentifier(id) {
			t.Errorf("IsValidIdentifier(%q) = true, want false", id)
		}
		_, err := Parse([]byte("version: '1'\nconnections:\n  " + `"` + id + `"` + ":\n    kind: mcp\n    url: https://example.com\n"))
		if err == nil {
			t.Errorf("Parse accepted invalid identifier %q", id)
		}
	}
}

func TestSaveLoadAtomicPermissions(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "nested", "oactl")
	path := filepath.Join(dir, "connections.yaml")

	empty, err := LoadOrEmpty(path)
	if err != nil {
		t.Fatalf("LoadOrEmpty() error: %v", err)
	}
	if len(empty.Connections) != 0 {
		t.Fatalf("expected 0 connections, got %d", len(empty.Connections))
	}

	cfg := &Config{
		Version: CurrentVersion,
		Connections: map[string]*Connection{
			"github": {
				Kind: KindGraphQL,
				URL:  "https://api.github.com/graphql",
				Auth: &AuthConfig{
					Type:     AuthOAuth2,
					Issuer:   "https://github.com",
					ClientID: "gh_client",
					Scopes:   []string{"repo", "read:user"},
				},
			},
		},
	}

	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) error: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %04o, want 0600", perm)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(%q) error: %v", dir, err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir mode = %04o, want 0700", perm)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	got := loaded.Connections["github"]
	if got == nil || got.URL != "https://api.github.com/graphql" || got.Auth.ClientID != "gh_client" {
		t.Fatalf("loaded connection mismatch: %+v", got)
	}
}

func TestDefaultPathsXDG(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(base, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache"))

	p, err := DefaultPaths()
	if err != nil {
		t.Fatalf("DefaultPaths() error: %v", err)
	}
	if p.ConfigDir != filepath.Join(base, "cfg", "oactl") {
		t.Errorf("ConfigDir = %q", p.ConfigDir)
	}
	if p.ConnectionsFile() != filepath.Join(base, "cfg", "oactl", "connections.yaml") {
		t.Errorf("ConnectionsFile = %q", p.ConnectionsFile())
	}
	if p.RunDir() != filepath.Join(base, "state", "oactl", "run") {
		t.Errorf("RunDir = %q", p.RunDir())
	}
	if p.LocksDir() != filepath.Join(base, "state", "oactl", "locks") {
		t.Errorf("LocksDir = %q", p.LocksDir())
	}
	if p.MetaDir() != filepath.Join(base, "state", "oactl", "meta") {
		t.Errorf("MetaDir = %q", p.MetaDir())
	}
	if p.CatalogDir() != filepath.Join(base, "cache", "oactl", "catalog") {
		t.Errorf("CatalogDir = %q", p.CatalogDir())
	}
	if p.MetaPath("stripe") != filepath.Join(base, "state", "oactl", "meta", "stripe.json") {
		t.Errorf("MetaPath = %q", p.MetaPath("stripe"))
	}
	if p.LockPath("stripe") != filepath.Join(base, "state", "oactl", "locks", "stripe.lock") {
		t.Errorf("LockPath = %q", p.LockPath("stripe"))
	}
}
