package mcpgw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Mirrors mcp-gateway/internal/manifest/load.go strict v5.0 key allowlists.
var (
	v5AllowedTopLevel = map[string]struct{}{
		"version": {}, "gateway": {}, "upstream_servers": {}, "policy": {},
	}
	v5AllowedUpstream = map[string]struct{}{
		"transport": {}, "mode": {}, "command": {}, "args": {}, "url": {},
		"env": {}, "headers": {}, "bearer_token_env": {}, "auth": {},
		"idle_timeout": {}, "startup_timeout": {}, "max_restarts": {},
		"cache_ttl": {}, "read_only_tools": {}, "mutating_tools": {},
		"deny_tools": {}, "policy": {},
	}
)

func assertValidMcpgwV5(t *testing.T, raw []byte) {
	t.Helper()

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, raw)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		t.Fatalf("expected top-level YAML mapping\n%s", raw)
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		if _, ok := v5AllowedTopLevel[k]; !ok {
			t.Errorf("unexpected top-level key %q not allowed in mcpgw v5.0", k)
		}
		if k == "upstream_servers" {
			upstreams := root.Content[i+1]
			if upstreams.Kind != yaml.MappingNode {
				t.Fatalf("upstream_servers is not a mapping")
			}
			for j := 0; j+1 < len(upstreams.Content); j += 2 {
				srvName := upstreams.Content[j].Value
				srvNode := upstreams.Content[j+1]
				if srvNode.Kind != yaml.MappingNode {
					t.Fatalf("upstream_servers.%s is not a mapping", srvName)
				}
				for m := 0; m+1 < len(srvNode.Content); m += 2 {
					sk := srvNode.Content[m].Value
					if _, ok := v5AllowedUpstream[sk]; !ok {
						t.Errorf("unexpected key upstream_servers.%s.%s not allowed in mcpgw v5.0", srvName, sk)
					}
				}
			}
		}
	}
}

func TestMergePreservesCommentsAndManualOverrides(t *testing.T) {
	t.Parallel()

	existing := `# Top-level gateway comment
version: "5.0"
gateway:
  name: my-gw
# Managed and manual upstream servers
upstream_servers:
  # Existing Stripe server with strict manual overrides
  stripe:
    transport: http
    mode: live
    command: old-oactl
    args: ["serve", "stripe"]
    idle_timeout: 10m0s # custom idle timeout
    policy: dry_run_only
    deny_tools:
      - delete_customer
    read_only_tools:
      - get_balance
    mutating_tools:
      - create_charge
    cache_ttl: 60s
  # Unrelated server must remain untouched
  sre_kb:
    transport: stdio
    mode: live
    command: npx
    args: ["-y", "@internal/sre-runbooks-mcp"]
policy:
  default_action: allow
`

	merged, err := MergeYAML([]byte(existing), []string{"stripe", "github"}, ExportOptions{})
	if err != nil {
		t.Fatalf("MergeYAML: %v", err)
	}

	assertValidMcpgwV5(t, merged)
	out := string(merged)

	// 1. Comments preserved.
	for _, comment := range []string{
		"# Top-level gateway comment",
		"# Managed and manual upstream servers",
		"# Existing Stripe server with strict manual overrides",
		"# custom idle timeout",
		"# Unrelated server must remain untouched",
	} {
		if !strings.Contains(out, comment) {
			t.Errorf("expected comment %q to be preserved in:\n%s", comment, out)
		}
	}

	// 2. Decode and verify manual overrides + updated launch fields.
	var parsed struct {
		Version         string `yaml:"version"`
		UpstreamServers map[string]struct {
			Transport      string   `yaml:"transport"`
			Mode           string   `yaml:"mode"`
			Command        string   `yaml:"command"`
			Args           []string `yaml:"args"`
			IdleTimeout    string   `yaml:"idle_timeout"`
			StartupTimeout string   `yaml:"startup_timeout"`
			Policy         string   `yaml:"policy"`
			DenyTools      []string `yaml:"deny_tools"`
			ReadOnlyTools  []string `yaml:"read_only_tools"`
			MutatingTools  []string `yaml:"mutating_tools"`
			CacheTTL       string   `yaml:"cache_ttl"`
		} `yaml:"upstream_servers"`
	}
	if err := yaml.Unmarshal(merged, &parsed); err != nil {
		t.Fatalf("unmarshal merged: %v", err)
	}

	stripe := parsed.UpstreamServers["stripe"]
	if stripe.Transport != "stdio" || stripe.Mode != "live" || stripe.Command != "oactl" {
		t.Errorf("stripe launch fields not updated: %+v", stripe)
	}
	if len(stripe.Args) != 2 || stripe.Args[0] != "serve" || stripe.Args[1] != "stripe" {
		t.Errorf("stripe args = %v, want [serve stripe]", stripe.Args)
	}
	if stripe.IdleTimeout != "10m0s" {
		t.Errorf("manual idle_timeout overwritten: got %q, want 10m0s", stripe.IdleTimeout)
	}
	if stripe.StartupTimeout != "15s" {
		t.Errorf("expected default startup_timeout 15s, got %q", stripe.StartupTimeout)
	}
	if stripe.Policy != "dry_run_only" {
		t.Errorf("manual policy overwritten: got %q", stripe.Policy)
	}
	if len(stripe.DenyTools) != 1 || stripe.DenyTools[0] != "delete_customer" {
		t.Errorf("manual deny_tools overwritten: %v", stripe.DenyTools)
	}
	if len(stripe.ReadOnlyTools) != 1 || stripe.ReadOnlyTools[0] != "get_balance" {
		t.Errorf("manual read_only_tools overwritten: %v", stripe.ReadOnlyTools)
	}
	if len(stripe.MutatingTools) != 1 || stripe.MutatingTools[0] != "create_charge" {
		t.Errorf("manual mutating_tools overwritten: %v", stripe.MutatingTools)
	}
	if stripe.CacheTTL != "60s" {
		t.Errorf("manual cache_ttl overwritten: got %q", stripe.CacheTTL)
	}

	// 3. New github entry created cleanly.
	gh := parsed.UpstreamServers["github"]
	if gh.Transport != "stdio" || gh.Mode != "live" || gh.Command != "oactl" || gh.IdleTimeout != "5m0s" || gh.StartupTimeout != "15s" {
		t.Errorf("unexpected github entry: %+v", gh)
	}

	// 4. Unrelated sre_kb entry untouched.
	sre := parsed.UpstreamServers["sre_kb"]
	if sre.Command != "npx" {
		t.Errorf("unrelated server sre_kb modified: %+v", sre)
	}
}

func TestWriteManifestCreatesNew0600AndValidatesNames(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "nested", "gateway_manifest.yaml")

	if err := WriteManifest(manifestPath, []string{"linear"}, ExportOptions{ReadOnly: true}); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	info, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("stat manifest: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("manifest perm = %o, want 0600", perm)
	}

	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	assertValidMcpgwV5(t, raw)
	if !strings.Contains(string(raw), `"--read-only"`) {
		t.Errorf("expected --read-only in args:\n%s", raw)
	}

	// Invalid identifier must be rejected.
	if _, err := RenderYAML([]string{"bad-name"}, ExportOptions{}); err == nil {
		t.Fatalf("expected error for invalid identifier bad-name")
	}
}
