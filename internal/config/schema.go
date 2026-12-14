package config

import (
	"os"
	"path/filepath"
	"regexp"
)

const (
	// CurrentVersion is the current connections.yaml schema version.
	CurrentVersion = "1"

	// DefaultMaxTools is the default upper bound on compiled OpenAPI tools per connection.
	DefaultMaxTools = 100

	// DefaultMaxResponseBytes is the default cap on upstream response bodies (10 MiB).
	DefaultMaxResponseBytes = 10 * 1024 * 1024
)

// Connection kinds.
const (
	KindMCP     = "mcp"
	KindOpenAPI = "openapi"
	KindGraphQL = "graphql"
)

// MCP transports.
const (
	TransportHTTP = "http"
	TransportSSE  = "sse"
)

// Auth types.
const (
	AuthNone   = "none"
	AuthOAuth2 = "oauth2"
	AuthBearer = "bearer"
	AuthAPIKey = "api_key"
	AuthBasic  = "basic"
)

// OAuth / login flows.
const (
	FlowAuto              = "auto"
	FlowPKCE              = "pkce"
	FlowDevice            = "device"
	FlowClientCredentials = "client-credentials"
	FlowAPIKey            = "api-key"
)

// ValidIdentifier enforces strict identifier allowlisting compatible with both
// mcpgw JS proxy namespaces and opq secret names.
var ValidIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// IsValidIdentifier reports whether s matches ValidIdentifier.
func IsValidIdentifier(s string) bool {
	return ValidIdentifier.MatchString(s)
}

// Config is the root schema of ~/.config/oactl/connections.yaml.
// It contains zero secrets; all credentials live in opq.
type Config struct {
	Version     string                 `yaml:"version" json:"version"`
	Connections map[string]*Connection `yaml:"connections" json:"connections"`
}

// Connection describes a single upstream MCP, OpenAPI, or GraphQL service.
type Connection struct {
	Kind      string `yaml:"kind" json:"kind"`
	URL       string `yaml:"url" json:"url"`
	Transport string `yaml:"transport,omitempty" json:"transport,omitempty"`

	// OpenAPI fields.
	Spec           string   `yaml:"spec,omitempty" json:"spec,omitempty"`
	IncludeTags    []string `yaml:"include_tags,omitempty" json:"include_tags,omitempty"`
	ExcludeTags    []string `yaml:"exclude_tags,omitempty" json:"exclude_tags,omitempty"`
	IncludePaths   []string `yaml:"include_paths,omitempty" json:"include_paths,omitempty"`
	ExcludePaths   []string `yaml:"exclude_paths,omitempty" json:"exclude_paths,omitempty"`
	IncludeMethods []string `yaml:"include_methods,omitempty" json:"include_methods,omitempty"`
	DenyOps        []string `yaml:"deny_ops,omitempty" json:"deny_ops,omitempty"`
	ReadOnlyOps    []string `yaml:"read_only_ops,omitempty" json:"read_only_ops,omitempty"`
	MaxTools       int      `yaml:"max_tools,omitempty" json:"max_tools,omitempty"`

	// GraphQL fields.
	SDL              string `yaml:"sdl,omitempty" json:"sdl,omitempty"`
	OperationsDir    string `yaml:"operations_dir,omitempty" json:"operations_dir,omitempty"`
	AllowRawMutation bool   `yaml:"allow_raw_mutation,omitempty" json:"allow_raw_mutation,omitempty"`

	// Auth holds non-secret authentication metadata.
	Auth *AuthConfig `yaml:"auth,omitempty" json:"auth,omitempty"`

	// MaxResponseBytes caps upstream HTTP response bodies (defaults to 10 MiB).
	MaxResponseBytes int64 `yaml:"max_response_bytes,omitempty" json:"max_response_bytes,omitempty"`
}

// AuthConfig holds non-secret authentication configuration for a connection.
// Secret values (tokens, client_secret, API keys, passwords) are never stored here.
type AuthConfig struct {
	Type              string   `yaml:"type,omitempty" json:"type,omitempty"`
	Flow              string   `yaml:"flow,omitempty" json:"flow,omitempty"`
	Issuer            string   `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	ClientID          string   `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientMetadataURL string   `yaml:"client_metadata_url,omitempty" json:"client_metadata_url,omitempty"`
	Scopes            []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	Resource          string   `yaml:"resource,omitempty" json:"resource,omitempty"`
	APIKeyIn          string   `yaml:"api_key_in,omitempty" json:"api_key_in,omitempty"`
	APIKeyName        string   `yaml:"api_key_name,omitempty" json:"api_key_name,omitempty"`
	BasicUsername     string   `yaml:"basic_username,omitempty" json:"basic_username,omitempty"`
}

// EffectiveAuthType returns the normalized auth type, defaulting to AuthNone.
func (c *Connection) EffectiveAuthType() string {
	if c == nil || c.Auth == nil || c.Auth.Type == "" {
		return AuthNone
	}
	return c.Auth.Type
}

// EffectiveMaxResponseBytes returns MaxResponseBytes or DefaultMaxResponseBytes.
func (c *Connection) EffectiveMaxResponseBytes() int64 {
	if c == nil || c.MaxResponseBytes <= 0 {
		return DefaultMaxResponseBytes
	}
	return c.MaxResponseBytes
}

// EffectiveMaxTools returns MaxTools or DefaultMaxTools.
func (c *Connection) EffectiveMaxTools() int {
	if c == nil || c.MaxTools <= 0 {
		return DefaultMaxTools
	}
	return c.MaxTools
}

// Paths holds the resolved XDG directories used by oactl.
type Paths struct {
	ConfigDir string
	StateDir  string
	CacheDir  string
}

// DefaultPaths resolves XDG Base Directory paths for oactl.
func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	return Paths{
		ConfigDir: xdgDir("XDG_CONFIG_HOME", filepath.Join(home, ".config"), "oactl"),
		StateDir:  xdgDir("XDG_STATE_HOME", filepath.Join(home, ".local", "state"), "oactl"),
		CacheDir:  xdgDir("XDG_CACHE_HOME", filepath.Join(home, ".cache"), "oactl"),
	}, nil
}

func xdgDir(envKey, fallbackBase, app string) string {
	if v := os.Getenv(envKey); v != "" && filepath.IsAbs(v) {
		return filepath.Join(v, app)
	}
	return filepath.Join(fallbackBase, app)
}

// ConnectionsFile returns the path to connections.yaml.
func (p Paths) ConnectionsFile() string {
	return filepath.Join(p.ConfigDir, "connections.yaml")
}

// RunDir returns the directory for ephemeral UDS sockets.
func (p Paths) RunDir() string {
	return filepath.Join(p.StateDir, "run")
}

// LocksDir returns the directory for cross-process flock files.
func (p Paths) LocksDir() string {
	return filepath.Join(p.StateDir, "locks")
}

// MetaDir returns the directory for non-secret per-connection OAuth metadata JSON files.
func (p Paths) MetaDir() string {
	return filepath.Join(p.StateDir, "meta")
}

// CatalogDir returns the directory for compiled OpenAPI IR, GraphQL SDL, and MCP tool caches.
func (p Paths) CatalogDir() string {
	return filepath.Join(p.CacheDir, "catalog")
}

// MetaPath returns the metadata JSON path for conn.
func (p Paths) MetaPath(conn string) string {
	return filepath.Join(p.MetaDir(), conn+".json")
}

// LockPath returns the flock file path for conn.
func (p Paths) LockPath(conn string) string {
	return filepath.Join(p.LocksDir(), conn+".lock")
}
