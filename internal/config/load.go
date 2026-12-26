package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	allowedTopLevelKeys = map[string]struct{}{
		"version":     {},
		"connections": {},
	}
	allowedConnectionKeys = map[string]struct{}{
		"kind":               {},
		"url":                {},
		"transport":          {},
		"spec":               {},
		"include_tags":       {},
		"exclude_tags":       {},
		"include_paths":      {},
		"exclude_paths":      {},
		"include_methods":    {},
		"deny_ops":           {},
		"read_only_ops":      {},
		"max_tools":          {},
		"sdl":                {},
		"operations_dir":     {},
		"allow_raw_mutation": {},
		"auth":               {},
		"max_response_bytes": {},
	}
	allowedAuthKeys = map[string]struct{}{
		"type":                {},
		"flow":                {},
		"issuer":              {},
		"client_id":           {},
		"client_metadata_url": {},
		"scopes":              {},
		"resource":            {},
		"api_key_in":          {},
		"api_key_name":        {},
		"basic_username":      {},
	}
	forbiddenSecretKeys = map[string]struct{}{
		"secret":         {},
		"client_secret":  {},
		"static_secret":  {},
		"token":          {},
		"access_token":   {},
		"refresh_token":  {},
		"bearer_token":   {},
		"api_key":        {},
		"apikey":         {},
		"password":       {},
		"basic_password": {},
		"authorization":  {},
		"private_key":    {},
	}
)

// Load reads, parses, applies defaults to, and validates a connections.yaml file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return cfg, nil
}

// LoadOrEmpty loads path if it exists, or returns an empty valid Config when
// the file does not exist yet.
func LoadOrEmpty(path string) (*Config, error) {
	cfg, err := Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Config{
				Version:     CurrentVersion,
				Connections: make(map[string]*Connection),
			}, nil
		}
		return nil, err
	}
	return cfg, nil
}

// Parse decodes YAML bytes into a Config with fail-closed unknown-key validation,
// applies defaults, and validates all fields.
func Parse(data []byte) (*Config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("yaml decode: %w", err)
	}
	if err := validateUnknownKeys(&doc); err != nil {
		return nil, err
	}
	var cfg Config
	if doc.Kind != 0 {
		if err := doc.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("yaml decode: %w", err)
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save validates cfg and atomically writes it as 0600 YAML (tmp + fsync + rename).
func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate before save: %w", err)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return fmt.Errorf("yaml encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("yaml encoder close: %w", err)
	}

	if err := WriteFileAtomic(path, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("save config %q: %w", path, err)
	}
	return nil
}

// ApplyDefaults populates safe default values for omitted fields without overwriting
// explicitly provided values.
func (c *Config) ApplyDefaults() {
	if c.Version == "" {
		c.Version = CurrentVersion
	}
	if c.Connections == nil {
		c.Connections = make(map[string]*Connection)
	}
	for _, conn := range c.Connections {
		if conn == nil {
			continue
		}
		if conn.Kind == KindMCP && conn.Transport == "" {
			conn.Transport = TransportHTTP
		}
		if conn.Auth != nil {
			if conn.Auth.Type == "" {
				switch {
				case conn.Auth.Flow == FlowAPIKey || conn.Auth.APIKeyName != "" || conn.Auth.APIKeyIn != "":
					conn.Auth.Type = AuthAPIKey
				case conn.Auth.BasicUsername != "":
					conn.Auth.Type = AuthBasic
				case conn.Auth.Issuer != "" || conn.Auth.ClientID != "" || len(conn.Auth.Scopes) > 0 || conn.Auth.Flow != "":
					conn.Auth.Type = AuthOAuth2
				default:
					conn.Auth.Type = AuthNone
				}
			}
			if conn.Auth.Type == AuthOAuth2 && conn.Auth.Flow == "" {
				conn.Auth.Flow = FlowAuto
			}
			if conn.Auth.Type == AuthAPIKey && conn.Auth.APIKeyIn == "" {
				conn.Auth.APIKeyIn = "header"
			}
		}
	}
}

// Validate checks schema version, connection identifiers, URLs, auth config, and bounds.
func (c *Config) Validate() error {
	var errs []error

	switch c.Version {
	case "", "1", "v1":
	default:
		errs = append(errs, fmt.Errorf("unsupported config version %q (want %q)", c.Version, CurrentVersion))
	}

	for name, conn := range c.Connections {
		if !IsValidIdentifier(name) {
			errs = append(errs, fmt.Errorf("connections.%q: invalid identifier (must match %s)", name, ValidIdentifier.String()))
		}
		if conn == nil {
			errs = append(errs, fmt.Errorf("connections.%s: definition is nil", name))
			continue
		}
		validateConnection(name, conn, &errs)
	}

	return errors.Join(errs...)
}

func validateConnection(name string, conn *Connection, errs *[]error) {
	prefix := "connections." + name

	switch conn.Kind {
	case KindMCP, KindOpenAPI, KindGraphQL:
	default:
		*errs = append(*errs, fmt.Errorf("%s: unsupported kind %q (want mcp, openapi, or graphql)", prefix, conn.Kind))
	}

	if strings.TrimSpace(conn.URL) == "" {
		*errs = append(*errs, fmt.Errorf("%s: url is required", prefix))
	} else if u, err := url.Parse(conn.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		*errs = append(*errs, fmt.Errorf("%s: invalid url %q (must be http:// or https:// with host)", prefix, conn.URL))
	} else if u.User != nil {
		*errs = append(*errs, fmt.Errorf("%s: url must not embed credentials; store secrets in opq", prefix))
	}

	if conn.Kind == KindMCP {
		switch conn.Transport {
		case "", TransportHTTP, TransportSSE:
		default:
			*errs = append(*errs, fmt.Errorf("%s: unsupported transport %q (want http or sse)", prefix, conn.Transport))
		}
	} else if conn.Transport != "" {
		*errs = append(*errs, fmt.Errorf("%s: transport is only valid for kind=mcp", prefix))
	}

	if conn.MaxTools < 0 {
		*errs = append(*errs, fmt.Errorf("%s: max_tools must be non-negative", prefix))
	}
	if conn.MaxResponseBytes < 0 {
		*errs = append(*errs, fmt.Errorf("%s: max_response_bytes must be non-negative", prefix))
	}

	for _, m := range conn.IncludeMethods {
		switch strings.ToUpper(strings.TrimSpace(m)) {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
		default:
			*errs = append(*errs, fmt.Errorf("%s: unsupported HTTP method %q in include_methods", prefix, m))
		}
	}

	if conn.Auth != nil {
		validateAuth(prefix+".auth", conn.Auth, errs)
	}
}

func validateAuth(prefix string, auth *AuthConfig, errs *[]error) {
	switch auth.Type {
	case "", AuthNone, AuthOAuth2, AuthBearer, AuthAPIKey, AuthBasic:
	default:
		*errs = append(*errs, fmt.Errorf("%s: unsupported type %q (want none, oauth2, bearer, api_key, or basic)", prefix, auth.Type))
	}

	switch auth.Flow {
	case "", FlowAuto, FlowPKCE, FlowDevice, FlowClientCredentials, FlowAPIKey:
	default:
		*errs = append(*errs, fmt.Errorf("%s: unsupported flow %q (want auto, pkce, device, client-credentials, or api-key)", prefix, auth.Flow))
	}

	if auth.Issuer != "" {
		if u, err := url.Parse(auth.Issuer); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			*errs = append(*errs, fmt.Errorf("%s: invalid issuer %q", prefix, auth.Issuer))
		} else if u.User != nil {
			*errs = append(*errs, fmt.Errorf("%s: issuer must not embed credentials; store secrets in opq", prefix))
		}
	}
	if auth.ClientMetadataURL != "" {
		if u, err := url.Parse(auth.ClientMetadataURL); err != nil || u.Scheme != "https" || u.Host == "" {
			*errs = append(*errs, fmt.Errorf("%s: client_metadata_url %q must be https", prefix, auth.ClientMetadataURL))
		} else if u.User != nil {
			*errs = append(*errs, fmt.Errorf("%s: client_metadata_url must not embed credentials; store secrets in opq", prefix))
		}
	}
	if auth.Resource != "" {
		if u, err := url.Parse(auth.Resource); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			*errs = append(*errs, fmt.Errorf("%s: invalid resource %q", prefix, auth.Resource))
		} else if u.User != nil {
			*errs = append(*errs, fmt.Errorf("%s: resource must not embed credentials; store secrets in opq", prefix))
		}
	}

	if auth.Type == AuthAPIKey {
		switch auth.APIKeyIn {
		case "", "header", "query":
		default:
			*errs = append(*errs, fmt.Errorf("%s: api_key_in %q must be header or query", prefix, auth.APIKeyIn))
		}
		name := strings.TrimSpace(auth.APIKeyName)
		if name == "" {
			*errs = append(*errs, fmt.Errorf("%s: api_key_name is required when auth.type is api_key", prefix))
		} else if auth.APIKeyIn != "query" && !isValidHeaderName(name) {
			*errs = append(*errs, fmt.Errorf("%s: invalid api_key_name header %q", prefix, auth.APIKeyName))
		}
	}
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func validateMappingKeys(section string, node *yaml.Node, allowed map[string]struct{}, errs *[]error) {
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		k := node.Content[i].Value
		if _, forbidden := forbiddenSecretKeys[strings.ToLower(k)]; forbidden {
			*errs = append(*errs, fmt.Errorf("%s: secret key %q is forbidden in connections.yaml; store credentials in opq", section, k))
			continue
		}
		if _, ok := allowed[k]; !ok {
			*errs = append(*errs, fmt.Errorf("%s: unknown key %q", section, k))
		}
	}
}

func validateUnknownKeys(doc *yaml.Node) error {
	if doc == nil || doc.Kind == 0 {
		return nil
	}
	root := doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil
		}
		root = root.Content[0]
	}
	root = resolveAlias(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}

	var errs []error
	validateMappingKeys("config", root, allowedTopLevelKeys, &errs)

	for i := 0; i+1 < len(root.Content); i += 2 {
		key := root.Content[i].Value
		val := resolveAlias(root.Content[i+1])
		if key != "connections" || val == nil || val.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(val.Content); j += 2 {
			connName := val.Content[j].Value
			connNode := resolveAlias(val.Content[j+1])
			section := "connections." + connName
			validateMappingKeys(section, connNode, allowedConnectionKeys, &errs)
			if connNode != nil && connNode.Kind == yaml.MappingNode {
				for k := 0; k+1 < len(connNode.Content); k += 2 {
					if connNode.Content[k].Value == "auth" {
						validateMappingKeys(section+".auth", connNode.Content[k+1], allowedAuthKeys, &errs)
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}
