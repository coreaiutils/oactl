package mcpgw

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/coreaiutils/oactl/internal/config"
)

const (
	// ManifestVersion is the target mcpgw manifest schema version.
	ManifestVersion = "5.0"

	// DefaultCommand is the default oactl binary name written to mcpgw entries.
	DefaultCommand = "oactl"

	// DefaultIdleTimeout matches mcpgw's default stdio idle reaper timeout.
	DefaultIdleTimeout = "5m0s"

	// DefaultStartupTimeout matches mcpgw's default stdio initialize timeout.
	DefaultStartupTimeout = "15s"
)

// ExportOptions customizes the mcpgw v5.0 YAML export.
type ExportOptions struct {
	Command        string // Defaults to "oactl"
	ReadOnly       bool   // When true, appends "--read-only" to args
	IdleTimeout    string // Defaults to "5m0s"
	StartupTimeout string // Defaults to "15s"
}

func (o ExportOptions) normalized() ExportOptions {
	if strings.TrimSpace(o.Command) == "" {
		o.Command = DefaultCommand
	}
	if strings.TrimSpace(o.IdleTimeout) == "" {
		o.IdleTimeout = DefaultIdleTimeout
	}
	if strings.TrimSpace(o.StartupTimeout) == "" {
		o.StartupTimeout = DefaultStartupTimeout
	}
	return o
}

// DefaultManifestPath returns ~/.mcp_gateway/gateway_manifest.yaml.
func DefaultManifestPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mcp_gateway", "gateway_manifest.yaml"), nil
}

// RenderYAML renders a standalone mcpgw v5.0 YAML document containing the requested
// connection names as stdio upstream_servers entries.
func RenderYAML(names []string, opts ExportOptions) ([]byte, error) {
	return MergeYAML(nil, names, opts)
}

// MergeYAML merges the requested oactl connections into an existing mcpgw YAML document
// using yaml.Node so all existing comments, unrelated servers, and manual overrides
// (policy, deny_tools, read_only_tools, mutating_tools, cache_ttl, max_restarts, etc.)
// are preserved untouched.
func MergeYAML(existing []byte, names []string, opts ExportOptions) ([]byte, error) {
	sortedNames, err := validateAndSortNames(names)
	if err != nil {
		return nil, err
	}
	opts = opts.normalized()

	var doc yaml.Node
	if len(bytes.TrimSpace(existing)) > 0 {
		if err := yaml.Unmarshal(existing, &doc); err != nil {
			return nil, fmt.Errorf("parse existing mcpgw manifest: %w", err)
		}
	}

	root := ensureRootMapping(&doc)
	if root == nil {
		return nil, errors.New("existing mcpgw manifest root must be a YAML mapping")
	}

	// Ensure version is set on new manifests without clobbering an existing version.
	if findMapValue(root, "version") == nil {
		prependMapEntry(root, scalarNode("version"), quotedScalarNode(ManifestVersion))
	}

	upstreams := findMapValue(root, "upstream_servers")
	if upstreams == nil {
		upstreams = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(root, "upstream_servers", upstreams)
	}
	if upstreams.Kind != yaml.MappingNode {
		return nil, errors.New("mcpgw manifest upstream_servers must be a YAML mapping")
	}

	for _, name := range sortedNames {
		srvNode := findMapValue(upstreams, name)
		if srvNode == nil {
			srvNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setMapValue(upstreams, name, srvNode)
		}
		if srvNode.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("mcpgw manifest upstream_servers.%s must be a YAML mapping", name)
		}
		mergeServerNode(srvNode, name, opts)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode mcpgw manifest: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close yaml encoder: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteManifest reads the existing manifest at path (if any), merges the requested
// connections preserving comments and manual overrides, and atomically writes the
// updated manifest with 0600 permissions (tmp + fsync + rename).
func WriteManifest(path string, names []string, opts ExportOptions) error {
	var existing []byte
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read mcpgw manifest %q: %w", path, err)
		}
	} else {
		existing = data
	}

	merged, err := MergeYAML(existing, names, opts)
	if err != nil {
		return err
	}

	return writeFileAtomic(path, merged, 0o600)
}

func mergeServerNode(srv *yaml.Node, connName string, opts ExportOptions) {
	args := []string{"serve", connName}
	if opts.ReadOnly {
		args = append(args, "--read-only")
	}

	// Update managed launch fields in place while preserving any comments on those nodes.
	setScalarPreservingComments(srv, "transport", "stdio")
	setScalarPreservingComments(srv, "mode", "live")
	setScalarPreservingComments(srv, "command", opts.Command)
	setFlowStringListPreservingComments(srv, "args", args)

	// Only set default timeouts when not already manually configured.
	if findMapValue(srv, "idle_timeout") == nil {
		setMapValue(srv, "idle_timeout", scalarNode(opts.IdleTimeout))
	}
	if findMapValue(srv, "startup_timeout") == nil {
		setMapValue(srv, "startup_timeout", scalarNode(opts.StartupTimeout))
	}
}

func validateAndSortNames(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("at least one connection name is required for mcpgw export")
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if !config.IsValidIdentifier(name) {
			return nil, fmt.Errorf("invalid mcpgw server identifier %q (must match %s)", name, config.ValidIdentifier.String())
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func ensureRootMapping(doc *yaml.Node) *yaml.Node {
	if doc.Kind == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{root}
		return root
	}
	if doc.Kind == yaml.DocumentNode {
		if len(doc.Content) == 0 {
			root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			doc.Content = []*yaml.Node{root}
			return root
		}
		if doc.Content[0].Kind == yaml.MappingNode {
			return doc.Content[0]
		}
		return nil
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

func findMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func setMapValue(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, scalarNode(key), val)
}

func prependMapEntry(m *yaml.Node, key, val *yaml.Node) {
	m.Content = append([]*yaml.Node{key, val}, m.Content...)
}

func setScalarPreservingComments(m *yaml.Node, key, value string) {
	if existing := findMapValue(m, key); existing != nil {
		existing.Kind = yaml.ScalarNode
		existing.Tag = "!!str"
		existing.Style = 0
		existing.Value = value
		existing.Content = nil
		return
	}
	setMapValue(m, key, scalarNode(value))
}

func setFlowStringListPreservingComments(m *yaml.Node, key string, items []string) {
	seq := &yaml.Node{
		Kind:  yaml.SequenceNode,
		Tag:   "!!seq",
		Style: yaml.FlowStyle,
	}
	for _, item := range items {
		seq.Content = append(seq.Content, quotedScalarNode(item))
	}
	if existing := findMapValue(m, key); existing != nil {
		seq.HeadComment = existing.HeadComment
		seq.LineComment = existing.LineComment
		seq.FootComment = existing.FootComment
		*existing = *seq
		return
	}
	setMapValue(m, key, seq)
}

func scalarNode(v string) *yaml.Node {
	return &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: v,
	}
}

func quotedScalarNode(v string) *yaml.Node {
	return &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Style: yaml.DoubleQuotedStyle,
		Value: v,
	}
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create manifest directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".oactl-mcpgw-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp manifest: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp manifest: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp manifest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp manifest: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename temp manifest to %q: %w", target, err)
	}
	cleanup = false
	return nil
}
