package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"

	"github.com/coreaiutils/oactl/internal/config"
)

const introspectionQuery = `query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          type { ...TypeRef }
          defaultValue
        }
        type { ...TypeRef }
        isDeprecated
        deprecationReason
      }
      inputFields {
        name
        description
        type { ...TypeRef }
        defaultValue
      }
      interfaces { ...TypeRef }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
      }
      possibleTypes { ...TypeRef }
    }
  }
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}`

// LoadedSchema holds both the raw SDL text and the parsed gqlparser AST schema.
type LoadedSchema struct {
	SDL    string
	Schema *ast.Schema
}

// LoadOptions configures how a GraphQL schema is loaded and cached.
type LoadOptions struct {
	ConnName         string
	URL              string
	SDLPath          string
	HTTPClient       *http.Client
	CatalogDir       string
	ForceRefresh     bool
	MaxResponseBytes int64
}

// CachePath returns the canonical cached SDL path for a GraphQL connection.
func CachePath(catalogDir, connName string) string {
	return filepath.Join(catalogDir, connName+".sdl")
}

// RefreshSchema forces re-loading the schema from the local SDL file or remote introspection
// endpoint and updates the cached SDL file in CatalogDir.
func RefreshSchema(ctx context.Context, opts LoadOptions) (*LoadedSchema, error) {
	opts.ForceRefresh = true
	return LoadSchema(ctx, opts)
}

// LoadSchema loads a GraphQL schema from a local .graphql SDL file, cached SDL, or remote
// introspection POST, validates it with gqlparser/v2, and caches the SDL when CatalogDir is set.
func LoadSchema(ctx context.Context, opts LoadOptions) (*LoadedSchema, error) {
	cacheFile := ""
	if opts.CatalogDir != "" && opts.ConnName != "" {
		cacheFile = CachePath(opts.CatalogDir, opts.ConnName)
	}

	var sdl string
	var fromCache bool

	switch {
	case strings.TrimSpace(opts.SDLPath) != "":
		raw, err := os.ReadFile(opts.SDLPath)
		if err != nil {
			return nil, fmt.Errorf("read graphql sdl %q: %w", opts.SDLPath, err)
		}
		sdl = string(raw)
	case !opts.ForceRefresh && cacheFile != "":
		if raw, err := os.ReadFile(cacheFile); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			sdl = string(raw)
			fromCache = true
		}
	}

	if sdl == "" {
		if strings.TrimSpace(opts.URL) == "" {
			return nil, errors.New("graphql load schema: either SDLPath or URL is required")
		}
		raw, err := fetchIntrospection(ctx, opts)
		if err != nil {
			return nil, err
		}
		converted, err := IntrospectionToSDL(raw)
		if err != nil {
			return nil, err
		}
		sdl = converted
	}

	parsed, err := ParseSDL(opts.ConnName+".sdl", sdl)
	if err != nil {
		return nil, fmt.Errorf("parse graphql schema %q: %w", opts.ConnName, err)
	}

	if cacheFile != "" && !fromCache {
		if err := writeFileAtomic(cacheFile, []byte(sdl), 0o600); err != nil {
			return nil, fmt.Errorf("cache graphql sdl %q: %w", opts.ConnName, err)
		}
	}

	return &LoadedSchema{
		SDL:    sdl,
		Schema: parsed,
	}, nil
}

// ParseSDL parses a GraphQL SDL document using gqlparser/v2.
func ParseSDL(name, sdl string) (*ast.Schema, error) {
	if strings.TrimSpace(sdl) == "" {
		return nil, errors.New("graphql schema SDL is empty")
	}
	schema, err := gqlparser.LoadSchema(&ast.Source{
		Name:  name,
		Input: sdl,
	})
	if err != nil {
		return nil, err
	}
	return schema, nil
}

func fetchIntrospection(ctx context.Context, opts LoadOptions) ([]byte, error) {
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = config.DefaultMaxResponseBytes
	}

	payload, err := json.Marshal(map[string]any{
		"operationName": "IntrospectionQuery",
		"query":         introspectionQuery,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build introspection request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspection POST %q: %w", opts.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		return nil, fmt.Errorf("read introspection response: %w", err)
	}
	if int64(len(body)) > maxResp {
		return nil, fmt.Errorf("introspection response exceeds max_response_bytes (%d)", maxResp)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("introspection POST %q: HTTP %d: %s", opts.URL, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

type introspectionEnvelope struct {
	Data struct {
		Schema *introspectionSchema `json:"__schema"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

type introspectionSchema struct {
	QueryType        *namedRef           `json:"queryType"`
	MutationType     *namedRef           `json:"mutationType"`
	SubscriptionType *namedRef           `json:"subscriptionType"`
	Types            []introspectionType `json:"types"`
}

type namedRef struct {
	Name string `json:"name"`
}

type introspectionType struct {
	Kind          string                    `json:"kind"`
	Name          string                    `json:"name"`
	Description   string                    `json:"description"`
	Fields        []introspectionField      `json:"fields"`
	InputFields   []introspectionInputValue `json:"inputFields"`
	Interfaces    []introspectionTypeRef    `json:"interfaces"`
	EnumValues    []introspectionEnumValue  `json:"enumValues"`
	PossibleTypes []introspectionTypeRef    `json:"possibleTypes"`
}

type introspectionField struct {
	Name              string                    `json:"name"`
	Description       string                    `json:"description"`
	Args              []introspectionInputValue `json:"args"`
	Type              introspectionTypeRef      `json:"type"`
	IsDeprecated      bool                      `json:"isDeprecated"`
	DeprecationReason string                    `json:"deprecationReason"`
}

type introspectionInputValue struct {
	Name         string               `json:"name"`
	Description  string               `json:"description"`
	Type         introspectionTypeRef `json:"type"`
	DefaultValue *string              `json:"defaultValue"`
}

type introspectionEnumValue struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	IsDeprecated      bool   `json:"isDeprecated"`
	DeprecationReason string `json:"deprecationReason"`
}

type introspectionTypeRef struct {
	Kind   string                `json:"kind"`
	Name   string                `json:"name"`
	OfType *introspectionTypeRef `json:"ofType"`
}

var builtInScalars = map[string]bool{
	"Int":     true,
	"Float":   true,
	"String":  true,
	"Boolean": true,
	"ID":      true,
}

// IntrospectionToSDL converts a GraphQL JSON introspection response into canonical SDL.
func IntrospectionToSDL(raw []byte) (string, error) {
	var env introspectionEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("decode introspection JSON: %w", err)
	}
	if len(env.Errors) > 0 && env.Data.Schema == nil {
		return "", fmt.Errorf("introspection error: %s", env.Errors[0].Message)
	}
	if env.Data.Schema == nil {
		return "", errors.New("introspection response missing data.__schema")
	}

	s := env.Data.Schema
	var b strings.Builder

	// Emit explicit schema block if non-default root type names are used.
	needSchemaBlock := (s.QueryType != nil && s.QueryType.Name != "" && s.QueryType.Name != "Query") ||
		(s.MutationType != nil && s.MutationType.Name != "" && s.MutationType.Name != "Mutation") ||
		(s.SubscriptionType != nil && s.SubscriptionType.Name != "" && s.SubscriptionType.Name != "Subscription")
	if needSchemaBlock {
		b.WriteString("schema {\n")
		if s.QueryType != nil && s.QueryType.Name != "" {
			fmt.Fprintf(&b, "  query: %s\n", s.QueryType.Name)
		}
		if s.MutationType != nil && s.MutationType.Name != "" {
			fmt.Fprintf(&b, "  mutation: %s\n", s.MutationType.Name)
		}
		if s.SubscriptionType != nil && s.SubscriptionType.Name != "" {
			fmt.Fprintf(&b, "  subscription: %s\n", s.SubscriptionType.Name)
		}
		b.WriteString("}\n\n")
	}

	types := append([]introspectionType(nil), s.Types...)
	sort.Slice(types, func(i, j int) bool { return types[i].Name < types[j].Name })

	for _, t := range types {
		if t.Name == "" || strings.HasPrefix(t.Name, "__") {
			continue
		}
		if t.Kind == "SCALAR" && builtInScalars[t.Name] {
			continue
		}
		writeDescription(&b, t.Description, "")

		switch t.Kind {
		case "SCALAR":
			fmt.Fprintf(&b, "scalar %s\n\n", t.Name)
		case "OBJECT", "INTERFACE":
			keyword := "type"
			if t.Kind == "INTERFACE" {
				keyword = "interface"
			}
			fmt.Fprintf(&b, "%s %s", keyword, t.Name)
			if len(t.Interfaces) > 0 {
				ifaces := make([]string, 0, len(t.Interfaces))
				for _, iface := range t.Interfaces {
					if iface.Name != "" {
						ifaces = append(ifaces, iface.Name)
					}
				}
				if len(ifaces) > 0 {
					fmt.Fprintf(&b, " implements %s", strings.Join(ifaces, " & "))
				}
			}
			if len(t.Fields) == 0 {
				b.WriteString("\n\n")
				continue
			}
			b.WriteString(" {\n")
			for _, f := range t.Fields {
				writeDescription(&b, f.Description, "  ")
				fmt.Fprintf(&b, "  %s", f.Name)
				if len(f.Args) > 0 {
					b.WriteByte('(')
					for i, arg := range f.Args {
						if i > 0 {
							b.WriteString(", ")
						}
						fmt.Fprintf(&b, "%s: %s", arg.Name, formatTypeRef(&arg.Type))
						if arg.DefaultValue != nil {
							fmt.Fprintf(&b, " = %s", *arg.DefaultValue)
						}
					}
					b.WriteByte(')')
				}
				fmt.Fprintf(&b, ": %s", formatTypeRef(&f.Type))
				if f.IsDeprecated {
					writeDeprecated(&b, f.DeprecationReason)
				}
				b.WriteByte('\n')
			}
			b.WriteString("}\n\n")
		case "INPUT_OBJECT":
			fmt.Fprintf(&b, "input %s", t.Name)
			if len(t.InputFields) == 0 {
				b.WriteString("\n\n")
				continue
			}
			b.WriteString(" {\n")
			for _, f := range t.InputFields {
				writeDescription(&b, f.Description, "  ")
				fmt.Fprintf(&b, "  %s: %s", f.Name, formatTypeRef(&f.Type))
				if f.DefaultValue != nil {
					fmt.Fprintf(&b, " = %s", *f.DefaultValue)
				}
				b.WriteByte('\n')
			}
			b.WriteString("}\n\n")
		case "ENUM":
			fmt.Fprintf(&b, "enum %s {\n", t.Name)
			for _, v := range t.EnumValues {
				writeDescription(&b, v.Description, "  ")
				fmt.Fprintf(&b, "  %s", v.Name)
				if v.IsDeprecated {
					writeDeprecated(&b, v.DeprecationReason)
				}
				b.WriteByte('\n')
			}
			b.WriteString("}\n\n")
		case "UNION":
			members := make([]string, 0, len(t.PossibleTypes))
			for _, m := range t.PossibleTypes {
				if m.Name != "" {
					members = append(members, m.Name)
				}
			}
			if len(members) > 0 {
				fmt.Fprintf(&b, "union %s = %s\n\n", t.Name, strings.Join(members, " | "))
			} else {
				fmt.Fprintf(&b, "union %s\n\n", t.Name)
			}
		}
	}

	return strings.TrimSpace(b.String()) + "\n", nil
}

func formatTypeRef(ref *introspectionTypeRef) string {
	if ref == nil {
		return "String"
	}
	switch ref.Kind {
	case "NON_NULL":
		return formatTypeRef(ref.OfType) + "!"
	case "LIST":
		return "[" + formatTypeRef(ref.OfType) + "]"
	default:
		if ref.Name != "" {
			return ref.Name
		}
		return "String"
	}
}

func writeDescription(b *strings.Builder, desc, indent string) {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return
	}
	escaped := strings.ReplaceAll(desc, `"""`, `\"""`)
	fmt.Fprintf(b, "%s\"\"\"%s\"\"\"\n", indent, escaped)
}

func writeDeprecated(b *strings.Builder, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		b.WriteString(" @deprecated")
		return
	}
	q, _ := json.Marshal(reason)
	fmt.Fprintf(b, " @deprecated(reason: %s)", string(q))
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".oactl-gql-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
