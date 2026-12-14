package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// CallCmd invokes a single MCP tool on a configured connection.
type CallCmd struct {
	Name  string   `arg:"" help:"Connection identifier."`
	Tool  string   `arg:"" help:"Tool name to invoke."`
	Arg   []string `name:"arg" help:"Tool argument as key=value (value parsed as JSON if valid, else string). Repeatable."`
	Input string   `help:"Read JSON object arguments from file path or '-' for stdin."`
	JSON  bool     `help:"Emit full MCP CallToolResult as JSON."`
}

func (c *CallCmd) Run(app *AppContext) error {
	_, conn, err := loadConfigAndConn(app, c.Name)
	if err != nil {
		return err
	}

	args, err := c.parseArgs(app.Stdin)
	if err != nil {
		return usageErr(err)
	}

	b, closeBridge, err := buildBridge(app, c.Name, conn)
	if err != nil {
		return err
	}
	defer closeBridge()

	res, err := b.CallTool(app.Ctx, c.Tool, args)
	if err != nil {
		return err
	}

	if c.JSON {
		if err := writeJSON(app.Stdout, res); err != nil {
			return err
		}
	} else {
		for _, content := range res.Content {
			switch ct := content.(type) {
			case *mcp.TextContent:
				fmt.Fprintln(app.Stdout, ct.Text)
			case *mcp.EmbeddedResource:
				if ct.Resource != nil {
					if ct.Resource.Text != "" {
						fmt.Fprintln(app.Stdout, ct.Resource.Text)
					} else {
						fmt.Fprintf(app.Stdout, "[binary resource %s (%s, %d bytes)]\n",
							ct.Resource.URI, ct.Resource.MIMEType, len(ct.Resource.Blob))
					}
				}
			default:
				raw, _ := json.Marshal(content)
				fmt.Fprintln(app.Stdout, string(raw))
			}
		}
	}

	if res != nil && res.IsError {
		return classifyToolErrorResult(res)
	}
	return nil
}

func (c *CallCmd) parseArgs(stdin io.Reader) (map[string]any, error) {
	args := make(map[string]any)

	if strings.TrimSpace(c.Input) != "" {
		var raw []byte
		var err error
		if c.Input == "-" {
			if stdin == nil {
				stdin = os.Stdin
			}
			raw, err = io.ReadAll(io.LimitReader(stdin, 4<<20))
		} else {
			raw, err = os.ReadFile(c.Input)
		}
		if err != nil {
			return nil, fmt.Errorf("read --input %q: %w", c.Input, err)
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &args); err != nil {
				return nil, fmt.Errorf("parse --input JSON: %w", err)
			}
		}
	}

	for _, kv := range c.Arg {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --arg %q: expected key=value", kv)
		}
		args[strings.TrimSpace(k)] = parseArgValue(v)
	}
	return args, nil
}

func parseArgValue(raw string) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Parse JSON literals (numbers, booleans, arrays, objects, null); otherwise keep string.
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
		return v
	}
	return raw
}

func classifyToolErrorResult(res *mcp.CallToolResult) error {
	var msg strings.Builder
	for _, content := range res.Content {
		if tc, ok := content.(*mcp.TextContent); ok {
			if msg.Len() > 0 {
				msg.WriteByte(' ')
			}
			msg.WriteString(tc.Text)
		}
	}
	text := strings.ToLower(msg.String())
	if strings.Contains(text, "insufficient_scope") {
		return forbiddenErr(errors.New(msg.String()))
	}
	if strings.Contains(text, "reauth_required") || strings.Contains(text, "invalid_grant") {
		return authErr(errors.New(msg.String()))
	}
	return &exitError{code: ExitError, err: errors.New(msg.String()), silent: true}
}
