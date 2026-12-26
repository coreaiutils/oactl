package main

import (
	"fmt"
)

// CompletionCmd emits shell completion scripts for bash, zsh, or fish.
type CompletionCmd struct {
	Shell string `arg:"" enum:"bash,zsh,fish" help:"Target shell: bash, zsh, or fish."`
}

func (c *CompletionCmd) Run(app *AppContext) error {
	switch c.Shell {
	case "bash":
		_, err := fmt.Fprint(app.Stdout, bashCompletion)
		return err
	case "zsh":
		_, err := fmt.Fprint(app.Stdout, zshCompletion)
		return err
	case "fish":
		_, err := fmt.Fprint(app.Stdout, fishCompletion)
		return err
	}
	return usageErr(fmt.Errorf("unsupported shell %q (want bash, zsh, or fish)", c.Shell))
}

const bashCompletion = `_oactl_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="add remove login logout refresh status schema serve call exec export doctor completion"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  if [[ ${COMP_CWORD} -eq 2 ]]; then
    case "${COMP_WORDS[1]}" in
      schema)
        COMPREPLY=( $(compgen -W "refresh tools" -- "${cur}") )
        ;;
      export)
        COMPREPLY=( $(compgen -W "mcpgw" -- "${cur}") )
        ;;
      completion)
        COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
        ;;
    esac
  fi
}
complete -F _oactl_completions oactl
`

const zshCompletion = `#compdef oactl

_oactl() {
  local -a commands
  commands=(
    'add:Add or update a connection'
    'remove:Remove a connection'
    'login:Authenticate a connection'
    'logout:Revoke and clear credentials'
    'refresh:Refresh OAuth 2.1 tokens'
    'status:Show connection and token status'
    'schema:Refresh or inspect tool schemas'
    'serve:Expose a connection as an MCP server'
    'call:Invoke a single MCP tool'
    'exec:Ensure fresh token and run via opq exec'
    'export:Export connection definitions'
    'doctor:Validate runtime dependencies and state'
    'completion:Generate shell completion scripts'
  )
  _arguments '1: :->cmds' '*::arg:->args'
  case $state in
    cmds)
      _describe 'command' commands
      ;;
    args)
      case $line[1] in
        schema) _values 'subcommand' refresh tools ;;
        export) _values 'subcommand' mcpgw ;;
        completion) _values 'shell' bash zsh fish ;;
      esac
      ;;
  esac
}

compdef _oactl oactl
`

const fishCompletion = `complete -c oactl -f
complete -c oactl -n "__fish_use_subcommand" -a "add remove login logout refresh status schema serve call exec export doctor completion"
complete -c oactl -n "__fish_seen_subcommand_from schema" -a "refresh tools"
complete -c oactl -n "__fish_seen_subcommand_from export" -a "mcpgw"
complete -c oactl -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
`
