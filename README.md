# `oactl`

Single static Go binary (`CGO_ENABLED=0`) that manages OAuth 2.1 authentication and exposes Remote MCP servers, OpenAPI 3.0/3.1 APIs, and GraphQL endpoints as `stdio` (or Streamable HTTP) MCP servers pluggable directly into [`mcpgw`](https://github.com/alexrios/mcp-gateway) v5.0.

All credentials stay inside [`opq`](https://github.com/alexrios/opaque) (`>= 1.5.1`). The `oactl serve <conn>` supervisor never loads plaintext tokens into memory: every authenticated request passes through an isolated `_auth-proxy` subprocess launched under `opq exec`, listening on a `0600` Unix domain socket authenticated with an ephemeral 256-bit `stdin` nonce.

## Build & Install

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ./bin/oactl ./cmd/oactl
# or via Makefile:
make build
```

## Quick Start

```bash
# 1. Verify opq >= 1.5.1, keyring/D-Bus health, and local state
oactl doctor

# 2. Register a connection (mcp | openapi | graphql)
oactl add stripe \
  --kind openapi \
  --url https://api.stripe.com \
  --spec ./stripe-openapi.yaml \
  --auth bearer

# 3. Authenticate (OAuth 2.1 PKCE / Device / Client Credentials, or static secret)
oactl login stripe --flow api-key

# 4. Pre-compile OpenAPI IR (or cache GraphQL SDL / MCP tool catalog)
oactl schema refresh stripe
oactl schema tools stripe --json

# 5. Inspect status (SSOT: opq info --json + non-secret meta/<conn>.json)
oactl status --json

# 6. Export to mcpgw v5.0 gateway_manifest.yaml (preserves comments & manual overrides)
oactl export mcpgw stripe --stdout
oactl export mcpgw stripe --write --manifest ~/.mcp_gateway/gateway_manifest.yaml
```

## Commands

| Command | Purpose |
| :--- | :--- |
| `oactl add <name>` | Add or update a connection in `~/.config/oactl/connections.yaml` (zero secrets). |
| `oactl remove <name>` | Remove a connection (`--revoke`, `--purge`). |
| `oactl login <name>` | Authenticate via `--flow auto\|pkce\|device\|client-credentials\|api-key` (`--scope`, `--no-browser`, `--manual-callback`). |
| `oactl logout <name>` | Best-effort RFC 7009 revocation + `opq revoke` (or `delete` with `--purge`) + clear metadata. |
| `oactl refresh <name>` | Refresh OAuth 2.1 tokens under cross-process `flock` (`--force`). |
| `oactl status [name]` | Show connection metadata and `opq info --json` token state (`--json`). |
| `oactl schema refresh <name>` | Compile OpenAPI 3.0/3.1 IR, refresh GraphQL SDL, or cache MCP tools (`--json`). |
| `oactl schema tools <name>` | List exposed MCP tools and annotations (`--json`). |
| `oactl serve <name>` | Serve a single connection over `--transport stdio\|http` (`--read-only`). Cleans stale UDS sockets on startup. |
| `oactl call <name> <tool>` | Invoke a single MCP tool (`--arg k=v`, `--input -`, `--json`). |
| `oactl exec <name> -- <cmd>` | Ensure a fresh token and run `<cmd>` via `opq exec --env <VAR>=oactl.<name>.<key>`. |
| `oactl export mcpgw [names...]` | Emit mcpgw v5.0 YAML (`--stdout` default, or `--write --manifest ...`). |
| `oactl doctor` | Validate `opq >= 1.5.1`, keyring/D-Bus, `mcpgw`, stale sockets, config, tokens, and caches (`--live`, `--json`). |
| `oactl completion <bash\|zsh\|fish>` | Print shell completion script. |

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | Runtime / operational error |
| `2` | CLI usage or configuration validation error |
| `3` | Authentication missing, expired, or `invalid_grant` (run `oactl login <conn>`) |
| `4` | Insufficient OAuth scope / forbidden (`403 insufficient_scope`) |

## Security Invariants

- **Zero plaintext in config/state/argv:** `connections.yaml` and `meta/<conn>.json` (`0600`) store only non-secret metadata; tokens live exclusively in `opq` under `oactl.<conn>.{access_token,refresh_token,client_secret,static_secret}`.
- **Isolated `_auth-proxy`:** launched lazily via `opq exec`, reads a 256-bit hex nonce from `stdin`, unsets env vars into a `memguard.LockedBuffer`, enforces constant-time nonce validation, host allowlist, same-origin redirects, `10 MiB` response cap, and streaming token scrubbing across chunk boundaries.
- **Safe OAuth 2.1 refresh rotation:** cross-process `flock(LOCK_EX|LOCK_NB)` + strict commit order (`refresh_token` first, then `access_token --ttl`, then atomic `meta` generation increment) + 30s negative cooldown on `invalid_grant`.
- **Per-server isolation in `mcpgw`:** `oactl serve` intentionally serves one connection per process (no `--all` flag) so `mcpgw` preserves per-server `policy`, `deny_tools`, and cache invalidation.

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ./bin/oactl ./cmd/oactl
```
