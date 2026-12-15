# `oactl`

Standalone Go binary (`CGO_ENABLED=0`) for OAuth 2.1 lifecycle management and unified Model Context Protocol (MCP), OpenAPI 3.0/3.1, and GraphQL bridging, designed to compose with [`mcpgw`](https://github.com/coreaiutils/mcp-gateway) (`v5.0`) and [`opq`](https://github.com/coreaiutils/opq) (`>= 1.5.1`).

## Architecture & Data Flow

```text
mcpgw / MCP client ──(stdio / http)──▶ oactl serve <conn> [supervisor: no token in RAM]
                                             │  HTTP + 256-bit X-Oactl-Nonce (UDS 0600)
                                             ▼
                                       opq exec ──▶ oactl _auth-proxy (memguard) ──(HTTPS)──▶ Upstream
                                             │
                                       (expiry / 401 + flock)
                                             ▼
                                       opq exec ──▶ oactl _internal-refresh ──▶ OAuth 2.1 AS ──▶ opq set --ttl
```

All credentials stay inside `opq` (OS keyring: D-Bus Secret Service on Linux or Apple Keychain on macOS). `oactl serve <conn>` never loads plaintext tokens into the supervisor process; it lazily starts an isolated `_auth-proxy` subprocess under `opq exec` listening on a `0600` Unix Domain Socket (UDS) authenticated with a 256-bit nonce passed over `stdin`.

### XDG Filesystem Layout

`oactl` respects `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME`:

- `~/.config/oactl/connections.yaml` (`0600`) — declarative connection definitions (zero secrets; fail-closed YAML validation).
- `~/.local/state/oactl/meta/<conn>.json` (`0600`) — non-secret OAuth metadata (endpoints, client ID, granted scopes, monotonic generation counter, `invalid_grant` cooldown).
- `~/.local/state/oactl/locks/<conn>.lock` — cross-process `flock` for serialized refresh-token rotation.
- `~/.local/state/oactl/run/<pid>-<gen>-<seq>.sock` (`0600` in `0700` dir) — ephemeral `_auth-proxy` UDS sockets.
- `~/.cache/oactl/catalog/` — precompiled OpenAPI Intermediate Representation (`<conn>.json`), GraphQL Schema Definition Language (`<conn>.sdl`), and Remote MCP tool catalog cache (`<conn>.mcp.json`).

## Prerequisites, Build & Install

- **Go 1.27+** to build from source (`CGO_ENABLED=0` static binary; cross-compiles to `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `darwin/amd64`).
- **[`opq`](https://github.com/coreaiutils/opq) `>= 1.5.1`** on `PATH` (or via `--opq-bin` / `OACTL_OPQ_BIN`).
- **[`mcpgw`](https://github.com/coreaiutils/mcp-gateway) `v5.0`** (optional, for Code-Mode gateway composition).

```bash
# Install via Homebrew (macOS & Linux):
brew install --cask coreaiutils/tap/oactl

# Or build from source:
make build          # builds ./bin/oactl (CGO_ENABLED=0, stripped)
make install        # installs into GOBIN / GOPATH/bin (or: install -m 0755 ./bin/oactl ~/.local/bin/oactl)
# Cross-compile for Apple Silicon macOS:
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ./bin/oactl-darwin-arm64 ./cmd/oactl
```

## Quick Start

```bash
# 1. Verify opq >= 1.5.1, OS keyring, mcpgw, and clean stale sockets
oactl doctor

# 2. Register connections (Remote MCP, OpenAPI 3.0/3.1, GraphQL)
oactl add cloudflare --kind mcp --url https://mcp.cloudflare.com/mcp --auth oauth2
oactl add stripe --kind openapi --url https://api.stripe.com --spec ./stripe-openapi.yaml --auth bearer --include-tags customers,invoices
oactl add github_gql --kind graphql --url https://api.github.com/graphql --auth bearer

# 3. Authenticate (tokens stored in opq; --flow api-key reads a static secret from stdin or terminal prompt — terminal echo is not suppressed, so prefer piping via stdin)
oactl login cloudflare                     # OAuth 2.1 Proof Key for Code Exchange (PKCE) via loopback browser
oactl login stripe --flow api-key          # stores static Bearer secret in opq (oactl.stripe.static_secret)

# 4. Precompile OpenAPI Intermediate Representation (IR) / GraphQL SDL / MCP tool catalogs
oactl schema refresh stripe
oactl schema refresh github_gql

# 5. Inspect status (opq info --json is Single Source of Truth) and test a tool call
oactl status --json
oactl call stripe list_customers --arg limit=5 --json

# 6. Export into mcpgw v5.0 manifest (preserves comments and manual policy overrides)
oactl export mcpgw --stdout
oactl export mcpgw --write --manifest ~/.mcp_gateway/gateway_manifest.yaml
```

## CLI Reference

Global flags on all commands: `-v`/`--verbose` (debug logs to `stderr`), `--version`, `--opq-bin` (env `OACTL_OPQ_BIN`, default `opq`).

| Command | Purpose |
| :--- | :--- |
| `oactl add <name>` | Register a connection (`--kind mcp\|openapi\|graphql`, `--url`, `--spec`, `--sdl`, `--operations-dir`, `--auth`, `--flow`, OpenAPI filters). |
| `oactl remove <name>` | Remove a connection from `connections.yaml` (`--revoke`, `--purge` for `opq` secrets). |
| `oactl login <name>` | Run OAuth 2.1 (`--flow auto\|pkce\|device\|client-credentials`) or store a static secret (`--flow api-key`, reads from `stdin` or terminal prompt without echo suppression; prefer piping via `stdin`); supports `--scope`, `--no-browser`, `--manual-callback`. |
| `oactl logout <name>` | Best-effort OAuth 2.0 Token Revocation (RFC 7009) + `opq revoke` (or `opq delete` with `--purge`) + clear `meta/<conn>.json`. |
| `oactl refresh <name>` | Force OAuth token refresh through `flock` + `opq` (`--force`). |
| `oactl status [name]` | Show connection state, expiry, and `opq info --json` status (`--json`). |
| `oactl schema refresh\|tools <name>` | Refresh cached OpenAPI IR, GraphQL SDL, or MCP tool catalog; list compiled tools (`--json`). |
| `oactl serve <name>` | Serve a single connection as an MCP server (`--transport stdio\|http\|http:<addr>`, `--read-only`). No `--all` flag by design. |
| `oactl call <name> <tool>` | Invoke any MCP, OpenAPI, or GraphQL tool directly from the shell (`--arg k=v`, `--input -`, `--json`). |
| `oactl exec <name> -- <cmd> [args...]` | Ensure a fresh token, then delegate to `opq exec --env <VAR>=oactl.<name>.<key> -- <cmd>` (`--env` defaults to `OACTL_ACCESS_TOKEN` for OAuth2 or `OACTL_STATIC_SECRET` for static auth). |
| `oactl export mcpgw [names...]` | Emit `mcpgw` v5.0 YAML (`--stdout` default) or merge into `~/.mcp_gateway/gateway_manifest.yaml` (`--write`, `--manifest`, `--command`, `--read-only`, `--idle-timeout`, `--startup-timeout`). |
| `oactl doctor` | Validate `opq >= 1.5.1`, OS keyring health, `mcpgw`, config, clean stale sockets (`--live`, `--json`). |
| `oactl completion <bash\|zsh\|fish>` | Print shell completion script. |

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | Operational / runtime error |
| `2` | Usage or configuration error |
| `3` | Authentication required, expired, or revoked (`oactl login <conn>`) |
| `4` | Insufficient scope or forbidden (`oactl login <conn> --scope "..."`) |

`oactl exec` propagates the wrapped child process's exact exit code when the child fails.

## Security Invariants, Trust Boundaries & Known Limitations

- **Zero secrets in config, state, or argv:** `connections.yaml` rejects unknown keys and secret-like fields fail-closed; `meta/<conn>.json` holds only non-secret OAuth metadata.
- **Process isolation & trust boundary:** The `oactl serve` supervisor never reads plaintext tokens. `_auth-proxy` and `_internal-refresh` run inside `opq exec`, load tokens into `memguard.LockedBuffer`, call `os.Unsetenv`, and bind `0600` UDS sockets with a 256-bit `stdin` nonce verified in constant time (stripped before forwarding). `oactl login` transiently handles plaintext during interactive OAuth exchange or static-secret entry. Same-UID isolation protects against cross-user access and accidental leakage into LLM context, config files, and logs — not against a compromised same-UID process with `ptrace` or direct `opq` access.
- **Unauthenticated HTTP transport warning:** `oactl serve <name> --transport http` (or `http:<addr>`, default `127.0.0.1:8080`) serves Streamable HTTP MCP with **no inbound authentication or TLS**. Keep it bound to loopback (`127.0.0.1`) or place an authenticated TLS reverse proxy in front of it.
- **Response scrubbing & redirect limits:** `_auth-proxy` caps responses at `10 MiB`, enforces same-origin host allowlisting (blocking cross-origin redirects such as external CDN/S3 redirects so `Authorization` is never forwarded), and scrubs raw token bytes across chunk boundaries on all `4xx`/`5xx` responses and text/JSON/XML/GraphQL/form bodies (binary `2xx`/`3xx` payloads and response headers are not scrubbed).
- **Safe token rotation & failure modes:** Refresh token rotation uses `flock(LOCK_EX|LOCK_NB)` and commits rotated `refresh_token` first, then `access_token --ttl`, then `meta/<conn>.json` `generation++`, with a 30-second negative cooldown on `invalid_grant` to prevent IdP thundering herds. Reactive `401` retry replays request bodies `<= 4 MiB` at most once (larger/streaming bodies return `401` directly); hot-swap drains active HTTP requests for up to `30s` and idle SSE streams for `5s`.
- **Headless / SSH environments:** On Linux without an unlocked D-Bus Secret Service session, `opq` keyring calls fail (`oactl doctor` reports this). For browserless OAuth login, pass `--no-browser --manual-callback` or `--flow device`.
- **Protocol safety:** OpenAPI compilation caches resolved IR JSON (`< 5 ms` hot load without re-parsing specs) and rejects path traversal (`..`, `/`, `%2f`); GraphQL `query` enforces read-only AST validation via `gqlparser/v2` (`mutate` requires explicit `allow_raw_mutation: true`).

For an optional Linux/macOS system tray companion covering `oactl`, `mcpgw`, and `opq`, see [`mcptray`](https://github.com/coreaiutils/mcptray).

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
make build
```
