# oactl

Standalone static Go binary (`CGO_ENABLED=0`) for OAuth 2.1 lifecycle management and unified Model Context Protocol (MCP), OpenAPI 3.0/3.1, and GraphQL bridging. It composes with [`mcpgw`](https://github.com/coreaiutils/mcp-gateway) (`v5.0`) and [`opq`](https://github.com/coreaiutils/opq) (`>= 1.5.1`).

## Architecture & Data Flow

```text
mcpgw / MCP client ──(stdio / http)──▶ oactl serve <conn> [supervisor: AuthTransport]
                                             │  HTTP + 256-bit X-Oactl-Nonce (UDS 0600)
                                             ▼
                                       opq exec ──▶ oactl _auth-proxy (memguard) ──(HTTP/HTTPS)──▶ Upstream
                                             ▲
oactl serve AuthTransport (expiry / 401 + flock + hot-swap)
                                             │
                                             ▼
                                       opq exec ──▶ oactl _internal-refresh ──▶ OAuth 2.1 AS
                                                                                  │
                                                                                  ▼
                                                                      opq set (access_token --ttl;
                                                                               rotated refresh_token)
```

- All credentials live inside `opq` (OS keyring: D-Bus Secret Service on Linux or Apple Keychain on macOS).
- `oactl serve <conn>` and `oactl call <conn>` never load plaintext tokens into the supervisor process. For authenticated connections, the supervisor's `AuthTransport` lazily spawns an isolated `_auth-proxy` subprocess under `opq exec`, listening on a `0600` Unix Domain Socket (UDS) authenticated with a 256-bit nonce passed over `stdin`. Connections with `auth.type: none` bypass `_auth-proxy` and `AuthTransport` in the CLI, using a direct `http.Client` that blocks cross-origin redirects (`CheckSameOrigin`) without initial-request origin checking or transport-level `max_response_bytes` enforcement (OpenAPI and GraphQL bridges enforce `max_response_bytes` inside the bridge; `kind: mcp` does not enforce it under `auth.type: none`).
- On token expiry or HTTP `401` (for `oauth2` connections), the supervisor's `AuthTransport` acquires a cross-process `flock`, runs `opq exec ... oactl _internal-refresh` against the OAuth 2.1 Authorization Server (AS), persists rotated tokens in `opq` (passing `--ttl` for `access_token`), and hot-swaps a replacement `_auth-proxy` before draining the old one.
- `oactl exec <conn> -- <cmd>` delegates credential injection to `opq exec` so plaintext enters only the wrapped child process's environment. `oactl login <conn>` transiently handles plaintext tokens in-process during interactive OAuth exchange or static-secret entry.

### XDG Filesystem Layout

`oactl` follows the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) and honors absolute `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` values (non-absolute values fall back to defaults):

- `~/.config/oactl/connections.yaml` (`0600`) — declarative connection definitions (zero secrets; fail-closed YAML validation).
- `~/.local/state/oactl/meta/<conn>.json` (`0600`) — non-secret OAuth metadata (`issuer`, `token_endpoint`, `revocation_endpoint`, `client_id`, `token_endpoint_auth_method`, `resource`, `granted_scopes`, monotonic `generation`, `invalid_grant_until` cooldown, `updated_at`).
- `~/.local/state/oactl/locks/<conn>.lock` (`0600` in `0700` dir) — cross-process `flock` serializing refresh-token rotation.
- `~/.local/state/oactl/run/<pid>-<gen>-<seq>.sock` (`0600` in `0700` dir) — ephemeral `_auth-proxy` UDS sockets (`<seq>` is a per-process spawn counter). Paths are capped at `103` bytes (`sun_path` OS limit); keep `XDG_STATE_HOME` short on macOS/Linux.
- `~/.cache/oactl/catalog/` — precompiled OpenAPI Intermediate Representation (`<conn>.json`), raw OpenAPI spec cache (`<conn>.spec`, `0600`, for `openapi://<conn>/spec` reads), GraphQL Schema Definition Language (`<conn>.sdl`), and Remote MCP tool catalog cache (`<conn>.mcp.json`).

Atomic writes (`config.WriteFileAtomic`) create missing parent directories with mode `0700` (leaving existing parent directory permissions unchanged), write a temp file with the caller-supplied mode (`0600` at all current call sites), `fsync` it, rename into place, and best-effort `fsync` the parent directory.

## Prerequisites & Install

- **[`opq`](https://github.com/coreaiutils/opq) `>= 1.5.1`** on `PATH` (or via `--opq-bin` / `OACTL_OPQ_BIN`).
- **[`mcpgw`](https://github.com/coreaiutils/mcp-gateway) `v5.0`** (optional, for Code-Mode gateway composition).
- **Go 1.27+** (only needed when building from source; Homebrew installs a prebuilt static binary).

```bash
# Install via Homebrew (macOS & Linux):
brew install --cask coreaiutils/tap/oactl

# Or build a static binary from source (requires Go 1.27+):
make build          # builds ./bin/oactl (CGO_ENABLED=0, stripped)
make install        # installs into GOBIN / GOPATH/bin (or: install -m 0755 ./bin/oactl ~/.local/bin/oactl)

# Cross-compile for Apple Silicon macOS:
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ./bin/oactl-darwin-arm64 ./cmd/oactl
```

## Quick Start

```bash
# 1. Verify opq >= 1.5.1, OS keyring health, mcpgw, and clean stale sockets
oactl doctor

# 2. Register connections (Remote MCP, OpenAPI 3.0/3.1, GraphQL)
#    Replace ./stripe-openapi.yaml with your own local spec file or URL.
oactl add cloudflare --kind mcp --url https://mcp.cloudflare.com/mcp --auth oauth2
oactl add stripe --kind openapi --url https://api.stripe.com --spec ./stripe-openapi.yaml --auth bearer --include-tags customers,invoices
oactl add github_gql --kind graphql --url https://api.github.com/graphql --auth bearer

# 3. Authenticate (tokens stored in opq; prefer piping static secrets via stdin because
#    interactive terminal echo is not suppressed for api-key, bearer, basic, or client-credentials)
oactl login cloudflare                                           # OAuth 2.1 PKCE via loopback browser
printf '%s\n' "$STRIPE_KEY" | oactl login stripe --flow api-key  # stores oactl.stripe.static_secret
printf '%s\n' "$GITHUB_TOKEN" | oactl login github_gql --flow api-key

# 4. Precompile OpenAPI IR, GraphQL SDL, or MCP tool catalogs and inspect tool names
oactl schema refresh stripe
oactl schema refresh github_gql
oactl schema tools stripe

# 5. Inspect status and invoke a tool
oactl status --json
oactl call stripe list_customers --arg limit=5 --json

# 6. Optional: export into an mcpgw v5.0 manifest (preserves comments and manual overrides)
oactl export mcpgw --no-stdout --write --manifest ~/.mcp_gateway/gateway_manifest.yaml
oactl export mcpgw
```

### `opq` Secret Keys

For connection `<conn>`, `oactl` stores credentials under four fixed `opq` key names:

- `oactl.<conn>.access_token` (OAuth 2.1 access token, stored with `--ttl`; defaults to `1h` on refresh when `expires_in <= 0` or on login when expiry is omitted, and clamps non-positive login expiry deltas to `1s`).
- `oactl.<conn>.refresh_token` (OAuth 2.1 refresh token, no TTL).
- `oactl.<conn>.client_secret` (OAuth 2.1 confidential-client secret; deleted on re-login when no secret is provided).
- `oactl.<conn>.static_secret` (static secret for `bearer`, `api_key`, or `basic` auth).

## CLI Reference

Global flags on all commands: `-v`/`--verbose` (debug logs to `stderr`), `--version`, `--opq-bin` (env `OACTL_OPQ_BIN`, default `opq`).

Connection identifiers (`<conn>`) must match `^[A-Za-z_][A-Za-z0-9_]*$`.

| Command | Purpose |
| :--- | :--- |
| `oactl add <conn>` | Register or overwrite a connection (`--kind mcp\|openapi\|graphql`, `--url`, `--transport http\|sse`, `--spec`, `--sdl`, `--operations-dir`, `--allow-raw-mutation`, `--max-response-bytes`, `--auth none\|oauth2\|bearer\|api_key\|basic`, `--flow`, `--issuer`, `--client-id`, `--client-metadata-url`, `--scope`, `--resource`, `--api-key-in header\|query`, `--api-key-name`, `--basic-username`, OpenAPI filters `--include-tags`, `--exclude-tags`, `--include-paths`, `--exclude-paths`, `--include-methods`, `--deny-ops`, `--read-only-ops`, `--max-tools`). When `--auth` is omitted, infers `oauth2` (`--issuer`/`--client-id`/`--client-metadata-url`/`--scope`/`--resource`/OAuth `--flow`), `api_key` (`--api-key-in`/`--api-key-name`/`--flow api-key`), or `basic` (`--basic-username`). |
| `oactl remove <conn>` | Remove a connection from `connections.yaml` (`--revoke`, `--purge` also deletes `opq` secrets, `meta/<conn>.json`, `locks/<conn>.lock`, and cached catalogs). |
| `oactl login <conn>` | Authenticate via OAuth 2.1 (`--flow auto\|pkce\|device\|client-credentials`) or store a static secret (`--flow api-key`, also entered automatically for `bearer`/`api_key`/`basic` auth). Supports `--scope`, `--no-browser`, and `--manual-callback` (prompts you to paste the redirect URL). Interactive terminal echo is not suppressed; pipe secrets via `stdin`. |
| `oactl logout <conn>` | Best-effort [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) OAuth 2.0 Token Revocation (`5s` shared timeout via `opq exec ... _internal-refresh --revoke-only`), then `opq revoke` (or `opq delete` with `--purge`) on all four `oactl.<conn>.*` keys and delete `meta/<conn>.json`. |
| `oactl refresh <conn>` | Refresh OAuth 2.1 tokens via `flock` + `opq exec ... _internal-refresh`. Returns early if active with `> 60s` remaining unless `--force` is passed. |
| `oactl status [conn]` | Show connection state, expiry, and `opq` status (`--json`). Single-connection queries call `opq info --json`; multi-connection queries batch via one `opq list --json` call (falling back to `opq info --json` if `list` fails). |
| `oactl schema refresh\|tools <conn>` | Refresh cached OpenAPI IR, GraphQL SDL, or MCP tool catalog; list compiled tools (`--json`). |
| `oactl serve <conn>` | Serve one connection as an MCP server (`--transport stdio\|http\|http:<addr>`, default `stdio`; `http` binds `127.0.0.1:8080` with **no inbound auth or TLS**; `--read-only` hides non-read-only tools). No `--all` flag so each server stays scoped to one connection. |
| `oactl call <conn> <tool>` | Invoke an MCP, OpenAPI, or GraphQL tool from the shell (`--arg k=v`, `--input <file\|->` with `4 MiB` stdin cap, `--json`). |
| `oactl exec <conn> -- <cmd> [args...]` | Ensure a fresh token, then delegate to `opq exec --env <VAR>=oactl.<conn>.<key> -- <cmd>` (`--env` defaults to `OACTL_ACCESS_TOKEN` for `oauth2` or `OACTL_STATIC_SECRET` for static auth). |
| `oactl export mcpgw [conns...]` | Render `mcpgw` v5.0 YAML to stdout or merge into `~/.mcp_gateway/gateway_manifest.yaml` (`--write`, `--manifest`, `--no-stdout`, `--command` default `oactl`, `--read-only`, `--idle-timeout` default `5m0s`, `--startup-timeout` default `15s`). Note: `--write` still prints a summary line unless `--no-stdout` is passed. |
| `oactl doctor` | Check `opq >= 1.5.1`, OS keyring health via one `opq list --json` (reused for all token statuses), `mcpgw`, stale sockets, config validity, caches, and optional `--live` (`ListTools`) probes (`--json`). |
| `oactl completion <bash\|zsh\|fish>` | Print shell completion script for command names and `schema`/`export`/`completion` subcommands. |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (including `context.Canceled`) |
| `1` | Operational or runtime error (including `opq` CLI/keyring failures other than missing secret, and plain HTTP `403` without an `insufficient_scope` challenge) |
| `2` | Usage or configuration error |
| `3` | Authentication required, expired, or revoked (`oactl login <conn>`) — returned when credentials are missing (matching `opq`'s missing-secret message), expired, or revoked, on OAuth `invalid_grant` / cooldown, on `mcpproxy.ErrReauthRequired`, or on `oactl call` tool errors containing `reauth_required`/`invalid_grant` (other `opq` CLI/keyring failures exit `1`) |
| `4` | Insufficient scope (`WWW-Authenticate: Bearer ... error="insufficient_scope"`, client-side `openapi.ErrInsufficientScope`, or `oactl call` tool errors containing `insufficient_scope`; re-run `oactl login <conn> --scope "..."`) |

`oactl exec` propagates the wrapped child process's exact exit code when the child fails.

## Security Invariants, Trust Boundaries & Known Limitations

### Configuration & Credential Custody

- **Zero secrets in config or state:** `connections.yaml` resolves YAML anchors/aliases, rejects unknown and secret-like keys fail-closed, rejects embedded `user:pass@` credentials in `url`, `auth.issuer`, `auth.client_metadata_url`, and `auth.resource`, requires `https://` for `auth.client_metadata_url`, and validates RFC 7230 HTTP header names for `auth.api_key_name` when `auth.type == "api_key"` and `api_key_in != "query"`. `meta/<conn>.json` holds only non-secret OAuth metadata.
- **`_auth-proxy` isolation:** Runs inside `opq exec`, listens on a `0600` UDS socket, verifies a 256-bit `stdin` nonce in constant time (stripping it before forwarding), loads the secret into [`memguard`](https://github.com/awnumar/memguard) (`LockedBuffer`), and calls `os.Unsetenv`. Shutdown relies on `SIGINT`/`SIGTERM` via `signal.NotifyContext` so graceful drain and deferred `memguard.Purge()` run.
- **`_internal-refresh` custody caveat:** Does not bind a UDS socket or use a nonce. `--revoke-only` wraps `OACTL_REVOKE_TOKEN` in `memguard.LockedBuffer`, then unwraps it via `String()` for the HTTP request; `client_secret` and normal `oauth.Refresh` tokens are handled as plain Go `string`s in memory (not `LockedBuffer`).
- **Process/OS trust boundary:** `_auth-proxy` still passes through Go `string` values from `os.Getenv` and per-request header formatting, and `scrubbingReadCloser` holds a heap copy until `Close()`. On Linux, `os.Unsetenv` does not wipe initial `envp` exposed via `/proc/<pid>/environ`. Same-UID isolation protects against cross-user access and accidental leakage into config files, logs, and MCP responses — not against a compromised same-UID process with `ptrace` or direct `opq` access.
- **Unauthenticated transports:** `oactl serve <conn> --transport http` (or `http:<addr>`, default `127.0.0.1:8080`) serves Streamable HTTP MCP with **no inbound authentication or TLS** — keep it bound to loopback or behind an authenticated TLS reverse proxy. Outbound `url`, `auth.issuer`, and `auth.resource` also accept non-loopback `http://` without error, so always use `https://` for authenticated remote services.

### Scrubbing, Redirects & SSRF Guards

- **Response scrubbing & compression:** `_auth-proxy` strips outbound `Accept-Encoding`, sets `DisableCompression: true`, decompresses inbound `gzip`/`x-gzip` before scrubbing (skipping `204`/`304`/`HEAD`/`Content-Length: 0`), and replaces raw secret bytes across chunk boundaries (using KMP matching and clearing `pending` on `Close()`) on all `4xx`/`5xx` bodies, missing/unparseable `Content-Type`, text, JSON, XML, JS (`application/javascript`, `application/ecmascript`), GraphQL, form, `problem+{json,xml}`, and `*+{json,xml}` responses.
- **Known scrubbing blind spots:** Binary `2xx`/`3xx` payloads, response headers (e.g., `Location`), other compression encodings (`deflate`, `br`, `zstd`), and encoded/transformed secret forms (URL-encoded, JSON-escaped, or `Basic` base64) are **not** scrubbed.
- **Same-origin & SSRF checks:** `_auth-proxy` enforces normalized `scheme://host:port` allowlisting (blocking cross-origin redirects so `Authorization`, `api_key`, and `basic` credentials are never forwarded). `oauth.RevokeToken` and `oauth.Refresh` also block cross-origin redirects. `discoverPRM` restricts `WWW-Authenticate: resource_metadata` URLs to same-host `https://` (or loopback `http://` without credentials). Browser launch (`openSystemBrowser`) allows only `http`/`https` URLs with a non-empty host.

### Protocol Safety & Known Limitations

- **OpenAPI compilation & path safety:** Compiles into precompiled IR JSON (without re-parsing raw specs on hot load), checks that non-empty IR `version` equals `"1"`, compacts cycle-free nested `$ref`s into per-tool `$defs`/`#/$defs/<name>` (keeping mutually recursive sibling refs isolated and sanitizing `$defs` names), deduplicates colliding tool names, preserves anonymous `security: [{}]` / zero-scope OR-alternatives, and rejects path parameters that are empty, `.`, or contain `..`, `/`, `\`, `%2f`, `%5c`, or `\x00`.
- **OpenAPI client-side scope check caveat:** `Executor.checkScopes` fails open when `granted_scopes` is empty or unreadable, relying on upstream `403 insufficient_scope`.
- **OpenAPI remote `--spec` caveat:** For authenticated connections (`auth.type != none`), `oactl schema refresh` fetches `--spec` URLs through `AuthTransport`, so cross-origin spec URLs are blocked and same-origin specs larger than `max_response_bytes` (default `10 MiB`) fail before the compiler's `32 MiB` cap applies. Under `auth.type: none`, cross-origin `--spec` URLs are allowed (only cross-origin redirects are blocked) and `32 MiB` applies directly.
- **GraphQL safety & empty-enum caveat:** The `query` tool enforces read-only AST validation via [`gqlparser/v2`](https://github.com/vektah/gqlparser) (rejecting empty docs, zero-operation docs, mutations, and subscriptions); raw `mutate` requires `allow_raw_mutation: true` in `connections.yaml` (curated `.graphql`/`.gql` files under `operations_dir` may declare mutations annotated `DestructiveHint: true` and hidden by `--read-only`). `IntrospectionToSDL` emits `enum <Name>` without braces for 0-value enums, which `gqlparser` rejects on `ParseSDL`.
- **Headless / SSH environments:** Without an unlocked D-Bus Secret Service session on Linux, `opq` keyring calls fail (`oactl doctor` reports exit `1`). For browserless OAuth login, use `--no-browser --manual-callback`, `--flow device` (requires `client_id` and server `device_authorization_endpoint`), or `--flow client-credentials`.
- **`oactl exec` refresh caveat:** `oactl exec` currently invokes `runLockedRefresh` with `force=true`, bypassing the `30s` `invalid_grant` cooldown and `generation` double-check enforced by `AuthTransport.refreshLocked`.

### Operational Limits & Defaults

| Setting | Default / Limit | Notes |
| :--- | :--- | :--- |
| `max_response_bytes` | `10 MiB` | Enforced on raw and decompressed upstream responses (not enforced on `kind: mcp` with `auth.type: none`). |
| `max_tools` (OpenAPI) | `100` | Overridable per connection (`--max-tools`). |
| `401` retry body replay cap | `4 MiB` | `oauth2` only; unknown-length streams buffered up to `4 MiB`. |
| Proactive refresh window | `60s` | Refreshes before access token expiry. |
| `_auth-proxy` ready timeout | `15s` | Matches `mcpgw` default `startup_timeout: 15s` (no extra headroom if `opq` is slow). |
| Refresh lock / HTTP timeout | `20s` / `15s` | `AuthTransport.refreshLocked` uses a `20s` `flock` wait; `runLockedRefresh` (`oactl refresh`/`exec`) waits on `app.Ctx` and caps `_internal-refresh` at `20s`; token endpoint HTTP timeout is `15s`. |
| `invalid_grant` cooldown | `30s` | Enforced by `AuthTransport.refreshLocked` (see `oactl exec` caveat above). |
| Hot-swap drain (HTTP / SSE) | `30s` / `5s` | Server-Sent Events (SSE) idle timeout during graceful drain. |
| UDS `sun_path` limit | `103` bytes | Hard cap on `~/.local/state/oactl/run/<pid>-<gen>-<seq>.sock`. |

## Related Tools

For an optional Linux/macOS system tray companion covering `oactl`, `mcpgw`, and `opq`, see [`mcptray`](https://github.com/coreaiutils/mcptray).

## Documentation & Source of Truth

- **`README.md` (this file):** Sole narrative reference for `oactl` architecture boundaries, XDG layout, exit codes, operational limits, and known limitations.
- **CLI flags & defaults:** Kong struct definitions in `cmd/oactl/` (`oactl --help`).
- **`connections.yaml` schema & validation:** `internal/config/schema.go` and `internal/config/load.go`.
- **Credential & OAuth state:** `opq info --json` / `opq list --json` and `internal/vault/state.go`.
- **Companion contracts:** See [`opq`](https://github.com/coreaiutils/opq) and [`mcpgw`](https://github.com/coreaiutils/mcp-gateway).

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
make build
```
