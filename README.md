# tether

`tether` is a single-binary, pure-Go **local agent harness** that safely bridges web-based AI clients to your local development workspaces over **MCP (Streamable HTTP)** and **OAuth 2.1**.

- **Zero runtime dependencies**: compiles into a single static binary (`tether` / `tether.exe`) with no Python, Node, or shell wrapper required.
- **Stateless MCP Streamable HTTP**: JSON-RPC 2.0 over `POST /mcp` exposing 7 workspace-scoped file and command tools.
- **Built-in OAuth 2.1**: RFC 9728 / 8414 / 7591 Dynamic Client Registration, PKCE `S256`, and refresh token rotation persisted atomically in `data/oauth.json`.
- **Workspace isolation & guardrails**: hot-reloaded `config/workspaces.json`, path traversal & symlink/NTFS junction escape prevention, sensitive-file blacklist, read-only workspace enforcement, command allowlist, dangerous Git option blocking, and Windows Job Object process-tree cleanup.

---

## 1. Quick Start

### Build

```bash
go build -o tether ./cmd/tether
# On Windows:
go build -o tether.exe ./cmd/tether
```

### Configure Workspaces

Copy the example config and edit it with your own local project paths (`config/workspaces.json` is gitignored):

```bash
cp config/workspaces.example.json config/workspaces.json
```

```json
{
  "workspaces": {
    "my-app": {
      "root": "/path/to/my-app",
      "description": "Primary application repository",
      "read_only": false
    },
    "docs": {
      "root": "/path/to/docs",
      "description": "Documentation repository (read-only)",
      "read_only": true,
      "extra_allowed_cmds": []
    }
  }
}
```

- `config/workspaces.json` hot-reloads automatically when its modification time or size changes — no restart needed when adding or editing workspaces.
- `extra_allowed_cmds` (optional) extends the default command allowlist for a specific workspace (e.g. `["cargo", "rustc"]`).
- `read_only: true` blocks write/edit file tools and mutating commands.

### Run & Expose via Tunnel

```bash
# Start on localhost (default: 127.0.0.1:8795)
./tether serve

# Verify health and configured workspaces in another terminal
./tether health
./tether workspaces
```

Expose the local port over HTTPS using a tunnel such as Cloudflare Tunnel:

```bash
# Quick tunnel (ephemeral URL)
cloudflared tunnel --url http://127.0.0.1:8795

# Or configure a named tunnel pointing to http://127.0.0.1:8795
```

Then connect your web MCP client to `https://<your-tunnel-host>/mcp`. On first connection, the browser opens the `tether` OAuth consent page; click **Allow access** to complete authorization.

---

## 2. Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TETHER_ADDR` | `127.0.0.1:8795` | Listen address for `tether serve` |
| `TETHER_WORKSPACES_FILE` | `<exe-dir>/config/workspaces.json` (fallback: `./config/workspaces.json`) | Path to workspace config |
| `TETHER_DATA_DIR` | `<exe-dir>/data` | Directory for `oauth.json` state |
| `TETHER_PUBLIC_URL` | Derived from request headers | Explicit public base URL (e.g. `https://tether.example.com`) |
| `TETHER_ACCESS_TOKEN_TTL` | `604800` | Access token lifetime in seconds (7 days) |
| `TETHER_REFRESH_TOKEN_TTL` | `2592000` | Refresh token lifetime in seconds (30 days) |

---

## 3. HTTP Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Unauthenticated health check (`ok`, `version`, `workspaces`, `oauth_store`) |
| `POST` | `/mcp` | Stateless MCP JSON-RPC 2.0 endpoint (requires Bearer token) |
| `DELETE` | `/mcp` | Stateless session close (`204 No Content`) |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 protected resource metadata (also at `/mcp` suffix) |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 authorization server metadata |
| `POST` | `/oauth/register` | RFC 7591 dynamic client registration (`201 Created`) |
| `GET` / `POST` | `/oauth/authorize` | OAuth consent page with one-time CSRF nonce and PKCE `S256` |
| `POST` | `/oauth/token` | `authorization_code` and `refresh_token` token exchange |

OAuth state is stored atomically (`tmp` + rename, mode `0600`) in `<data_dir>/oauth.json` with SHA-256 token digests. Authorization codes are held in memory only for 5 minutes and are single-use.

---

## 4. MCP Tools

| Tool | Key Parameters | Behavior |
| :--- | :--- | :--- |
| `tether_list_workspaces` | — | Lists configured workspaces (`name`, `description`, `read_only`, `exists`) |
| `tether_read_file` | `workspace`, `rel_path`, `max_chars=8000` | Reads UTF-8 text (`max_chars` 1–200000) |
| `tether_write_file` | `workspace`, `rel_path`, `content`, `overwrite=false` | Atomic UTF-8 write; creates parent dirs; refuses overwrite unless `overwrite=true` |
| `tether_edit_file` | `workspace`, `rel_path`, `old_string`, `new_string`, `replace_all=false` | Exact replacement with automatic CRLF/LF normalization and original line-ending preservation |
| `tether_glob` | `workspace`, `pattern`, `max_results=200` | Recursive `**` globbing; skips VCS/dependency/cache dirs, symlinks, and sensitive files |
| `tether_grep` | `workspace`, `pattern`, `rel_path`, `glob_filter`, `ignore_case`, `max_matches=100` | RE2 regex search; skips binary, >2 MB, and sensitive files |
| `tether_run_cmd` | `workspace`, `argv`, `timeout_sec=30` | Runs an allowlisted command (`shell=False`) with hard timeout (1–60s) and process-tree cleanup |

Default command allowlist: `python`, `py`, `go`, `git`, `npm`, `npx`, `rg`, `pytest`, `node`.

---

## 5. Security Model

- **Path sandboxing**: Rejects absolute paths, drive letters, UNC paths, `..` traversal, NTFS ADS (`file:`), and Windows reserved device names. Resolves symlinks and NTFS junctions step-by-step to ensure targets stay strictly inside the workspace root.
- **Sensitive-file blacklist**: Blocks reading, writing, and searching `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `*oauth*.json`, `*secret*`, `*credential*`, `*token*.json`, and `.git/config`.
- **Git guardrails**: Allows `status`, `diff`, `log`, `branch` (query and safe `-d`), `fetch`, `merge`, `add`, `commit`, `stash`, `checkout`, `restore`, `ls-files`, `rev-parse`, `show`, and non-force `push`. Blocks force flags (`--force`, `-f`, `--force-with-lease`, abbreviated/bundled variants), `push --delete`, `branch -D`, `reset --hard`, `clean`, `filter-branch`, and config/hook injection flags (`-c`, `--git-dir`, `--work-tree`, `--upload-pack`, etc.).
- **Process cleanup & environment hygiene**: Output streams are capped at 64 KB each; timeouts terminate the entire process tree (via Windows Job Objects on Windows); `TETHER_*` environment variables are stripped from child processes.

> **Security note**: `tether_run_cmd` is an allowlisted command runner, not an OS-level sandbox — allowlisted interpreters (`python`, `node`, `go`, etc.) can execute arbitrary code. Treat your tunnel URL and OAuth Bearer tokens as high-privilege credentials, and consider fronting permanent tunnels with Cloudflare Access.

---

## 6. Testing & Project Layout

```bash
go test -count=1 -v ./...
go vet ./...
```

```text
cmd/tether/main.go             CLI: serve / health / workspaces / version
internal/config/               Path resolution and mtime-based workspace hot-reload
internal/oauth/                OAuth 2.1 store, discovery/auth/token endpoints, Bearer middleware
internal/security/             Path sandbox, symlink/junction checks, sensitive-file & Git guardrails
internal/tools/                7 MCP tools, Windows Job Object & .cmd shim handling
internal/mcp/                  Stateless MCP Streamable HTTP JSON-RPC 2.0 handler
config/workspaces.example.json Sample workspace config (tracked)
config/workspaces.json         Local workspace config (gitignored)
data/oauth.json                Runtime OAuth store (gitignored)
```

## License

[MIT](LICENSE)
