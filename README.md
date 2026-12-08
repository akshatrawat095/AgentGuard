<p align="center">
  <img src="crates/app-desktop/icons/icon.png" width="76" alt="AgentGuard" />
</p>

<h1 align="center">AgentGuard</h1>

<p align="center">
  Local HTTP/HTTPS guardrail proxy, phantom <code>.env</code> vault, and instant workspace + SQLite rollback for coding agents.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#self-test">15s Self-Test</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#limitations">Limitations</a>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="Live AgentGuard split-screen capture: GET allowed, .env exfiltration blocked 403, DELETE paused by Toast HUD, and SQLite + file rollback" width="880" />
</p>

<p align="center">
  <sub>Unedited capture from a fresh session: <code>GET</code> allowed, disk <code>.env</code> exfiltration blocked <code>403</code>, <code>DELETE</code> paused on Toast HUD, and files + WAL SQLite rolled back in 27 ms.<br/>Run the same check against <code>httpbin.org</code> yourself: <code>cd examples/demo && agentguard run -- python run_demo.py</code></sub>
</p>

---

## Install

Prebuilt archives are built for `Windows x64/ARM64`, `macOS Apple Silicon`, and `Linux x64`:

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.ps1 | iex
```

**macOS / Linux:**
```sh
curl -fsSL https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.sh | sh
```

## Quickstart

Wrap any agent or script with `agentguard run -- <cmd>`. AgentGuard writes a combined CA bundle (`~/.agentguard/ca/bundle.pem`) and injects `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `DENO_CERT` for the child process while keeping your existing proxy/corporate CA configuration intact. Node, Python, Claude Code, Codex, Gemini CLI, and `curl` work without modifying your system trust store.

```sh
# Wrap an agent CLI or local automation script
agentguard run -- claude
agentguard run -- codex
agentguard run -- gemini
agentguard run -- python my_agent.py

# Terminal-only prompt handling + OS process containment (Job Object / Landlock / Seatbelt)
agentguard run --sandbox --interactive --no-ui -- node script.js

# Inspect session checkpoints and rewind files + SQLite state
agentguard checkpoints
agentguard rollback --checkpoint 1
agentguard ui
```

## Desktop HUD & Flight Recorder

<table>
  <tr>
    <td width="38%" valign="top">
      <img src="docs/toast-hud.png" alt="Toast HUD pausing DELETE https://httpbin.org/delete" width="100%" />
      <br /><sub><strong>Pause HUD:</strong> holds mutating verbs mid-flight (<code>1</code> Allow, <code>2</code> Read-Only host rule, <code>3</code> Block 403, <code>Esc</code> Kill tree).</sub>
    </td>
    <td width="62%" valign="top">
      <img src="docs/mission-control.png" alt="Mission Control timeline showing HTTP calls, caught secret, and SQLite + file diff next to Rewind" width="100%" />
      <br /><sub><strong>Console:</strong> inspects HTTP decisions, caught secret patterns, LLM turns, and per-checkpoint diffs next to <code>Rewind</code>.</sub>
    </td>
  </tr>
</table>

<h2 id="self-test">15-Second Self-Test</h2>

[examples/demo](examples/demo) is a zero-dependency script (Python stdlib `urllib` + `sqlite3` only) that tests every guard live against `https://httpbin.org` without fake stubs:

```sh
cd examples/demo
agentguard run -- python run_demo.py
```

1. **Safe read baseline:** `GET https://httpbin.org/get` returns `200` silently.
2. **Secret exfiltration block:** reads `STRIPE_KEY` off disk from `.env` and POSTs it to `httpbin.org/post`; `core-proxy` blocks it with HTTP `403` before any bytes leave the host.
3. **Destructive verb pause:** sends `DELETE https://httpbin.org/delete`; execution freezes on the Toast HUD until you choose Allow, Read-Only, Block `403`, or Kill.
4. **Filesystem + SQLite rollback:** overwrites `src/billing.ts` and deletes a row from `app.sqlite` (WAL mode), then prints the exact `agentguard rollback` command (or click `Rewind` in `agentguard ui`) to restore both in milliseconds.

## How It Works

### 1. Outbound HTTP/HTTPS Proxy & Pinned-TLS Fallback
`core-proxy` runs an HTTP/1.1 + WebSocket MITM listener on `127.0.0.1:0` per session:
- Safe `GET`/`HEAD`/`OPTIONS` reads, LLM inference endpoints, package registries, and code hosts pass unless blocked or carrying leaked secrets.
- `DELETE`, `PUT`, `PATCH`, cloud infrastructure writes, GraphQL mutations, and non-read requests to untrusted hosts pause on a oneshot approval channel rendered by `agentguard-ui` (or `--interactive` stdin).
- **Certificate pinning:** `CONNECT` checks `host_rules` before starting TLS MITM (`RuleAction::Block` rejects with `403` immediately). If `LazyConfigAcceptor` sees a pinning alert (`UnknownCA`, `CertificateUnknown`, `BadCertificate`, or unexpected EOF after `ServerHello`), the host is flagged in `pinned_hosts` with a `TlsPinnedL4Fallback` security event (`L4 Host Guard · Pinned TLS`). Retries and `pinned_passthrough` hosts require L4 Toast approval and pipe via `tokio::io::copy_bidirectional`.

### 2. Phantom `.env` Vault
- `.env*` secrets (plus high-confidence provider keys in environment variables) are replaced in child environment maps with format-preserving `PHANTOM_` tokens (`sk_live_PHANTOM_...`, `ghp_PHANTOM_...`).
- Tokens are unmasked in-flight only for matched provider hosts (`api.stripe.com`, `api.github.com`, etc.), scrubbed back to phantoms inside LLM prompt payloads, and hard-blocked with `403` across raw, JSON-escaped, Base64, Base64URL, and URL-encoded forms if code reads `.env` from disk and tries to exfiltrate it.

### 3. Turn-Coupled Workspace & WAL SQLite Rollback
- Before wrapped commands start, `core-snapshot` hashes files incrementally with BLAKE3 and compresses blobs with zstd into `~/.agentguard/blobs`.
- During streaming SSE / NDJSON / JSON LLM turns, mutating tool calls trigger a synchronous checkpoint (`60 ms` budget for SQLite Online Backup API across `.sqlite`/`.db` files including WAL sidecars) before flushing the final turn terminator. Direct CLI runs without LLM API traffic record a `Session End` snapshot when files or SQLite WAL sidecars change.

### 4. Local LLMs, MCP Schema Pinning & `PreToolUse` Hooks
- **Auto local LLM reverse proxy:** `core-supervisor` checks `OLLAMA_HOST` (or probes `127.0.0.1:11434` within 15 ms) and loopback `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` values, spawning dedicated reverse listeners that run redaction and turn tracking while keeping `NO_PROXY=localhost,127.0.0.1,::1` untouched for Postgres, Redis, and local dev servers.
- **MCP + IDE hooks:**

```sh
# Wrap stdio MCP servers with BLAKE3 tools/list schema-drift detection
# Auto-discovers ~/.claude.json, .mcp.json, .cursor/mcp.json, ~/.gemini/config/mcp_config.json
agentguard mcp wrap
agentguard mcp unwrap

# Install PreToolUse dangerous-command guards (rm -rf, del /s, ~/.ssh access)
agentguard hook install --target claude        # writes .claude/settings.local.json
agentguard hook install --target antigravity   # writes .agents/hooks.json

# Inspect CA bundle paths, sandbox support, and discovered configs
agentguard doctor
```

<details>
<summary>Optional: System CA trust (<code>trust-ca</code> / <code>untrust-ca</code>) for Go and static binaries</summary>

Only required for static binaries (such as Go tools using system roots only) that ignore `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`. The root CA keypair is generated locally under `~/.agentguard/ca/` and never leaves your disk.

```sh
agentguard trust-ca     # add local CA to user/system trust store
agentguard untrust-ca   # remove it cleanly
```

</details>

<details>
<summary>Build from source (Rust stable + Node.js 20+)</summary>

Linux desktop UI builds require GTK/WebKit development headers (`libgtk-3-dev libayatana-appindicator3-dev libwebkit2gtk-4.1-dev libxdo-dev libssl-dev pkg-config`). Headless Linux servers can compile the CLI alone with `--no-default-features`.

```sh
# 1. Build embedded desktop UI bundle
cd crates/app-desktop
npm install
npm run build
cd ../..

# 2. Compile workspace binaries
cargo build --release --workspace
# Or CLI-only on headless Linux:
# cargo build --release -p app-cli --no-default-features

# 3. Install binaries to PATH
./scripts/install.sh      # macOS / Linux
# .\scripts\install.ps1   # Windows PowerShell
```

</details>

<details>
<summary>Workspace architecture</summary>

| Crate | Role |
| :--- | :--- |
| `crates/app-cli` | CLI entrypoint (`agentguard`), system tray beacon (`tray`), IPC/MCP/hook commands |
| `crates/app-desktop` | Tauri v2 + React 19 + Tailwind CSS v4 Mission Control and Toast HUD (`agentguard-ui`) |
| `crates/core-proxy` | HTTPS MITM / WebSocket proxy, L4 pinned-TLS fallback, Smart Guard policy, SSE/NDJSON turn tap |
| `crates/core-vault` | Phantom `.env` replacement, scoped unmasking, leak scanner, encrypted crash-safe recovery journal |
| `crates/core-snapshot` | Incremental BLAKE3 + zstd snapshots, SQLite Online Backup, sub-second rollback |
| `crates/core-mcp` | Stdio JSON-RPC proxy and `tools/list` schema-drift blocker |
| `crates/core-sandbox` | Windows Restricted Token + Job Object, Linux Landlock, macOS Seatbelt |
| `crates/core-supervisor` | Process tree containment, local LLM reverse-proxy wiring, runtime env injection |
| `crates/core-ipc` | Peer-PID and ephemeral-token Named Pipe / Unix socket IPC + `PreToolUse` evaluator |
| `crates/core-store` | SQLite WAL Flight Recorder storage for sessions, turns, HTTP/MCP traffic, rules, checkpoints |

</details>

## Limitations

- **Userspace containment is not a VM.** `--sandbox` uses Windows Restricted Tokens + Job Objects, Linux Landlock, and macOS Seatbelt. A hostile binary ignoring `HTTP_PROXY` over raw sockets on unblocked ports is outside v0.1 scope; keep regular `git` commits alongside AgentGuard.
- **Pinned-TLS visibility trade-off.** Certificate-pinned binaries remain protected against blocked or unapproved domains at `CONNECT` time, but HTTP verbs, paths, and bodies inside L4 passthrough tunnels cannot be inspected.
- **IDE UI edits vs CLI sessions.** `agentguard run` wraps CLI runs and child processes. Direct editor saves inside Cursor, VS Code, or Antigravity IDE are protected at the MCP and terminal boundary via `agentguard mcp wrap` and `agentguard hook install`.
- **Unsigned preview builds.** `v0.1` release binaries are not Authenticode/notarized yet; verify downloads against published `SHA256SUMS.txt` and GitHub build provenance attestations (`gh attestation verify <archive> --owner akshatrawat095`).

## License

[MIT](LICENSE)
