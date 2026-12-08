# AgentGuard

**Run AI coding agents in YOLO mode without risking your files, your `.env` secrets, or production APIs.**

One CLI wrapper and desktop flight recorder across **Claude Code, Codex, Gemini CLI, Cursor, Antigravity, Aider, and MCP servers** on Windows, macOS, and Linux.

<p align="center">
  <img src="docs/toast-hud.png" alt="Live HTTP Pause Toast HUD blocking DELETE https://httpbin.org/delete" width="490" />
</p>

<p align="center">
  <img src="docs/mission-control.png" alt="Mission Control timeline showing LLM turn, HTTP traffic, and rollback snapshots" width="880" />
</p>

---

## What It Stops (in 3 Seconds)

1. **Rogue API & destructive verb calls (`DELETE`, deploys, unexpected webhooks):** Pauses outbound HTTP/HTTPS requests mid-flight and pops a low-latency approval HUD (`[1] Allow`, `[2] Read-Only`, `[3] Block 403`, `[Esc] Kill`).
2. **`.env` secret exfiltration:** Replaces real `.env` keys in the child process with format-preserving `PHANTOM_` dummies, unmasks them *only* for allow-listed target APIs, redacts leaks before LLM prompts, and blocks the real token with HTTP `403` if code tries to read `.env` off disk and POST it out.
3. **Botched edits & corrupted local databases:** Automatically captures content-addressed workspace snapshots + SQLite WAL backups before mutating tool calls execute—so you can rewind workspace changes in milliseconds (`Rewind` button or `agentguard rollback`).

---

## 30-Second Quickstart

### 1. Install prebuilt binaries (`Windows x64/ARM64`, `macOS Apple Silicon`, `Linux x64`)

*(Prebuilt downloads activate once you publish a `v*` GitHub Release tag, or run `.\scripts\install.ps1` / `./scripts/install.sh` directly inside a local build.)*

**Windows (PowerShell):**
```powershell
$env:AGENTGUARD_REPO="akshatrawat095/AgentGuard"; irm https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.ps1 | iex
```

**macOS / Linux:**
```sh
AGENTGUARD_REPO="akshatrawat095/AgentGuard" sh -c "$(curl -fsSL https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.sh)"
```

### 2. Wrap any agent immediately (no OS trust-store changes required)

AgentGuard automatically generates a local scoped CA bundle (`bundle.pem`) and injects `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `DENO_CERT` for the wrapped session—merging your existing corporate CAs and `NO_PROXY` rules cleanly. **Node, Python, Claude Code, Codex, Gemini CLI, and `curl` work out of the box without modifying your system Root store.**

```sh
# Wrap mainstream CLI agents or any Python/Node script
agentguard run -- claude
agentguard run -- codex
agentguard run -- gemini
agentguard run -- python my_agent.py

# Add OS process containment + terminal-only prompts (no GUI popup)
agentguard run --sandbox --interactive --no-ui -- node script.js

# Rewind to a checkpoint or inspect the desktop timeline anytime
agentguard checkpoints
agentguard rollback --checkpoint 21
agentguard ui
```

---

## Works Across Agents, Hooks & MCP

```sh
# Pin local stdio MCP server tool schemas (auto-discovers ~/.claude.json, .mcp.json, .cursor/mcp.json, ~/.gemini/config/mcp_config.json)
agentguard mcp wrap
agentguard mcp unwrap

# Add PreToolUse dangerous-command guards (rm -rf, del /s, ~/.ssh read attempts)
agentguard hook install --target claude        # writes .claude/settings.local.json
agentguard hook install --target antigravity   # writes .agents/hooks.json

# Verify paths, sandbox support, CA bundle, and discovered integrations
agentguard doctor
```

<details>
<summary>Optional: System CA trust (`trust-ca` / `untrust-ca`) for Go & statically linked binaries</summary>

Only needed if you run statically compiled binaries (such as Go tools) that ignore `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`. The root keypair is generated strictly on local disk inside `~/.agentguard/ca/` and never leaves your machine.

```sh
agentguard trust-ca     # adds local CA to user/system store
agentguard untrust-ca   # cleanly removes it anytime
```

</details>

<details>
<summary>Build from source (Rust stable + Node.js 20+)</summary>

Linux desktop UI builds require GTK/WebKit headers (`libgtk-3-dev libayatana-appindicator3-dev libwebkit2gtk-4.1-dev libxdo-dev libssl-dev pkg-config`). Headless Linux servers/CI can skip the GUI and tray dependencies with `--no-default-features`.

```sh
# 1. Build the embedded desktop frontend bundle
cd crates/app-desktop
npm install
npm run build
cd ../..

# 2. Build release CLI + Desktop UI
cargo build --release --workspace
# Headless Linux CLI-only alternative:
# cargo build --release -p app-cli --no-default-features

# 3. Put binaries on your PATH
./scripts/install.sh      # macOS / Linux
# .\scripts\install.ps1   # Windows PowerShell
```

</details>

---

## Honest Boundaries & Security Model

- **Not a VM:** `--sandbox` uses native OS containment (Windows Restricted Tokens + Job Objects, Linux Landlock, macOS Seatbelt) and network rules operate at the local HTTP/HTTPS proxy boundary. Intentionally hostile binaries using raw TCP sockets or hardcoded certificate pinning are not inside a full VM; keep normal `git` commits alongside AgentGuard.
- **Standalone IDE edits vs wrapped commands:** Terminal runs launched via `agentguard run` get full proxy, `.env` vault, and snapshot coverage. Inside desktop IDEs (such as Cursor or Antigravity IDE), use `agentguard mcp wrap` and `agentguard hook install` to protect MCP servers and terminal commands.
- **Localhost LLMs (Ollama):** Loopback traffic bypasses the proxy via `NO_PROXY` by default. Set `AGENTGUARD_EXTRA_LLM_HOSTS=127.0.0.1,localhost` and route traffic through `HTTP_PROXY` if you want local LLM turn tracking.
- **Unsigned preview binaries:** Self-built and tagged `v0.1` release binaries are unsigned (`SHA256SUMS.txt` published with every tag release, or compile locally from source).

---

<details>
<summary>Architecture (for contributors)</summary>

| Crate | Responsibility |
| :--- | :--- |
| `crates/app-cli` | CLI entrypoint (`agentguard`), system tray beacon (`tray`), IPC/MCP/hook wiring |
| `crates/app-desktop` | Tauri v2 + React 19 + Tailwind CSS v4 Mission Control & Toast HUD (`agentguard-ui`) |
| `crates/core-proxy` | Local HTTPS MITM / WebSocket proxy, CA bundle builder, Smart Guard policy, unbuffered SSE/JSON turn tap |
| `crates/core-vault` | `.env` phantom secret swapping, host-scoped unmasking, leak scanner, encrypted crash-safe disk masking |
| `crates/core-snapshot` | Incremental BLAKE3 + zstd workspace snapshotter, SQLite online backup, sub-second rollback |
| `crates/core-mcp` | Stdio JSON-RPC proxy & BLAKE3 `tools/list` schema-drift detection |
| `crates/core-sandbox` | Windows Restricted Token + Job Object, Linux Landlock ABI, macOS Seatbelt profiles |
| `crates/core-supervisor` | Process tree containment and proxy/CA/shim environment injection |
| `crates/core-ipc` | Peer-PID & 256-bit-token authenticated Named Pipe / Unix Socket IPC + universal `PreToolUse` evaluator |
| `crates/core-store` | SQLite WAL Flight Recorder storage for sessions, turns, HTTP/MCP logs, rules, and checkpoints |

</details>

## License

[MIT](LICENSE)
