<div align="center">
  <img src="crates/app-desktop/icons/icon.png" width="84" alt="AgentGuard" />
  <h1>AgentGuard</h1>
  <p>
    <strong>Local runtime guardrail, phantom <code>.env</code> vault, and instant file + SQLite rewind for AI coding agents.</strong>
  </p>
  <p>
    Claude Code · Codex · Gemini CLI · Cursor · Antigravity · Ollama · Stdio MCP
  </p>
  <p>
    <a href="https://github.com/akshatrawat095/AgentGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/akshatrawat095/AgentGuard/ci.yml?branch=main&style=flat-square&label=CI&color=1F6A71&labelColor=2B1C15" alt="CI status" /></a>
    <a href="https://github.com/akshatrawat095/AgentGuard/releases"><img src="https://img.shields.io/github/v/release/akshatrawat095/AgentGuard?style=flat-square&label=Release&color=1F6A71&labelColor=2B1C15" alt="Release" /></a>
    <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-38261E?style=flat-square&labelColor=2B1C15" alt="Windows, macOS, and Linux" />
    <img src="https://img.shields.io/badge/OS%20CA%20Edits-Zero%20Required-1F6A71?style=flat-square&labelColor=2B1C15" alt="Zero OS trust store edits required" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-4D352A?style=flat-square&labelColor=2B1C15" alt="MIT License" /></a>
  </p>
  <p>
    <a href="https://github.com/akshatrawat095/AgentGuard/discussions/1"><img src="https://img.shields.io/badge/Give_feedback_on_GitHub-1F6A71?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="Give feedback on GitHub" /></a>
    <a href="https://agentguard-feedback.brainyebony64.chatgpt.site/"><img src="https://img.shields.io/badge/30_second_survey-38261E?style=for-the-badge" alt="Take the optional 30-second survey without signing in" /></a>
  </p>
  <p>
    <a href="#install">Install</a> &nbsp;·&nbsp;
    <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
    <a href="#self-test">Live Self-Test</a> &nbsp;·&nbsp;
    <a href="#architecture">How It Works</a> &nbsp;·&nbsp;
    <a href="#compatibility">Compatibility</a> &nbsp;·&nbsp;
    <a href="#limitations">Limitations</a> &nbsp;·&nbsp;
    <a href="#uninstall">Uninstall</a> &nbsp;·&nbsp;
    <a href="THREAT_MODEL.md">Threat Model</a>
  </p>
</div>

<p align="center">
  <img src="docs/demo-live.gif" alt="Recorded Windows self-test showing an allowed GET, a blocked dummy key, a paused DELETE, and rewind restoring billing.ts and the missing SQLite invoice." width="880" />
</p>

<p align="center">
  <sub>Recorded on Windows with the <a href="#self-test">Python self-test</a> and a dummy key. The capture is cropped and captioned, with the network address hidden.</sub>
</p>

---

## What Is AgentGuard?

**AgentGuard** is an out-of-process runtime guardrail and local flight recorder for AI coding agents. Instead of trusting an agent's own interactive terminal prompts—or installing system-wide root certificates and kernel drivers—you launch any CLI agent or script through `agentguard run -- <command>`. AgentGuard wraps that child process behind a local HTTP/HTTPS proxy, a phantom `.env` vault, and a turn-coupled snapshotter, while logging every request, LLM turn, MCP frame, and workspace diff to a local SQLite WAL store.

Everything runs strictly in userspace on your workstation (Windows, macOS, and Linux). Safe read traffic passes silently, dangerous outbound writes freeze mid-flight on an always-on-top **Toast HUD** (or headless `--interactive` terminal prompt), real secrets stay out of the child's environment, and mutating turns pair with incremental workspace + WAL-safe SQLite checkpoints you can rewind in milliseconds.

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>1. Mid-Flight HTTP/HTTPS Pause HUD</strong><br />
      Holds <code>DELETE</code>, <code>PUT</code>, <code>PATCH</code>, cloud infra writes, GraphQL mutations, and unapproved external writes before bytes leave.<br /><br />
      Decide live with <code>[1] Allow</code> · <code>[2] Read-Only</code> · <code>[3] Block 403</code> · <code>[Esc] Kill Tree</code>.
    </td>
    <td width="50%" valign="top">
      <strong>2. Phantom <code>.env</code> Secret Vault</strong><br />
      Replaces <code>.env*</code> secrets in the wrapped child with format-preserving <code>PHANTOM_</code> tokens (<code>sk_live_PHANTOM_...</code>).<br /><br />
      Unmasks only for allowed API hosts, scrubs LLM prompts, and blocks disk-read leaks across raw, JSON, Base64, and URL encoding.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>3. Turn-Coupled Workspace + SQLite Rewind</strong><br />
      Captures incremental BLAKE3 + zstd blobs and WAL-safe SQLite Online Backups (60 ms sync budget) on mutating tool calls and session edits.<br /><br />
      Restore wiped code and deleted rows cleanly via <code>agentguard rollback</code> or the Console <code>Rewind</code> button.
    </td>
    <td width="50%" valign="top">
      <strong>4. Local LLMs, MCP Drift &amp; Pinned TLS</strong><br />
      Auto reverse-proxies <code>OLLAMA_HOST</code> (<code>127.0.0.1:11434</code>), <code>OPENAI_BASE_URL</code>, and <code>ANTHROPIC_BASE_URL</code> with <code>NO_PROXY</code> untouched.<br /><br />
      Detects stdio MCP <code>tools/list</code> schema drift and downgrades certificate-pinned clients cleanly to L4 <code>CONNECT</code> rules.
    </td>
  </tr>
</table>

| Approach | What it misses | What AgentGuard adds |
| :--- | :--- | :--- |
| **Built-in agent prompts** | Run inside the agent; miss `.env` reads and outbound HTTP calls inside subprocesses or scripts | Intercepts child HTTP/HTTPS traffic and secrets externally with `403` / mid-flight HUD pauses |
| **Docker / Devcontainers** | Still hand real secrets to code inside the container; no mid-flight verb pause or SQLite turn rewind | Injects `PHANTOM_` tokens instead of raw secrets and rewinds files + WAL SQLite per turn |
| **Plain `git` commits** | Tracks committed source only, not mixed uncommitted edits, untracked files, or SQLite rows | Captures incremental workspace + WAL-safe SQLite Online Backups automatically |

<h2 id="install">Install</h2>

Prebuilt archives ship for **Windows (`x86_64`, `ARM64`)**, **macOS (`Apple Silicon`)**, and **Linux (`x86_64`)**:

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.ps1 | iex
```

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.sh | sh
```

<details>
<summary>Verify release checksums &amp; GitHub build provenance</summary>

Every tagged release ships with `SHA256SUMS.txt` and GitHub Actions build attestations:

```sh
gh attestation verify agentguard-linux-x86_64.tar.gz --owner akshatrawat095
```

</details>

## Quickstart

Wrap any CLI agent or script. AgentGuard generates a scoped CA bundle (`~/.agentguard/ca/bundle.pem`) and injects `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `DENO_CERT` automatically, preserving existing corporate CAs and `NO_PROXY` rules without touching your system Root store.

```sh
# Wrap CLI coding agents or scripts directly
agentguard run -- claude
agentguard run -- codex
agentguard run -- gemini
agentguard run -- python my_agent.py

# Optional: mask untracked .env* files on disk too, or add OS sandbox + terminal prompts
agentguard run --strict-env-mask -- claude
agentguard run --sandbox --interactive --no-ui -- node script.js

# Manage persistent host rules and inspect session state
agentguard rules allow api.stripe.com
agentguard rules allow-readonly api.github.com
agentguard rules block pastebin.com
agentguard status

# Rewind files + SQLite state or open the Flight Recorder Console
agentguard checkpoints
agentguard rollback 1               # replace 1 with your workspace's checkpoint ID
agentguard ui
```

Run `rollback` (also called `rewind`) from the original workspace root or specify it with `--workspace`. AgentGuard checks the workspace before making changes. Rewind can remove ordinary files created after the checkpoint.

Rewind uses SQLite’s backup API to restore live databases. Idle connections can stay open. A reader already inside a transaction sees its previous snapshot until that transaction ends. If a writer blocks the restore, finish its transaction and retry the same checkpoint. Rewind stops before changing ordinary files if it cannot back up or restore a live database.

Rewind preserves databases created after the checkpoint, databases without a usable snapshot, and live databases larger than 50 MiB. The result shows how many databases were left untouched.

## Desktop HUD & Flight Recorder Console

<table>
  <tr>
    <td width="38%" valign="top">
      <img src="docs/toast-hud.png" alt="Toast HUD pausing DELETE https://httpbin.org/delete" width="100%" />
      <p><sub><strong>Pause Toast HUD:</strong> Always-on-top Tauri overlay freezes outbound mutations mid-flight until you choose Allow, Read-Only, Block <code>403</code>, or Kill.</sub></p>
    </td>
    <td width="62%" valign="top">
      <img src="docs/mission-control.png" alt="Mission Control timeline showing Allowed, Blocked Policy, Secret Caught, Blocked 403, and app.sqlite + src/billing.ts next to Rewind" width="100%" />
      <p><sub><strong>Firewall Console:</strong> Timeline per session showing LLM turns, HTTP verdicts, caught secret patterns, security alerts, and file/SQLite diffs next to <code>Rewind</code>.</sub></p>
    </td>
  </tr>
</table>

<h2 id="self-test">Live Self-Test</h2>

[examples/demo](examples/demo) uses only the Python standard library. Run it in a disposable copy of the demo directory with a dummy `STRIPE_KEY`. The script contacts `https://httpbin.org`, overwrites `src/billing.ts`, and deletes an invoice from `app.sqlite`.

```sh
cd examples/demo
agentguard run --interactive -- python run_demo.py
```

Choose **3** in the terminal to block the DELETE. After the script exits, run `python verify.py` to inspect the changed code and remaining invoice.

Run `agentguard rewind 1`, replacing `1` with the **Baseline Checkpoint** printed for your run. Run `python verify.py` again to confirm the original calculation and both invoices are back.

```diff
  $ agentguard run --interactive -- python run_demo.py
  Session:   9a4905b7  |  Baseline Checkpoint: #1
  Env key:   STRIPE_KEY=sk_live_PHANTOM_01c6d104e54c

+ [1/4] GET https://httpbin.org/get        -> 200 OK (safe read passes silently)
- [2/4] POST https://httpbin.org/post      -> 403 Blocked before bytes left (STRIPE_KEY exfil)
- [3/4] DELETE https://httpbin.org/delete  -> PAUSED on Toast HUD -> 403 Blocked via terminal
  [4/4] src/billing.ts overwritten + app.sqlite rows: 2 -> 1

+ $ agentguard rewind 1
+ Rolled back in 68 ms (restored 2, deleted 0, databases left untouched 0; pre-rollback safety checkpoint=3)
+ $ python verify.py
+ app.sqlite  |  2 invoices
+   #1   acme-prod       paid
+   #2   globex-ent      open
```

<h2 id="architecture">How It Works</h2>

```mermaid
flowchart LR
  CLI["agentguard run -- agent"] --> SUP["Supervisor · PHANTOM_ .env + bundle.pem"]
  SUP --> CHILD["Wrapped Agent Process"]
  CHILD -->|"HTTPS / WS"| PROXY["Guard Proxy · Policy + Leak Scan + L4 Fallback"]
  CHILD -->|"Loopback LLM"| REV["Local LLM Proxy · Redact + SSE/NDJSON Tap"]
  PROXY -->|"Mutating Verb"| HUD["Toast HUD / Terminal Prompt"]
  REV -->|"Tool Terminator"| SNAP["Snapshotter · BLAKE3 + zstd + SQLite"]
  PROXY --> STORE["Flight Recorder · SQLite WAL"]
  SNAP --> STORE
  STORE --> UI["Firewall Console · Timeline + Rewind"]
```

### Under the Hood

1. **Scoped proxy without OS trust-store edits:** `agentguard run` launches your agent as a supervised child, starts a local HTTP/HTTPS/WebSocket proxy, and injects `~/.agentguard/ca/bundle.pem` via `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT`, `GIT_SSL_CAINFO` (plus OpenSSL backend on Windows), and `CARGO_HTTP_CAINFO`—merging existing corporate CAs while leaving `NO_PROXY` untouched so localhost databases and dev servers never hit the proxy. Local LLM runtimes (`OLLAMA_HOST`, loopback `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`) get dedicated loopback forwarders automatically.
2. **Smart Guard policy, SSRF pinning & Toast HUD:** LLM hosts, major package registries, and read-only `GET`/`HEAD`/`OPTIONS` requests auto-pass. Mutating verbs (`DELETE`, `PUT`, `PATCH`), cloud infra writes, GraphQL mutations, and unapproved external calls pause mid-flight on the lazy-spawned Tauri Toast HUD over peer-PID verified IPC and ephemeral 256-bit UI tokens (with a `400 ms` accidental-keypress grace window). Single-resolve DNS IP pinning blocks cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`) and private DNS rebinding; certificate-pinned binaries (`rustls`, etc.) downgrade on TLS alerts to L4 `CONNECT` host rules (`TlsPinnedL4Fallback`).
3. **Phantom `.env` vault & multi-encoding leak scan:** By default (`SafeEnvOnly`), secrets from `.env*` files are replaced only inside the wrapped child's environment (`envp`) with format-preserving `PHANTOM_` tokens (`sk_live_PHANTOM_...`), keeping concurrent local servers intact (use `--strict-env-mask` to mask untracked disk files too via a `ChaCha20-Poly1305` recovery journal). Outbound requests swap real values back strictly for allow-listed target hosts, scrub LLM payloads, and block raw, JSON-escaped, Base64, and URL-encoded secret leaks with explicit `403`.
4. **Turn-coupled workspace + SQLite Online Backup rewind:** Zero-buffered SSE/NDJSON taps trigger incremental **BLAKE3 + zstd** file snapshots and **WAL-safe SQLite Online Backups** (`60 ms` synchronous cap, `50 MB` DB size cap) on baseline, mutating tool turns, and session end, with path/symlink confinement checks during `agentguard rollback` / `rewind`.
5. **MCP schema-drift wiretap, `PreToolUse` hooks & OS sandbox:** `agentguard mcp wrap` pins stdio `tools/list` definitions (`description` + `inputSchema`) via canonical JSON + BLAKE3 hashing to block rug-pull mutations before tool execution; `agentguard hook install` adds `PreToolUse` dangerous-command and `.env*` guards; and `--sandbox` enforces native OS containment (Windows Restricted Tokens + Job Objects, Linux Landlock, macOS Seatbelt).

<h2 id="compatibility">Agent &amp; Runtime Support</h2>

| Target | Integration | Capabilities Covered |
| :--- | :--- | :--- |
| **Claude Code / Codex / Gemini CLI** | `agentguard run -- <cli>` | HTTP/HTTPS pause HUD, ChatGPT/OAuth &amp; API-key unmasking, LLM turn tap, snapshots |
| **Ollama / LM Studio / vLLM** | Automatic (`OLLAMA_HOST`, loopback base URLs) | Zero-buffer SSE + NDJSON turn tap, `.env` redaction, `NO_PROXY` kept intact |
| **Git / Cargo / Node / Python / `uv` / Deno** | Scoped `bundle.pem` + `undici` + `GIT_CONFIG` | Zero OS trust-store changes on Windows, macOS &amp; Linux; OpenSSL `curl` via `CURL_CA_BUNDLE` |
| **Cursor / Antigravity IDE** | `agentguard mcp wrap` &amp; `hook install` | Stdio MCP `tools/list` schema-drift blocking + `PreToolUse` command guards |
| **Rust `rustls` / Pinned SDKs** | Session `pinned_hosts` + `pinned_passthrough` | Auto-downgrades after pinning alert to L4 `CONNECT` host rules (`TlsPinnedL4Fallback`) |
| **Go / Windows `curl.exe` / Static Binaries** | Optional `agentguard trust-ca` / L4 fallback | System Root path for binaries ignoring `SSL_CERT_FILE` (or automatic L4 retry passthrough) |

### Hooks, MCP &amp; Diagnostics

```sh
# Pin stdio MCP tool schemas (~/.claude.json, .mcp.json, .cursor/mcp.json, ~/.gemini/config/mcp_config.json)
agentguard mcp wrap
agentguard mcp unwrap

# Install PreToolUse dangerous-command guards (rm -rf, del /s, ~/.ssh read attempts)
agentguard hook install --target claude        # writes .claude/settings.local.json
agentguard hook install --target antigravity   # writes .agents/hooks.json

# Verify CA bundle paths, OS sandbox availability, and discovered IDE configs
agentguard doctor
```

<details>
<summary>Optional: System CA trust (<code>trust-ca</code> / <code>untrust-ca</code>) for Go &amp; static binaries</summary>

Only required if you run statically compiled binaries (such as Go tools using system roots only) that ignore `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`. The root CA keypair is generated strictly on local disk under `~/.agentguard/ca/` and never leaves your machine.

```sh
agentguard trust-ca     # add local CA to user/system trust store
agentguard untrust-ca   # cleanly remove it anytime
```

</details>

<details>
<summary>Build from source (Rust stable + Node.js 20+)</summary>

Linux desktop UI builds require GTK/WebKit headers (`libgtk-3-dev libayatana-appindicator3-dev libwebkit2gtk-4.1-dev libxdo-dev libssl-dev pkg-config`). Headless Linux servers and CI can compile the CLI alone with `--no-default-features`.

```sh
# 1. Build embedded desktop UI bundle
cd crates/app-desktop
npm install
npm run build
cd ../..

# 2. Compile CLI + Desktop UI
cargo build --release --workspace
# Headless Linux CLI-only build:
# cargo build --release -p app-cli --no-default-features

# 3. Install binaries to PATH
./scripts/install.sh      # macOS / Linux
# .\scripts\install.ps1   # Windows PowerShell
```

</details>

<details>
<summary>Workspace crate map</summary>

| Crate | Responsibility |
| :--- | :--- |
| `crates/app-cli` | CLI entrypoint (`agentguard`), system tray beacon (`tray`), IPC/MCP/hook commands |
| `crates/app-desktop` | Tauri v2 + React 19 + Tailwind CSS v4 Mission Control &amp; Toast HUD (`agentguard-ui`) |
| `crates/core-proxy` | HTTPS MITM / WebSocket proxy, L4 pinned-TLS fallback, Smart Guard policy, SSE/NDJSON turn tap |
| `crates/core-vault` | `.env` phantom secret replacement, host-scoped unmasking, leak scanner, encrypted crash-safe recovery journal |
| `crates/core-snapshot` | Incremental BLAKE3 + zstd snapshots, SQLite Online Backup, sub-second rollback |
| `crates/core-mcp` | Stdio JSON-RPC proxy and `tools/list` schema-drift blocker |
| `crates/core-sandbox` | Windows Restricted Token + Job Object, Linux Landlock, macOS Seatbelt |
| `crates/core-supervisor` | Process tree containment, loopback LLM forwarder detection, runtime env injection |
| `crates/core-ipc` | Peer-PID and 256-bit-token Named Pipe / Unix socket IPC + universal `PreToolUse` evaluator |
| `crates/core-store` | SQLite WAL Flight Recorder storage for sessions, turns, HTTP/MCP traffic, host rules, checkpoints |

</details>

<h2 id="limitations">Limitations</h2>

- **Not a VM:** `--sandbox` uses native OS containment (Windows Restricted Tokens + Job Objects, Linux Landlock, macOS Seatbelt). An intentionally adversarial binary ignoring `HTTP_PROXY` over raw sockets on unblocked ports is outside `v0.1` scope; keep normal `git` commits alongside AgentGuard.
- **Pinned-TLS trade-off:** Certificate-pinned binaries stay protected against blocked or unapproved domains at `CONNECT` time (`TlsPinnedL4Fallback`), but HTTP verbs and bodies inside L4 passthrough tunnels are opaque.
- **GUI IDE edits vs wrapped CLI runs:** `agentguard run` supervises CLI processes directly. Standalone saves inside GUI editors (Cursor, VS Code, Antigravity IDE) rely on `agentguard mcp wrap` and `agentguard hook install`.
- **Unsigned preview binaries:** `v0.1` release builds are not OS code-signed yet; verify `SHA256SUMS.txt` or GitHub build provenance via the [Install](#install) section.

See [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md) for exact `v0.1.0` guarantees and security reporting.

<h2 id="uninstall">Uninstall</h2>

AgentGuard runs strictly in userspace (`~/.agentguard`) without system services or kernel drivers. Full clean exit takes 4 commands:

1. Unwrap any modified stdio MCP configs:
   ```sh
   agentguard mcp unwrap
   ```
2. Remove workspace `PreToolUse` hooks if you installed them (`.claude/settings.local.json` and/or `.agents/hooks.json`).
3. *(Optional, only if you explicitly ran `trust-ca`)* Remove the local CA from your OS trust store:
   ```sh
   agentguard untrust-ca
   ```
4. Delete `~/.agentguard` and the installed binaries (`~/.local/bin/agentguard*` on macOS/Linux, or `%LOCALAPPDATA%\AgentGuard` on Windows).

## Community feedback

Would you use AgentGuard again? [Share a public review](https://github.com/akshatrawat095/AgentGuard/discussions/1), [suggest a feature](https://github.com/akshatrawat095/AgentGuard/discussions/categories/ideas), or [ask a question](https://github.com/akshatrawat095/AgentGuard/discussions/categories/q-a). For security concerns, follow the [private reporting instructions](SECURITY.md).

The [optional survey](https://agentguard-feedback.brainyebony64.chatgpt.site/) requires no login. It saves only aggregate answer counts. The host may process request logs. [View survey results](https://agentguard-feedback.brainyebony64.chatgpt.site/#results).

[Release download statistics](https://agentguard-feedback.brainyebony64.chatgpt.site/#downloads) include repeat downloads and automated checks. They cannot measure unique users. Each [daily GitHub Actions run](https://github.com/akshatrawat095/AgentGuard/actions/workflows/downloads.yml) records a snapshot by release and operating system.

## License

[MIT](LICENSE)
