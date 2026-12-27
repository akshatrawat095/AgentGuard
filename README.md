<div align="center">
  <img src="crates/app-desktop/icons/icon.png" width="84" alt="AgentGuard" />
  <h1>AgentGuard</h1>
  <p>
    <strong>Review outbound requests, mask detected secrets, and rewind files and SQLite databases for AI coding agents.</strong>
  </p>
  <p>
    Claude Code · Codex CLI · Gemini CLI · Local LLMs · <a href="#compatibility">Cursor and Antigravity integrations</a>
  </p>
  <p>
    <a href="https://github.com/akshatrawat095/AgentGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/akshatrawat095/AgentGuard/ci.yml?branch=main&style=flat-square&label=CI&color=1F6A71&labelColor=2B1C15" alt="CI status" /></a>
    <a href="https://github.com/akshatrawat095/AgentGuard/releases"><img src="https://img.shields.io/github/v/release/akshatrawat095/AgentGuard?style=flat-square&label=Release&color=1F6A71&labelColor=2B1C15" alt="Release" /></a>
    <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-38261E?style=flat-square&labelColor=2B1C15" alt="Windows, macOS, and Linux" />
    <img src="https://img.shields.io/badge/OS%20CA%20Edits-Zero%20Required-1F6A71?style=flat-square&labelColor=2B1C15" alt="Zero OS trust store edits required" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-4D352A?style=flat-square&labelColor=2B1C15" alt="MIT License" /></a>
  </p>

[![M8ven Score](https://m8ven.ai/badge/mcp/akshatrawat095-agentguard-k2hguh?v=fafc79a21d8a978c14a43d84e28fca61)](https://m8ven.ai/mcp/akshatrawat095-agentguard-k2hguh?s=readme)

  <p>
    <a href="https://github.com/akshatrawat095/AgentGuard/discussions/1"><img src="https://img.shields.io/badge/Give_feedback_on_GitHub-1F6A71?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="Give feedback on GitHub" /></a>
    <a href="https://agentguard-community.vercel.app/"><img src="https://img.shields.io/badge/30_second_survey-38261E?style=for-the-badge" alt="Take the optional 30-second survey without signing in" /></a>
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
  <sub>Recorded on Windows with the <a href="#self-test">Python self-test</a> and a dummy key. The 68 ms rewind shown here restored one source file and a small SQLite database. Larger workspaces take longer. The capture is cropped and captioned, with the network address hidden.</sub>
</p>

---

## What Is AgentGuard?

**AgentGuard** runs a coding agent or script as a supervised process on Windows, macOS, or Linux. Start it from your project root with `agentguard run -- <command>`. Its local flight recorder stores session data in SQLite, including requests that reach the proxy, recognized model turns, and checkpoint metadata.

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>1. Review outbound requests</strong><br />
      When a proxied request needs approval, AgentGuard pauses it and shows a desktop prompt. Use <code>--interactive</code> for terminal decisions.<br /><br />
      Choose Allow, Read-Only, Block, or Kill and Rewind.
    </td>
    <td width="50%" valign="top">
      <strong>2. Mask detected secrets</strong><br />
      AgentGuard substitutes <code>PHANTOM_</code> values for detected <code>.env*</code> secrets in the child environment. By default, files on disk stay unchanged.<br /><br />
      The proxy can restore values for approved destinations and block recognized leaks in traffic it can inspect.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>3. Rewind files and SQLite databases</strong><br />
      AgentGuard takes a starting checkpoint and can capture additional checkpoints before recognized tool calls that change files.<br /><br />
      Review available checkpoints with <code>agentguard checkpoints</code>. Restore one from the CLI or the desktop console.
    </td>
    <td width="50%" valign="top">
      <strong>4. Monitor local models and MCP tools</strong><br />
      AgentGuard can forward supported local model requests through a loopback proxy.<br /><br />
      Wrap compatible stdio MCP servers separately to detect changes to tool descriptions and input schemas.
    </td>
  </tr>
</table>

Use AgentGuard alongside version control and backups. Rewind applies to the local workspace. It cannot undo a request that a remote service has already processed.

<h2 id="install">Install</h2>

[Prebuilt archives](https://github.com/akshatrawat095/AgentGuard/releases/latest) are available for **Windows x64 and ARM64**, **Apple Silicon Macs**, and **Linux x86_64**. Choose one installation method.

### Homebrew

Install from the [AgentGuard tap](https://github.com/akshatrawat095/homebrew-tap).

```sh
brew install akshatrawat095/tap/agentguard
agentguard --version
```

On Apple Silicon, the tap includes the CLI and desktop console. On Linux x86_64, it installs the headless CLI. Use `agentguard run --interactive --no-ui -- codex` for terminal approvals, or use the script below if you want the Linux desktop console.

### Cargo

Install the [AgentGuard CLI from crates.io](https://crates.io/crates/agentguard-cli) with a Rust toolchain.

```sh
cargo install agentguard-cli --locked
agentguard --version
```

For a headless CLI without tray support, add `--no-default-features`. The desktop console ships in the [release archives](https://github.com/akshatrawat095/AgentGuard/releases/latest).

### Install scripts

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.ps1 | iex
```

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/akshatrawat095/AgentGuard/main/scripts/install.sh | sh
```

Check the [WinGet submission](https://github.com/microsoft/winget-pkgs/pull/506182) for availability. You can also use the Windows script or download the ZIP for your architecture.

<details>
<summary>Verify release checksums &amp; GitHub build provenance</summary>

Every tagged release ships with `SHA256SUMS.txt` and GitHub Actions build attestations:

```sh
gh attestation verify agentguard-linux-x86_64.tar.gz --owner akshatrawat095
```

</details>

## Quickstart

Open a terminal in the project you want to protect. Choose the command for your installed CLI or script. Running it in an IDE terminal supervises that command without automatically wrapping the editor or its extensions.

```sh
agentguard run -- claude
agentguard run -- codex
agentguard run -- gemini
agentguard run -- python my_agent.py
```

For a terminal-only session, use `agentguard run --interactive --no-ui -- codex`. For optional OS sandboxing, add `--sandbox` before `--`. To mask eligible untracked `.env*` files on disk during a session, add `--strict-env-mask`.

**Requires AgentGuard 0.1.4 or later.** Check `agentguard --version` before using the commands below. You can [set time limits, share policy revisions and track reported usage](docs/local-0.1.4.md). Use `--exclusive` to prevent another AgentGuard session from starting with the same workspace root and data directory. Preview changes before restoring files.

To try the [offline recovery demo](scripts/recovery_demo.py) from a source checkout, pass the full path to your CLI binary. In PowerShell, run `python scripts/recovery_demo.py (Get-Command agentguard).Source`. In a POSIX shell, run `python3 scripts/recovery_demo.py "$(command -v agentguard)"`. The demo creates a disposable workspace.

```sh
agentguard run --exclusive --max-seconds 900 -- codex
agentguard preview
agentguard preview 1
agentguard preview --activity
```

```sh
# Inspect sessions, rules, and available checkpoints
agentguard status
agentguard rules
agentguard checkpoints
agentguard ui   # inspect sessions, respond to approvals in the original run
```

In a local build with the desktop app, `agentguard run --mission-control -- codex` opens the full console on the first approval. Only the window launched by that run receives its approval credentials. A separate `agentguard ui` window can view the request and select its session.

To restore a checkpoint, run `agentguard rewind 1` from the original workspace root, replacing `1` with the ID from `agentguard checkpoints`. The equivalent command is `agentguard rollback --checkpoint 1`. Use `--workspace` to specify the original root explicitly. AgentGuard checks the workspace before making changes.

**Rewind can remove ordinary files created after the checkpoint**, including files you created yourself. Save any work you want to keep first.

**Diagnosing slow starts.** Set `AGENTGUARD_TIMINGS=1` in the environment before running `agentguard run` to print local snapshot timings to standard error. The breakdown includes directory traversal, file capture, SQLite backup and the initial checkpoint. The initial snapshot total includes the checkpoint. Unset the variable to turn this off.

**Checkpoint compatibility in v0.1.5.** For workspaces with at least 256 files, the new snapshot engine can store small files together in compressed packs. It still reads older checkpoints. Keep the CLI and desktop app on the same build. Older releases cannot restore packed checkpoints, including safety checkpoints made during rewind.

Rewind uses SQLite’s backup API to restore live databases. Idle connections can stay open. A reader already inside a transaction sees its previous snapshot until that transaction ends. If a writer blocks the restore, finish its transaction and retry the same checkpoint. Rewind stops before changing ordinary files if it cannot back up or restore a live database.

Rewind preserves databases created after the checkpoint, databases without a usable snapshot, and live databases larger than 50 MiB. The result shows how many databases were left untouched.

## Desktop HUD & Flight Recorder Console

<table>
  <tr>
    <td width="38%" valign="top">
      <img src="docs/toast-hud.png" alt="Toast HUD pausing DELETE https://httpbin.org/delete" width="100%" />
      <p><sub><strong>Approval prompt</strong> · Review a paused request before deciding whether to allow or block it.</sub></p>
    </td>
    <td width="62%" valign="top">
      <img src="docs/mission-control.png" alt="Mission Control timeline showing Allowed, Blocked Policy, Secret Caught, Blocked 403, and app.sqlite + src/billing.ts next to Rewind" width="100%" />
      <p><sub><strong>Flight Recorder Console</strong> · Inspect recorded turns, network decisions, and available checkpoints for a session.</sub></p>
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
  CHILD -->|"Proxied traffic"| PROXY["HTTP / HTTPS / WebSocket proxy"]
  CHILD -->|"Configured loopback endpoint"| REV["Local model proxy"]
  PROXY -->|"Approval required"| HUD["Desktop or terminal prompt"]
  SUP -->|"Session baseline"| SNAP["File and SQLite checkpoints"]
  REV -->|"Recognized tool calls"| SNAP
  PROXY -->|"Recognized tool calls"| SNAP
  PROXY --> STORE["Flight recorder · SQLite WAL"]
  SNAP --> STORE
  STORE --> UI["Firewall Console · Timeline + Rewind"]
```

### What a supervised session covers

- **Traffic.** AgentGuard sets proxy and certificate variables for the child process. A client must honor those settings for inspection to work. AgentGuard keeps existing `NO_PROXY` entries and adds `localhost`, `127.0.0.1`, and `::1`. The default setup leaves the OS trust store unchanged.
- **Decisions.** AgentGuard can allow, block, or pause a request based on the destination, method, content it can inspect, and configured rules. Use `agentguard rules` to review persistent host rules.
- **Checkpoints.** AgentGuard stores file contents using BLAKE3 and zstd. It uses SQLite’s online backup API for recognized databases. Incremental SQLite capture has a 60 ms synchronous budget and may retry in the background. That budget does not describe total checkpoint or rewind time.
- **Turn history.** AgentGuard can identify tool calls in supported model responses. An unrecognized response may leave the session without a checkpoint for that turn. Check `agentguard checkpoints` before choosing a restore point.

<details>
<summary>Optional persistent host rules</summary>

These examples change policy for future sessions. Apply only the rules you intend to keep.

```sh
agentguard rules allow api.stripe.com
agentguard rules allow-readonly api.github.com
agentguard rules block pastebin.com
```

</details>

<h2 id="compatibility">Agent &amp; Runtime Support</h2>

### CLI agents

| Agent | Start a supervised session | Optional workspace hook |
| :--- | :--- | :--- |
| Claude Code | `agentguard run -- claude` | `agentguard hook install --target claude` |
| Codex CLI | `agentguard run -- codex` | No dedicated installer |
| Gemini CLI | `agentguard run -- gemini` | No dedicated installer |

The installer provides `agentguard`. Any shortcut such as `codex-guarded` needs to be set up separately.

### Editors and extensions

| Integration | What AgentGuard can configure | Coverage limits |
| :--- | :--- | :--- |
| Cursor | Wrap stdio MCP servers in `.cursor/mcp.json` or `~/.cursor/mcp.json` | Only wrapped server traffic goes through the MCP monitor. [Version 0.1.4](docs/local-0.1.4.md) also includes an experimental pre-tool hook. |
| Antigravity IDE | Wrap compatible stdio MCP servers and install a workspace `PreToolUse` hook | The hook checks tool calls that the IDE passes to it. |
| VS Code | Run a CLI in the integrated terminal. The [separately built VS Code extension](extensions/vscode/README.md) adds a launcher, checkpoint history, rewind previews and text comparisons. | Only the launched CLI is supervised. Other extensions, including Codex Chat, are separate. |

MCP wrapping and hooks do not intercept ordinary editor saves. A checkpoint can still include changes made by an editor in the same workspace during a supervised session.

The [experimental JetBrains plugin](extensions/jetbrains/README.md) shows checkpoint history and previews saved files. Apply a rewind from the CLI. Both editor extensions require a separate build from source and the matching 0.1.5 CLI.

### Local models and other runtimes

| Runtime | How to use it |
| :--- | :--- |
| Ollama | AgentGuard checks for a loopback `OLLAMA_HOST`. If unset, it probes `127.0.0.1:11434`. |
| LM Studio, vLLM, and compatible servers | Set `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` to the server’s loopback URL before launching the client through AgentGuard. The client must use that variable. |
| Git, Cargo, Node.js, Python, and other tools | Run the tool under `agentguard run`. Proxy settings and certificate support vary by client. See [Limitations](#limitations) for pinned TLS. |

If Ollama reports a CUDA host buffer allocation failure, check available system memory as well as VRAM. For clients that expose Ollama request options, try `"use_mmap": true` under `options`. On a 4 GiB RTX 2050, this allowed `gemma4:e2b` to load with CUDA and a 512-token context. Memory needs vary by model and context length.

From a source checkout, compare direct and supervised inference with an already installed model and a running local Ollama server. The test sends the same arithmetic prompt twice. It leaves your server configuration unchanged.

```sh
python scripts/check_ollama.py target/release/agentguard gemma4:e2b --compare --mmap
```

On Windows, use `target/release/agentguard.exe`. To test an explicit GPU layer count, add `--gpu-layers 32`. Check the Ollama server log for the actual backend and layer count.

### Configure MCP and hooks

Run `agentguard doctor` to check detected configs, certificate paths, and sandbox availability. Choose the integration you need.

**Stdio MCP.** Use `--config` to edit a single file. For example, run this from a Cursor project that already has a workspace MCP configuration.

```sh
agentguard mcp wrap --config .cursor/mcp.json
```

AgentGuard wraps entries with a `command` in `mcpServers`, including Claude’s nested `projects.*.mcpServers`. Restart the affected server so it launches through AgentGuard. The wrapper checks tool descriptions and input schemas for changes during the session. To undo the change, run `agentguard mcp unwrap --config .cursor/mcp.json`.

With CLI version 0.1.4 or later, select `--config .vscode/mcp.json` explicitly to wrap or unwrap VS Code's local stdio entries under `servers`. This requires strict JSON. Remote entries are left alone. VS Code files are excluded from automatic discovery.

Without `--config`, both `wrap` and `unwrap` process **all discovered configuration files**. These include `.mcp.json`, `~/.claude.json`, the Cursor paths above, `~/.gemini/config/mcp_config.json`, and `~/.gemini/antigravity/mcp_config.json`.

**Workspace hooks.** Run only the command for your client from the project root. Review existing hook settings first.

```sh
agentguard hook install --target claude        # writes .claude/settings.local.json
agentguard hook install --target antigravity   # writes .agents/hooks.json
```

<details>
<summary>Optional OS trust store changes</summary>

If a client ignores the per-process CA bundle and relies on system roots, review its trust settings before using `agentguard trust-ca`. This command changes trust outside the supervised process. It does not disable certificate pinning.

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
# cargo build --release -p agentguard-cli --no-default-features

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
| `crates/core-snapshot` | Incremental BLAKE3 + zstd snapshots, SQLite online backup, and workspace rewind |
| `crates/core-mcp` | Stdio JSON-RPC proxy and `tools/list` schema-drift blocker |
| `crates/core-sandbox` | Windows Restricted Token + Job Object, Linux Landlock, macOS Seatbelt |
| `crates/core-supervisor` | Process tree containment, loopback LLM forwarder detection, runtime env injection |
| `crates/core-ipc` | Local communication over named pipes or Unix sockets and `PreToolUse` checks |
| `crates/core-store` | SQLite WAL Flight Recorder storage for sessions, turns, HTTP/MCP traffic, host rules, checkpoints |

</details>

<h2 id="limitations">Limitations</h2>

- **Network coverage.** Traffic that bypasses the proxy is outside its inspection scope. With TLS passthrough, AgentGuard can apply destination rules at `CONNECT` time but cannot inspect the HTTP method or body inside the tunnel.
- **Process scope.** `--sandbox` adds platform-specific controls using Windows restricted tokens and Job Objects, Linux Landlock, or macOS Seatbelt. A supervised CLI does not put other applications in the sandbox.
- **Recovery scope.** Rewind can change files edited outside the agent session. It does not restore external services or guarantee a snapshot of every local file. Keep independent backups.
- **Release verification.** Preview binaries are unsigned. Check release checksums or GitHub build provenance using the [installation instructions](#install).

Read the [threat model](THREAT_MODEL.md) for design assumptions, the [security policy](SECURITY.md) for private reporting, and the [changelog](CHANGELOG.md) for version-specific fixes.

<h2 id="uninstall">Uninstall</h2>

Before removing AgentGuard, stop active sessions and save any checkpoints or configuration backups you want to keep.

1. Run `agentguard mcp unwrap --config .cursor/mcp.json` for each modified config, substituting its path. Use `agentguard mcp unwrap` to process all discovered configs.
2. Remove only the AgentGuard hook entries from `.claude/settings.local.json` or `.agents/hooks.json` in each workspace where you installed them.
3. *(Optional, only if you explicitly ran `trust-ca`)* Remove the local CA from your OS trust store:
   ```sh
   agentguard untrust-ca
   ```
4. For Homebrew, run `brew uninstall akshatrawat095/tap/agentguard`. For script installations, remove the installed binaries from `~/.local/bin` on macOS/Linux or `%LOCALAPPDATA%\AgentGuard\bin` on Windows.

Deleting `~/.agentguard` also removes local history, snapshots, and MCP configuration backups.

## Community feedback

### Optional monthly usage count

The [public dashboard](https://agentguard-community.vercel.app/usage.html) counts opted-in installations with a successful supervised run during a UTC month. This feature is in the development build and **off by default**. Check with `agentguard usage status`, opt in with `agentguard usage enable`, or stop and erase the local ID with `agentguard usage disable`.

The CLI sends only the month and a random monthly ID over HTTPS. It skips reporting when `CI` or `DO_NOT_TRACK` is set. An unsuccessful submission may retry on the next active day. The service stores hashes privately for deduplication and retains only counts for earlier months once the next active month begins. The host may process IP addresses in connection logs. Disabling reporting does not subtract an earlier count.

One data directory counts once per month. Reinstalling with fresh data, resetting consent or using multiple devices can add counts. Shared accounts can undercount. Public submissions can be automated, so this is an estimate of adoption.

Would you use AgentGuard again? [Share a public review](https://github.com/akshatrawat095/AgentGuard/discussions/1), [suggest a feature](https://github.com/akshatrawat095/AgentGuard/discussions/categories/ideas), or [ask a question](https://github.com/akshatrawat095/AgentGuard/discussions/categories/q-a). For security concerns, follow the [private reporting instructions](SECURITY.md).

The [optional survey](https://agentguard-community.vercel.app/) requires no login. It saves only aggregate answer counts. The host may process request logs. [View survey results](https://agentguard-community.vercel.app/#results).

[Release download statistics](https://agentguard-community.vercel.app/#downloads) include repeat downloads and automated checks. They cannot measure unique users. Each [daily GitHub Actions run](https://github.com/akshatrawat095/AgentGuard/actions/workflows/downloads.yml) records a snapshot by release and operating system.

## License

[MIT](LICENSE)
