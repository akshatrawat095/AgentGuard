# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.1.5] - 2026-12-27

**Upgrade the CLI and desktop app together.** Version 0.1.5 reads older checkpoints. Older versions cannot restore packed checkpoints created by this release. Initial capture, preview and rewind can still take several minutes in workspaces with 100,000 files.

- Share snapshot reads across workers while preserving pack order. Set `AGENTGUARD_TIMINGS=1` to see startup timings.
- Check the packaged Windows CLI and desktop architectures and run recovery from the extracted CLI on both x64 and ARM64.
- Compare direct and supervised local Ollama requests with optional memory mapping and GPU layer settings in the test script.
- Keep approval controls in the original session, handle expired requests and ignore late refreshes after decisions.
- Restore moved folders and rescan if the filesystem watcher fails. Small files in large workspaces can share compressed snapshot packs. Earlier versions cannot restore these new packs.
- Count ordinary Ollama responses in the session activity report.
- Add optional monthly installation counts, disabled by default. Use `agentguard usage status` to inspect your setting.
- Exercise desktop startup, recovery and approval handling in validation workflows.

## [0.1.4] - 2026-12-19

### Recovery and session controls
- Keep live strict masking sessions separate from orphan recovery. Preserve environment file line endings, refuse duplicate masked keys and restrict new vault files on Unix.
- Update the bundled SQLite dependency. Capture small files concurrently, compare files in parallel during large previews and reuse safety checkpoint hashes during rewind.
- Add single-file recovery proposals, overlap warnings, editor approvals, local statement comparison and Rust, Node.js and Python test summaries in VS Code.
- Add optional exclusive workspace sessions, versioned team policy activation, an experimental Cursor hook and a JetBrains checkpoint preview.
- Exclude billing administrator and package publishing credentials from supervised child environments.
- Add a disposable SQLite recovery demo, optional live client checks and a daily OpenAI API project cost comparison.
- Support explicit VS Code stdio MCP configuration, scoped edit hooks, process deadlines and budgets based on reported tokens.
- Allow sandbox cancellation while waiting for process exit.
- Add `agentguard preview` to list workspace checkpoints and `agentguard preview <ID>` to inspect proposed changes before a rewind.
- Add a local VS Code extension for supervised CLI tasks, workspace history, text comparisons and build or test task results.

### Scope and limitations
- The VS Code and experimental JetBrains extensions build separately from source. JetBrains supports history and previews only. The Cursor hook remains experimental.
- Write limits apply to reported actions through compatible hooks. Usage budgets depend on provider reporting and cannot guarantee a billing cap.
- Review the [validation report](docs/validation-0.1.4.md) for test coverage and limitations.

### Packaging
- Prepare `agentguard-cli` and eight supporting libraries for crates.io. The executable remains `agentguard`. The desktop dashboard ships separately.

## [0.1.3] - 2026-12-14

### Fixed
- Concurrent snapshots of identical content now use separate temporary files. File capture errors stop checkpoint creation instead of silently omitting a file.
- Rewind now checks that the checkpoint belongs to the selected workspace before changing files.
- Rewind preserves SQLite databases missing from a checkpoint, including skipped and newly created databases, and leaves live databases larger than 50 MiB untouched.
- Live SQLite restores now use SQLite's backup API so idle connections see restored rows. If a writer blocks the restore, finish the transaction and retry the same checkpoint.
- Background database retries now update their original checkpoint without replacing it with later workspace changes.

### Added
- The CLI and desktop console report how many databases rewind left untouched.
- The README includes a recorded Windows self-test and a read-only `examples/demo/verify.py` helper for checking the billing code and invoices.

## [0.1.2] - 2026-12-13

### Fixed
- **WebSocket Extension Negotiation & TLS `close_notify` (`core-proxy`):** Stripped `Sec-WebSocket-Extensions` (such as `permessage-deflate`) across WebSocket upgrades so clients like OpenAI Codex do not emit compressed `RSV1` frames through `tokio-tungstenite`, logged `WS` entries (`101` / upstream errors) in `flight_recorder.db`, forwarded non-101 upstream HTTP responses intact, and flushed `AsyncWriteExt::shutdown()` on both upgraded WebSocket streams so `tokio-rustls` emits TLS `close_notify` cleanly without triggering client `UnexpectedEof` HTTP fallbacks.
- **Accurate WebSocket & JSON LLM Turn Grouping (`core-proxy`):** Grouped streamed LLM WebSocket events through a single per-response `SseTurnTap` (preserving pre-tool snapshots on `response.output_item.*` and preventing one turn row per token delta), and stopped creating empty turns on `GET` config/plugin calls or non-completion JSON telemetry `POST` responses.
- **Spawn-Failure & Close-Signal Session Cleanup (`app-cli`):** Added `SessionCleanupGuard` plus Windows `CTRL_BREAK`/`CTRL_CLOSE` and Unix `SIGTERM`/`SIGHUP` handling in `agentguard run` so failed child launches (`program not found`) and closed terminal windows still restore `.env`, tear down IPC/proxy servers, and mark sessions `error` instead of leaving `active` rows behind, and truncated long agent names cleanly in `agentguard status`.

## [0.1.1] - 2026-12-13

### Fixed
- **LLM API-Key Header & Query Unmasking (`core-proxy`):** Unmasked `PHANTOM_` credentials strictly for each secret's `allowed_hosts` in request headers (`Authorization`, `x-api-key`, `x-goog-api-key`), URL query parameters, and WebSocket handshakes even on `is_llm` providers (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`), while keeping prompt request bodies redacted.
- **Codex CLI (ChatGPT OAuth) & Gemini OAuth Turns (`core-proxy`):** Added `chatgpt.com` and `cloudcode-pa.googleapis.com` to `LLM_HOSTS`, mapped `chatgpt.com` to the `openai` provider, and added Responses API item support (`local_shell_call`, `shell_call`, `custom_tool_call`) in `SseTurnTap`.
- **Git Smart HTTP Reads (`core-proxy`):** Treated `POST */git-upload-pack` (`git clone` / `git fetch` / `git pull`) on `CODE_HOSTS` as read-only (`AutoPass`) while keeping `POST */git-receive-pack` (`git push`) paused for approval.
- **Windows `git` & `cargo` TLS Zero-Root Support (`core-supervisor`):** Injected `GIT_SSL_CAINFO`, `GIT_CONFIG_COUNT` (`http.sslBackend=openssl`, `http.sslCAInfo`), `CARGO_HTTP_CAINFO`, and `CARGO_HTTP_CHECK_REVOKE=false` (when unset) so HTTPS `git` and `cargo` commands pass without OS root trust edits.
- **Windows `.cmd` MCP & Real `~/.claude.json` Wrapping (`core-mcp` + `app-cli`):** Added `.exe`/`.cmd`/`.bat` lookup to `mcp run` so `npx` MCP servers run on Windows, supported nested `projects.*.mcpServers` and empty Claude state files during `mcp wrap`/`unwrap`, and added `~/.gemini/antigravity/mcp_config.json`.
- **Windows `\\?\` Path Normalization (`core-store` + `core-sandbox` + `core-snapshot` + `app-cli`):** Stripped Windows verbatim `\\?\` prefixes across canonical workspace paths and file watcher events so `--sandbox` `.cmd` processes stay in the workspace and incremental snapshots/rollbacks align cleanly, plus cleared read-only flags before deleting new files on rollback.
- **TUI Terminal Cleanliness & Toast Queue Fixes (`app-cli` + `app-desktop`):** Suppressed `PAUSED` / `L4 Host Guard` `stderr` lines when the GUI Toast HUD launched, defaulted CLI `tracing` logs to `error`, removed toast flicker on queued `resolve_approval`, and cleared expired prompts from backend state on `[1] Pre-Approve Retry`.
- **WebSocket Guard Parity (`core-proxy`):** Applied header leak detection and `PolicyEngine` rules before WebSocket upgrades, plus URL/header leak blocking toward LLM hosts while still redacting LLM prompt request bodies.
- **Read-Only GitHub GraphQL & Compressed MCP Inspection (`core-proxy`):** Auto-passed verified non-mutation `POST /graphql` queries on `CODE_HOSTS` (`api.github.com`, `gitlab.com`) while keeping mutations prompted, and bounded-decoded gzip/deflate/br HTTP MCP responses before `tools/list` schema pinning.
- **Concurrent Multi-Session IPC Isolation (`core-ipc` + `app-cli`):** Added `session_ipc_endpoint` fallback when `default_ipc_endpoint()` is already held by another session or `tray`/`daemon`, and stopped Unix IPC startup from unlinking active listener sockets.
- **Node `fetch()` Fallback Hardening (`core-supervisor`):** Fixed `undici-shim.cjs` for null-body HTTP status codes (`204`, `205`, `304`), added `AbortSignal` propagation, and wired TLS/socket `'error'` listeners so unhandled errors cannot crash Node.
- **CLI Brand Mark (`app-cli`):** Added TTY-only truecolor Split-Monogram logo matching `SplitMonogramMark` (`agentguard`, `doctor`, `status`, `rules`, `checkpoints`, `run`) while staying completely silent in non-TTY pipes, `--json`, `mcp run`, and `hook check`.

## [0.1.0] - 2026-12-13

### Added
- **Zero-Root Scoped HTTPS Proxy & SSRF Guard (`core-proxy`):** Generates local `~/.agentguard/ca/bundle.pem` chaining system roots, existing CA env bundles, and local MITM root for wrapped child sessions (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT`) plus Node `undici` shim without modifying the OS trust store, and enforces single-resolve DNS IP pinning blocking cloud metadata endpoints and private-IP DNS rebinding (`403`).
- **Auto Local LLM Reverse Proxy (`core-proxy` + `core-supervisor`):** Auto-detects `OLLAMA_HOST` (or live `127.0.0.1:11434` within 15 ms) and loopback `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`, routing SSE and native Ollama NDJSON streams through `.env` redaction and pre-tool snapshots while keeping `NO_PROXY=localhost,127.0.0.1,::1` intact.
- **Pinned-TLS L4 Host Guard (`core-proxy`):** Enforces `CONNECT` host policies prior to TLS MITM, detects client pinning failures (`TlsPinnedL4Fallback`), pauses retries in the Toast HUD (`L4 Host Guard · Pinned TLS` amber badge), and tunnels approved hosts bidirectionally.
- **Phantom `.env` Vault (`core-vault`):** Injects format-preserving `PHANTOM_` tokens into child environments, unmasks only on matched target hosts, scrubs LLM prompts, blocks outbound leaks (`403`) across raw/JSON/Base64/URL encodings, and supports opt-in `--strict-env-mask` with ChaCha20-Poly1305 crash recovery.
- **Sub-Second File & WAL SQLite Snapshots (`core-snapshot` + `core-store`):** Incremental BLAKE3 + zstd blobs and SQLite Online Backup API snapshots on mutating LLM tool calls and dirty sessions, with millisecond restore via `agentguard rollback` or Console `Rewind`.
- **MCP Schema Pinning & `PreToolUse` Hooks (`core-mcp` + `core-ipc` + `app-cli`):** Canonical sorted-key JSON + BLAKE3 schema-drift detection across `mcp wrap`/`unwrap`, dangerous-command `PreToolUse` checks for Claude Code and Antigravity, OS sandbox containment (`--sandbox`), and `agentguard doctor`.
- **Native Desktop HUD & Firewall Console (`app-desktop` + `app-cli`):** Lazy-spawned borderless Tauri v2 + React 19 Toast HUD (zero idle WebView overhead until `ApprovalRequired`, with `400 ms` focus/input grace period) and Flight Recorder Console backed by peer-PID + ephemeral-token authenticated IPC.
- **Zero-Dependency Demo & Provenance Releases:** Stdlib-only `examples/demo/run_demo.py` live check against `httpbin.org`, single-line PowerShell/POSIX installers, and cross-platform CI + signed build provenance workflow.
