# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - Unreleased

### Added
- **Zero-Root Scoped HTTPS Proxy & SSRF Guard (`core-proxy`):** Generates local `~/.agentguard/ca/bundle.pem` chaining system roots, existing CA env bundles, and local MITM root for wrapped child sessions (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT`) plus Node `undici` shim without modifying the OS trust store, and enforces single-resolve DNS IP pinning blocking cloud metadata endpoints and private-IP DNS rebinding (`403`).
- **Auto Local LLM Reverse Proxy (`core-proxy` + `core-supervisor`):** Auto-detects `OLLAMA_HOST` (or live `127.0.0.1:11434` within 15 ms) and loopback `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`, routing SSE and native Ollama NDJSON streams through `.env` redaction and pre-tool snapshots while keeping `NO_PROXY=localhost,127.0.0.1,::1` intact.
- **Pinned-TLS L4 Host Guard (`core-proxy`):** Enforces `CONNECT` host policies prior to TLS MITM, detects client pinning failures (`TlsPinnedL4Fallback`), pauses retries in the Toast HUD (`L4 Host Guard · Pinned TLS` amber badge), and tunnels approved hosts bidirectionally.
- **Phantom `.env` Vault (`core-vault`):** Injects format-preserving `PHANTOM_` tokens into child environments, unmasks only on matched target hosts, scrubs LLM prompts, blocks outbound leaks (`403`) across raw/JSON/Base64/URL encodings, and supports opt-in `--strict-env-mask` with ChaCha20-Poly1305 crash recovery.
- **Sub-Second File & WAL SQLite Snapshots (`core-snapshot` + `core-store`):** Incremental BLAKE3 + zstd blobs and SQLite Online Backup API snapshots on mutating LLM tool calls and dirty sessions, with millisecond restore via `agentguard rollback` or Console `Rewind`.
- **MCP Schema Pinning & `PreToolUse` Hooks (`core-mcp` + `core-ipc` + `app-cli`):** Canonical sorted-key JSON + BLAKE3 schema-drift detection across `mcp wrap`/`unwrap`, dangerous-command `PreToolUse` checks for Claude Code and Antigravity, OS sandbox containment (`--sandbox`), and `agentguard doctor`.
- **Native Desktop HUD & Firewall Console (`app-desktop` + `app-cli`):** Lazy-spawned borderless Tauri v2 + React 19 Toast HUD (zero idle WebView overhead until `ApprovalRequired`, with `400 ms` focus/input grace period) and Flight Recorder Console backed by peer-PID + ephemeral-token authenticated IPC.
- **Zero-Dependency Demo & Provenance Releases:** Stdlib-only `examples/demo/run_demo.py` live check against `httpbin.org`, single-line PowerShell/POSIX installers, and cross-platform CI + signed build provenance workflow.
