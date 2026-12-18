# Threat Model & Security Guarantees

AgentGuard protects developer workstations when running autonomous coding agents (Claude Code, Codex, Gemini CLI, Cursor, Antigravity, Ollama, and local scripts) with shell and network access.

---

## Five User-Safety Invariants

1. **No automatic OS Root CA edits:** `agentguard run` writes `~/.agentguard/ca/bundle.pem` and injects scoped CA environment variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `DENO_CERT`). OS trust stores are never touched unless the user explicitly runs `agentguard trust-ca`.
2. **Zero global keyboard hooks or kernel drivers:** No `WH_KEYBOARD_LL`, no kernel filter drivers, no elevated Windows services, and no Electron/Chromium binary patching. HUD approvals are enforced via OS peer-PID IPC verification (`IsProcessInJob` / `SO_PEERCRED` / `LOCAL_PEERPID`), ephemeral 256-bit UI tokens passed over stdin, and a `400 ms` keyboard-input grace window when Toast alerts appear.
3. **Fail explicitly — never fake mutating `200 OK`:** Blocked HTTP/MCP actions return explicit `403` / JSON-RPC errors (`ACTION_BLOCKED_BY_LOCAL_POLICY`) so agents do not hallucinate successful remote writes.
4. **Zero disk `.env` tampering by default:** `SafeEnvOnly` replaces secrets strictly inside the wrapped child's environment (`envp`), keeping concurrent dev servers and migrations intact unless `--strict-env-mask` is explicitly requested.
5. **Clean exit:** `agentguard mcp unwrap`, `agentguard untrust-ca` (optional), removing workspace hooks, and deleting `~/.agentguard` restores the machine with zero persistent hooks or services.

---

## Guarantees & Explicit Boundaries

This matrix separates mechanisms **enforced in `v0.1.0`** from **planned hardening milestones (`v0.2.0 – v1.0`)**.

| Threat Class | Level | Current Mechanism (`v0.1.0`) | Planned Hardening (`v0.2.0 – v1.0`) |
| :--- | :--- | :--- | :--- |
| **MCP Rug-Pulls & Tool Tampering** | **Deterministic** | Sorted-key canonical JSON + BLAKE3 hashing of `description` + `inputSchema` pins tool definitions per server and blocks mutated `tools/list` tools before execution. | Formal RFC 8785 float/unicode normalization suite. |
| **Accidental File & WAL SQLite Destruction** | **Deterministic** | Pre-tool and post-run BLAKE3 + zstd workspace snapshots, SQLite Online Backup API (`60 ms` sync cap, `50 MB` DB skip), and workspace-root symlink/traversal checks (`ensure_safe_workspace_target`) during rollback. | Native `openat` + `O_NOFOLLOW` descriptors, general single-file cap + blob-store quotas (`2 GB / 10%` free disk), and burst-debounced GUI `agentguard watch`. |
| **Bearer / API-Key Exfiltration** | **Strong (`v0.1.0`)** | Swaps `.env*` secrets for `PHANTOM_` dummies in child `envp`, unmasks strictly for allowed target API hosts, scrubs LLM prompts (SSE/NDJSON/JSON/WS), blocks raw/JSON/Base64/URL-encoded leaks (`403`), pins single-resolve DNS lookups blocking cloud metadata (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`) and non-allowlisted loopback/RFC1918/CGNAT rebinding (`403`), and blocks `.env*` access at MCP/hook boundaries. | Privilege-separated `core-vault` (Windows DPAPI + Linux `secret-service` / user passphrase / `0600`) and bounded mod-3 Base64 anchor scanning (`L_max <= 256`). |
| **Pinned-TLS Binaries (`rustls`, embedded CAs)** | **L4 `CONNECT` Guard** | Enforces domain `host_rules` at HTTP `CONNECT` before TLS handshake, detects pinning failures (`TlsPinnedL4Fallback`), pauses retries on L4 Toast HUD, and pipes approved tunnels via `copy_bidirectional`. HTTP bodies inside L4 tunnels are not inspectable. | Opt-in `--block-pinned` fail-closed mode and Linux `CLONE_NEWNET` + native Rust UDS forwarder for stricter non-proxy bypass containment. |
| **Direct Disk `.env` Shell Reads** | **Conditional** | Compatible pre-tool hooks can deny reported reads. Strict masking covers eligible files. Direct reads, local output, transformed values and traffic that bypasses the proxy may escape observation. | Validate each client and platform in an isolated workspace. |
| **Concurrent workspace changes** | **Cooperative** | Exclusive sessions coordinate participating launches with the same workspace root and data directory. Independent tools, nested roots and direct recovery operations can still change files. | Stop other writers before applying a rewind. |
| **Managed policy changes** | **Host dependent** | Administrators control the policy directory through filesystem access. Users who control their launch environment can omit the policy. A hook checks reported paths at decision time and cannot prevent a later path swap. | Restrict file and launcher permissions separately. |
| **Local-Signing Auth (`SigV4` / `SCRAM` / `RS256`)** | **Out of Scope** | Generic `PHANTOM_` swapping invalidates client-computed HMAC/asymmetric signatures. Use short-lived STS/OIDC credentials instead. | Out of scope. |
| **Confused-Deputy Abuse on Allowed Hosts** | **Out of Scope** | Once a host (e.g. `api.github.com`) is allow-listed, authorized endpoints can still be misused unless restricted by method or MCP rules. | Fine-grained path/MCP policies. |
| **Compromised Host OS (Root / Admin)** | **Out of Scope** | Protects a healthy developer workstation from runaway or prompt-injected agents; cannot defend against pre-existing root/Administrator malware. | Out of scope. |
