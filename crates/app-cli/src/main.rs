mod activity;
mod editor;
mod policy;
mod usage;

#[cfg(feature = "tray")]
mod tray;

use std::collections::HashMap;
use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use core_ipc::{
    ApprovalHandler, IpcApprovalAction, IpcRequest, IpcResponse, IpcServer, IpcServerState,
    IpcStreamEvent, NoopApprovals, PendingPromptView, default_ipc_endpoint,
    evaluate_hook_tool_use, send_ipc_request, session_ipc_endpoint,
};
use core_proxy::{ApprovalAction, ApprovalRegistry, CaAuthority, ProxyEvent, ProxyServer, TurnEvent};
use core_snapshot::{SnapshotEngine, rollback_to_checkpoint, rollback_to_turn};
use core_store::{RuleAction, Store};
use core_supervisor::{
    LaunchConfig, SupervisorTracker, detect_local_llm_targets, format_local_llm_env_value,
    spawn_contained_supervised_with_ports, spawn_supervised, spawn_ui_process,
};
use core_vault::{IsolationMode, Vault, recover_pending_sessions, restore_session_files};

#[derive(Parser)]
#[command(name = "agentguard", version, about = "Local runtime guardrail, phantom .env vault & instant rewind for coding agents")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Control optional monthly installation counting. Off by default.
    Usage {
        #[command(subcommand)]
        action: usage::Action,
    },
    /// Validate a team policy. Optionally activate a version in a managed directory.
    TeamPolicy {
        file: PathBuf,
        /// Check write scopes against this workspace.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Store the revision and atomically replace this directory's active.json.
        #[arg(long)]
        activate_in: Option<PathBuf>,
    },
    /// Run a coding agent under the proxy, phantom vault, and turn-coupled snapshotter.
    Run {
        /// Mask untracked .env* files on disk in addition to process env injection.
        #[arg(long)]
        strict_env_mask: bool,
        /// Allow masking git-tracked .env* files when --strict-env-mask is set.
        #[arg(long)]
        force_tracked: bool,
        /// Enable native OS sandbox containment (core-sandbox) around the child process.
        #[arg(long)]
        sandbox: bool,
        /// Disable spawning the session-scoped Tauri approval toast even if available.
        #[arg(long)]
        no_ui: bool,
        /// Open the session's Mission Control for approvals instead of the compact toast.
        #[arg(long, conflicts_with_all = ["no_ui", "interactive"])]
        mission_control: bool,
        /// Prompt directly on stderr/tty for mid-flight approval pauses (1/2/3/k).
        #[arg(long)]
        interactive: bool,
        /// Working directory for the agent session.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Stop the supervised process tree after this many seconds (1-86400).
        #[arg(long)]
        max_seconds: Option<u64>,
        #[arg(long, hide = true, conflicts_with = "interactive", requires = "no_ui")]
        editor_port: Option<u16>,
        /// Restrict reported edit hooks to a workspace path. Repeat for more paths.
        /// Requires a compatible installed hook. Does not constrain direct writes.
        #[arg(long)]
        write_path: Vec<PathBuf>,
        /// Refuse concurrent AgentGuard runs in this workspace and data directory.
        #[arg(long)]
        exclusive: bool,
        /// Explicit JSON policy for time, reported usage and hook write paths.
        #[arg(long, conflicts_with_all = ["max_seconds", "write_path"])]
        policy: Option<PathBuf>,
        /// Agent command and arguments (e.g. claude, codex, gemini).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Optionally install the local Root CA into the OS trust store (only needed for static/Go binaries).
    TrustCa {
        /// Print the Root CA PEM path without modifying the OS trust store.
        #[arg(long)]
        print_path: bool,
    },
    /// Remove the AgentGuard Local Root CA from the OS trust store.
    UntrustCa,
    /// Rewind workspace disk state to a turn or checkpoint ID.
    #[command(visible_alias = "rewind")]
    Rollback {
        /// Checkpoint ID shorthand (equivalent to --checkpoint <ID>).
        #[arg(value_name = "CHECKPOINT_ID", conflicts_with_all = ["turn", "checkpoint"])]
        id: Option<i64>,
        #[arg(long)]
        turn: Option<i64>,
        #[arg(long)]
        checkpoint: Option<i64>,
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Preview a rewind without changing files. Omit ID to list workspace history.
    Preview {
        /// Summarize recent workspace sessions without request bodies (JSON).
        #[arg(long, conflicts_with = "id")]
        activity: bool,
        #[arg(value_name = "CHECKPOINT_ID")]
        id: Option<i64>,
        /// Show one checkpoint text file for a local diff (up to 1 MiB).
        #[arg(long, requires = "id")]
        file: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List recorded rollback checkpoints.
    Checkpoints {
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output raw JSON records for scripts and automation.
        #[arg(long)]
        json: bool,
    },
    /// Wrap, unwrap, or run MCP servers through the JSON-RPC wiretap.
    Mcp {
        #[command(subcommand)]
        sub: McpCommands,
    },
    /// Evaluate PreToolUse hook payloads from stdin (Antigravity, Claude Code, Gemini CLI).
    Hook {
        #[command(subcommand)]
        sub: HookCommands,
    },
    /// Inspect installation, CA trust, sandbox readiness, and discovered agent configs.
    Doctor {
        /// Output diagnostics as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect recent sessions, rules, and security alerts.
    Status {
        /// Output raw JSON records for scripts and automation.
        #[arg(long)]
        json: bool,
    },
    /// List or configure per-host HTTP policy rules.
    Rules {
        /// Output raw JSON rules for scripts and automation.
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        sub: Option<RuleCommands>,
    },
    /// Run the background IPC daemon cleanly.
    Daemon,
    /// Run the pure-Rust system tray beacon and background IPC service.
    Tray,
    /// Inspect sessions. For approvals use run --mission-control.
    Ui {
        #[arg(long)]
        session: Option<String>,
    },
}

#[derive(Subcommand)]
enum McpCommands {
    /// Wrap all servers in .mcp.json or ~/.claude.json via agentguard.
    Wrap {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Restore original MCP server commands in .mcp.json or ~/.claude.json.
    Unwrap {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Transparent stdio JSON-RPC proxy used by wrapped MCP entries.
    Run {
        #[arg(long, default_value = "mcp")]
        server: String,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum HookFormat {
    Cursor,
    Auto,
    Antigravity,
    Claude,
}

#[derive(Clone, Debug, PartialEq, Eq, clap::ValueEnum)]
enum HookTarget {
    Cursor,
    Claude,
    Antigravity,
}

#[derive(Subcommand)]
enum HookCommands {
    /// Read hook JSON from stdin and enforce PreToolUse guardrails.
    Check {
        #[arg(long)]
        tool: Option<String>,
        /// Wire protocol (`auto` detects Antigravity `toolCall` vs Claude/Gemini `tool_name`).
        #[arg(long, value_enum, default_value_t = HookFormat::Auto)]
        format: HookFormat,
    },
    /// Install a workspace hook for Claude, Cursor or Antigravity.
    Install {
        #[arg(long, value_enum, default_value_t = HookTarget::Claude)]
        target: HookTarget,
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RuleCommands {
    Allow {
        host: String,
        #[arg(default_value = "*")]
        method: String,
    },
    AllowReadonly {
        host: String,
    },
    Block {
        host: String,
        #[arg(default_value = "*")]
        method: String,
    },
}

struct ProxyApprovalBridge {
    inner: ApprovalRegistry,
}

impl ApprovalHandler for ProxyApprovalBridge {
    fn list_pending(&self) -> Vec<PendingPromptView> {
        self.inner
            .list_pending()
            .into_iter()
            .map(|p| PendingPromptView {
                id: p.id,
                session_id: p.session_id,
                method: p.method,
                host: p.host,
                path: p.path,
                reason: p.reason,
                secret_hits: p.secret_hits,
                client_timed_out: p.client_timed_out,
            })
            .collect()
    }

    fn resolve(&self, id: &str, action: IpcApprovalAction) -> bool {
        let mapped = match action {
            IpcApprovalAction::AllowOnce => ApprovalAction::AllowOnce,
            IpcApprovalAction::AllowReadOnlyForHost => ApprovalAction::AllowReadOnlyForHost,
            IpcApprovalAction::AllowAllForHost => ApprovalAction::AllowAllForHost,
            IpcApprovalAction::BlockAndMock403 => ApprovalAction::BlockAndMock403,
            IpcApprovalAction::KillAndRewind => ApprovalAction::KillAndRewind,
        };
        self.inner.resolve(id, mapped)
    }
}

fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    // Inspecting history must never trigger an unrelated vault restore.
    if !matches!(&cli.cmd, Some(Commands::Preview { .. } | Commands::TeamPolicy { .. } | Commands::Usage { .. })) {
        let recovered = recover_pending_sessions().context("could not recover a pending environment file")?;
        if recovered > 0 {
            eprintln!("[agentguard] recovered {recovered} orphaned .env vault session(s)");
        }
    }

    let Some(cmd) = cli.cmd else {
        let pal = AnsiPalette::stdout();
        if pal.enabled {
            print_stdout_brand_header(&pal, "Runtime Guardrail · Phantom Vault · Instant Rewind");
            println!();
        }
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };
    match cmd {
        Commands::Usage { action } => usage::configure(action),
        Commands::TeamPolicy { file, workspace, activate_in } => {
            let root = workspace.unwrap_or(std::env::current_dir()?).canonicalize()?;
            policy::manage(&file, &root, activate_in.as_deref())
        }
        Commands::Run {
            strict_env_mask,
            force_tracked,
            sandbox,
            no_ui,
            mission_control,
            interactive,
            workspace,
            max_seconds,
            editor_port,
            write_path,
            exclusive,
            policy,
            command,
        } => tokio::runtime::Runtime::new()?.block_on(cmd_run(
            strict_env_mask,
            force_tracked,
            sandbox,
            no_ui,
            mission_control,
            interactive,
            workspace,
            policy::Policy::load(policy.as_deref(), max_seconds, write_path)?.with_team(exclusive)?,
            editor_port,
            command,
        )),
        Commands::TrustCa { print_path } => cmd_trust_ca(print_path),
        Commands::UntrustCa => cmd_untrust_ca(),
        Commands::Preview { id, workspace, json, file, activity } => {
            cmd_preview(id, workspace, json, file.as_deref(), activity)
        }
        Commands::Rollback {
            id,
            turn,
            checkpoint,
            workspace,
        } => cmd_rollback(turn, checkpoint.or(id), workspace),
        Commands::Checkpoints {
            session,
            limit,
            json,
        } => cmd_checkpoints(session, limit, json),
        Commands::Mcp { sub } => tokio::runtime::Runtime::new()?.block_on(cmd_mcp(sub)),
        Commands::Hook { sub } => tokio::runtime::Runtime::new()?.block_on(cmd_hook(sub)),
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Status { json } => cmd_status(json),
        Commands::Rules { json, sub } => cmd_rules(json, sub),
        Commands::Daemon => tokio::runtime::Runtime::new()?.block_on(cmd_daemon()),
        Commands::Tray => {
            #[cfg(feature = "tray")]
            {
                tray::run_tray_loop()
            }
            #[cfg(not(feature = "tray"))]
            {
                bail!("built without the `tray` feature")
            }
        }
        Commands::Ui { session } => cmd_ui(session),
    }
}

async fn cmd_run(
    strict_env_mask: bool,
    force_tracked: bool,
    sandbox: bool,
    no_ui: bool,
    mission_control: bool,
    interactive: bool,
    workspace: Option<PathBuf>,
    policy: policy::Policy,
    editor_port: Option<u16>,
    command: Vec<String>,
) -> Result<()> {
    let ws = match workspace {
        Some(w) => w,
        None => std::env::current_dir()?,
    };
    let ws = core_store::canonicalize_clean(&ws);
    let scope = policy.scope(&ws)?;
    let _lease = policy::lease(&core_store::data_dir(), &ws, policy.exclusive || strict_env_mask)?;
    let mut editor = match editor_port {
        Some(port) => Some(editor::Editor::connect(port).await?),
        None => None,
    };

    let store = Store::open_default()?;
    let program = command[0].clone();
    let args = command[1..].to_vec();

    let session_id = store.start_session(&program, &ws)?;
    let _recovery_claim = if strict_env_mask {
        Some(core_vault::claim_recovery(&session_id)?.context("recovery journal already in use")?)
    } else {
        None
    };
    let mut session_guard = SessionCleanupGuard::new(store.clone(), session_id.clone());
    let mode = if strict_env_mask {
        IsolationMode::StrictFileMask
    } else {
        IsolationMode::SafeEnvOnly
    };
    let vault = Arc::new(Vault::from_workspace(&session_id, &ws, mode, force_tracked)?);
    let snapshot_start = std::time::Instant::now();
    let snapshot = Arc::new(SnapshotEngine::open(ws.clone(), session_id.clone(), store.clone())?);
    let base_cp = snapshot.checkpoint(None, "session_start", &[])?;
    if std::env::var_os("AGENTGUARD_TIMINGS").is_some() {
        eprintln!(
            "[agentguard] initial_snapshot_ms={} checkpoint_ms={} incremental_hashes={}",
            snapshot_start.elapsed().as_millis(),
            base_cp.elapsed_ms,
            base_cp.files_hashed
        );
    }

    let ca = Arc::new(CaAuthority::load_or_create()?);
    let tracker = SupervisorTracker::new();

    let kill_tracker = tracker.clone();
    let kill_store = store.clone();
    let kill_ws = ws.clone();
    let kill_cp = base_cp.checkpoint_id;
    let kill_fn: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |sid: &str| {
        kill_tracker.kill_session(sid);
        let _ = rollback_to_checkpoint(&kill_store, &kill_ws, kill_cp);
    });

    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut proxy = ProxyServer::start(
        bind_addr,
        session_id.clone(),
        store.clone(),
        vault.clone(),
        Some(snapshot.clone()),
        ca.clone(),
        Some(kill_fn),
    )
    .await?;

    let ipc_state = IpcServerState::new(
        store.clone(),
        tracker.clone(),
        Arc::new(ProxyApprovalBridge {
            inner: proxy.approvals.clone(),
        }),
    );
    let ui_auth_token = ipc_state.ui_auth_token.clone();
    let ipc_events_tx = ipc_state.events_tx.clone();
    let default_ep = default_ipc_endpoint();
    let ipc_srv = if send_ipc_request(&default_ep, &IpcRequest::Ping).await.is_ok() {
        IpcServer::start(ipc_state, Some(session_ipc_endpoint(&session_id))).await.ok()
    } else {
        match IpcServer::start(ipc_state.clone(), None).await {
            Ok(srv) => Some(srv),
            Err(_) => {
                IpcServer::start(ipc_state, Some(session_ipc_endpoint(&session_id)))
                    .await
                    .ok()
            }
        }
    };
    let ipc_ep = ipc_srv.as_ref().map(|s| s.endpoint.clone());

    let ui_toast_child: Arc<std::sync::Mutex<Option<std::process::Child>>> =
        Arc::new(std::sync::Mutex::new(None));

    let mut proxy_events = proxy.events.subscribe();
    let approvals = proxy.approvals.clone();
    let ev_session = session_id.clone();
    let ui_child_for_ev = ui_toast_child.clone();
    let ui_ep = ipc_ep.clone();
    let ui_tok = ui_auth_token.clone();
    let ev_task = tokio::spawn(async move {
        while let Ok(ev) = proxy_events.recv().await {
            match ev {
                ProxyEvent::ApprovalRequired(info) => {
                    let _ = ipc_events_tx.send(IpcStreamEvent::ApprovalRequired(PendingPromptView {
                        id: info.id.clone(),
                        session_id: info.session_id.clone(),
                        method: info.method.clone(),
                        host: info.host.clone(),
                        path: info.path.clone(),
                        reason: info.reason.clone(),
                        secret_hits: info.secret_hits,
                        client_timed_out: info.client_timed_out,
                    }));
                    if editor_port.is_some() {
                        let decision = match editor.as_mut() {
                            Some(channel) => tokio::time::timeout(
                                std::time::Duration::from_secs(45),
                                channel.decide(&info),
                            ).await.ok().and_then(Result::ok),
                            None => None,
                        };
                        if decision.is_none() {
                            editor = None;
                            eprintln!("[agentguard] Editor approval unavailable. Blocking this and subsequent prompts.");
                        }
                        approvals.resolve(&info.id, decision.unwrap_or(ApprovalAction::BlockAndMock403));
                        continue;
                    }
                    // Only a server owned by this run can authenticate its approval window.
                    let ui_active = !no_ui && ui_ep.as_deref().is_some_and(|ep| {
                        ensure_approval_ui_running(&ui_child_for_ev, ep, &ui_tok,
                            mission_control.then_some(info.session_id.as_str()))
                    });
                    let pal = AnsiPalette::stderr();
                    if interactive || !ui_active {
                        eprintln!(
                            "\n{} PAUSED {} https://{}{} ({})",
                            pal.crimson_bold("◧"),
                            info.method,
                            info.host,
                            info.path,
                            info.reason
                        );
                    }
                    if interactive {
                        eprint!(
                            "{} [1] Allow Once  [2] Read-Only  [3] Block 403  [k] Kill & Rewind > ",
                            pal.teal("◧")
                        );
                        let approvals_c = approvals.clone();
                        let id = info.id.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let mut line = String::new();
                            let _ = std::io::stdin().read_line(&mut line);
                            let action = match line.trim() {
                                "1" => ApprovalAction::AllowOnce,
                                "2" => ApprovalAction::AllowReadOnlyForHost,
                                "k" | "K" => ApprovalAction::KillAndRewind,
                                _ => ApprovalAction::BlockAndMock403,
                            };
                            approvals_c.resolve(&id, action);
                        })
                        .await;
                    }
                }
                ProxyEvent::ApprovalClientTimedOut { id } => {
                    let _ = ipc_events_tx.send(IpcStreamEvent::ApprovalClientTimedOut { id });
                }
                ProxyEvent::ApprovalResolved { id, action } => {
                    let mapped = match action {
                        ApprovalAction::AllowOnce => IpcApprovalAction::AllowOnce,
                        ApprovalAction::AllowReadOnlyForHost => IpcApprovalAction::AllowReadOnlyForHost,
                        ApprovalAction::AllowAllForHost => IpcApprovalAction::AllowAllForHost,
                        ApprovalAction::BlockAndMock403 => IpcApprovalAction::BlockAndMock403,
                        ApprovalAction::KillAndRewind => IpcApprovalAction::KillAndRewind,
                    };
                    let _ = ipc_events_tx.send(IpcStreamEvent::ApprovalResolved { id, action: mapped });
                }
                ProxyEvent::Turn(turn_ev) => {
                    let (tid, kind) = match &turn_ev {
                        TurnEvent::TurnStarted { turn_id, .. } => (*turn_id, "turn_started"),
                        TurnEvent::ToolCallDetected { turn_id, .. } => (*turn_id, "tool_call"),
                        TurnEvent::PreToolSnapshot { turn_id, .. } => (*turn_id, "snapshot"),
                        TurnEvent::TurnCompleted { turn_id, .. } => (*turn_id, "turn_completed"),
                    };
                    let _ = ipc_events_tx.send(IpcStreamEvent::TurnUpdated {
                        session_id: ev_session.clone(),
                        turn_id: tid,
                        kind: kind.into(),
                    });
                }
                ProxyEvent::TlsPinnedL4Fallback { host, detail, .. } => {
                    let _ = ipc_events_tx.send(IpcStreamEvent::SecurityAlert {
                        kind: "tls_pinned_l4_fallback".into(),
                        severity: "warn".into(),
                        detail: detail.clone(),
                    });
                    if interactive || no_ui || !has_live_toast_ui(&ui_child_for_ev) {
                        eprintln!("[agentguard] L4 Host Guard ({host}): {detail}");
                    }
                }
            }
        }
    });

    let mut extra_env = HashMap::new();
    if let Some(scope) = scope {
        eprintln!("[agentguard] Scoped edit checks require an installed hook. Direct writes are outside hook coverage.");
        extra_env.insert(policy::SCOPE_ENV.into(), scope);
    }
    extra_env.insert("AGENTGUARD_SESSION_ID".into(), session_id.clone());
    extra_env.insert(
        "AGENTGUARD_BASELINE_CHECKPOINT".into(),
        base_cp.checkpoint_id.to_string(),
    );

    let local_llms = detect_local_llm_targets();
    let mut local_llm_ports = Vec::new();
    for target in &local_llms {
        match proxy
            .spawn_local_llm_forwarder(&target.upstream_origin, &target.provider)
            .await
        {
            Ok(fwd_addr) => {
                extra_env.insert(
                    target.env_var.clone(),
                    format_local_llm_env_value(fwd_addr.port(), target),
                );
                if !local_llm_ports.contains(&fwd_addr.port()) {
                    local_llm_ports.push(fwd_addr.port());
                }
            }
            Err(e) => {
                tracing::warn!("local LLM reverse proxy failed for {}: {e}", target.env_var);
            }
        }
    }

    let launch_cfg = LaunchConfig {
        program,
        args,
        workdir: ws.clone(),
        proxy_addr: proxy.addr,
        ca_cert_path: proxy.ca_cert_path.clone(),
        env_overrides: vault.env_overrides(),
        extra_env,
    };
    let pal = AnsiPalette::stderr();
    print_run_startup_banner(
        &pal,
        &session_id[..8],
        proxy.addr,
        base_cp.checkpoint_id,
        vault.secrets().len(),
        sandbox,
    );

    let mut ipc_srv = ipc_srv;
    let spawn_res = if sandbox {
        spawn_contained_supervised_with_ports(&tracker, &session_id, &launch_cfg, &local_llm_ports)
    } else {
        spawn_supervised(&tracker, &session_id, &launch_cfg)
    };
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(err) => {
            ev_task.abort();
            if let Some(mut srv) = ipc_srv.take() {
                srv.shutdown();
            }
            proxy.shutdown();
            let _ = restore_session_files(&session_id);
            let _ = store.end_session(&session_id, "error");
            session_guard.disarm();
            return Err(err.into());
        }
    };

    if let Some(limit) = policy.reported_tokens {
        eprintln!("[agentguard] Stop at {limit} reported tokens. Missing or late usage can exceed this estimate.");
    }
    let exit_code = tokio::select! {
        _ = async {
            let Some(limit) = policy.reported_tokens else {
                return std::future::pending::<()>().await;
            };
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                match store.reported_usage(&session_id) {
                    Ok((Some(total), _)) if total >= limit => break,
                    Err(err) => {
                        eprintln!("[agentguard] Usage check failed: {err}");
                        break;
                    }
                    _ => (),
                }
            }
        } => {
            eprintln!("[agentguard] Stopping the process tree under the reported usage policy.");
            child.kill_tree();
            125
        }
        _ = async {
            match policy.seconds {
                Some(seconds) => tokio::time::sleep(std::time::Duration::from_secs(seconds)).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            eprintln!("[agentguard] Time limit reached. Stopping the supervised process tree.");
            child.kill_tree();
            124
        }
        res = child.wait() => {
            match res {
                Ok(status) => status.code().unwrap_or(1),
                Err(_) => 1,
            }
        }
        _ = wait_for_interrupt() => {
            eprintln!("\n{} interrupt received; terminating process tree...", pal.crimson_bold("◧ agentguard"));
            child.kill_tree();
            130
        }
    };

    ev_task.abort();
    if let Ok(mut guard) = ui_toast_child.lock() {
        if let Some(mut ui) = guard.take() {
            let _ = ui.kill();
            let _ = ui.wait();
        }
    }
    if let Some(mut srv) = ipc_srv.take() {
        srv.shutdown();
    }
    proxy.shutdown();
    restore_session_files(&session_id).context("could not restore masked environment files")?;
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    if let Err(error) = snapshot.checkpoint_if_changed(None, "session_end", &[]) {
        eprintln!("[agentguard] Session end checkpoint failed: {error}");
    }
    let _ = store.end_session(&session_id, if exit_code == 0 { "exited" } else { "error" });
    session_guard.disarm();

    let http_count = store.count_http_calls(&session_id).unwrap_or(0);
    let end_tag = if exit_code == 0 {
        pal.teal("◧ agentguard")
    } else {
        pal.crimson_bold("◧ agentguard")
    };
    eprintln!(
        "{} exited code={}  http_calls={}  baseline_cp={}",
        end_tag, exit_code, http_count, base_cp.checkpoint_id
    );

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    usage::after_success().await;
    Ok(())
}

fn cmd_trust_ca(print_path: bool) -> Result<()> {
    let ca = CaAuthority::load_or_create()?;
    if print_path {
        println!("{}", ca.ca_cert_path().display());
        return Ok(());
    }
    let msg = ca.install_in_os_trust_store()?;
    println!("{msg}");
    Ok(())
}

fn cmd_untrust_ca() -> Result<()> {
    let ca = CaAuthority::load_or_create()?;
    let msg = ca.remove_from_os_trust_store()?;
    println!("{msg}");
    Ok(())
}

fn cmd_preview(
    id: Option<i64>,
    workspace: Option<PathBuf>,
    json: bool,
    file: Option<&str>,
    activity: bool,
) -> Result<()> {
    let ws = core_store::canonicalize_clean(&workspace.unwrap_or(std::env::current_dir()?));
    let store = Store::open_default()?;
    if activity {
        println!("{}", serde_json::to_string(&activity::recent(&store, &ws)?)?);
        return Ok(());
    }
    let Some(id) = id else {
        let history = store.workspace_history(&ws)?;
        if json {
            println!("{}", serde_json::to_string(&history)?);
        } else if history.is_empty() {
            println!("No checkpoints for this workspace.");
        } else {
            for cp in history {
                println!("{}  {}  {}  {}", cp.id, cp.agent, cp.label, cp.status);
            }
        }
        return Ok(());
    };
    if let Some(path) = file {
        let text = core_snapshot::checkpoint_text(&store, &ws, id, path)?;
        if json {
            println!("{}", serde_json::to_string(&text)?);
        } else {
            print!("{text}");
        }
        return Ok(());
    }
    let plan = core_snapshot::preview_checkpoint(&store, &ws, id)?;
    if json {
        println!("{}", serde_json::to_string(&plan)?);
        return Ok(());
    }
    println!("Checkpoint {id} (preview only). Changes may include your own edits.");
    for (label, files) in [
        ("Remove", &plan.remove),
        ("Replace", &plan.replace),
        ("Recreate", &plan.recreate),
        ("Restore database", &plan.restore_databases),
        ("Leave database untouched", &plan.preserve_databases),
    ] {
        println!("{label} ({})", files.len());
        for path in files {
            println!("  {path:?}");
        }
    }
    println!("External actions and ignored files are outside this preview.");
    Ok(())
}

fn cmd_rollback(turn: Option<i64>, checkpoint: Option<i64>, workspace: Option<PathBuf>) -> Result<()> {
    let ws = match workspace {
        Some(w) => w,
        None => std::env::current_dir()?,
    };
    let ws = core_store::canonicalize_clean(&ws);
    let store = Store::open_default()?;
    let report = if let Some(cp_id) = checkpoint {
        rollback_to_checkpoint(&store, &ws, cp_id)?
    } else if let Some(turn_id) = turn {
        rollback_to_turn(&store, &ws, turn_id)?
    } else {
        bail!("specify a checkpoint ID (`agentguard rollback 1`), `--checkpoint <ID>`, or `--turn <ID>`");
    };
    println!(
        "Rolled back in {} ms (restored {}, deleted {}, databases left untouched {}; pre-rollback safety checkpoint={})",
        report.elapsed_ms,
        report.restored_files,
        report.deleted_files,
        report.preserved_databases,
        report.pre_rollback_checkpoint_id
    );
    Ok(())
}

fn cmd_checkpoints(session: Option<String>, limit: usize, json: bool) -> Result<()> {
    let store = Store::open_default()?;
    let list = store.list_checkpoints(session.as_deref(), limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    let pal = AnsiPalette::stdout();
    if list.is_empty() {
        println!("{} No checkpoints recorded.", pal.teal("◧ AgentGuard"));
        return Ok(());
    }
    print_stdout_brand_header(&pal, &format!("Checkpoints ({})", list.len()));
    println!();
    let stage_w = list
        .iter()
        .map(|c| c.label.len())
        .max()
        .unwrap_or(13)
        .max(13)
        + 2;
    println!(
        "  {} {} {} {} {}",
        pal.cocoa(&format!("{:<8}", "ID")),
        pal.cocoa(&format!("{:<10}", "SESSION")),
        pal.cocoa(&format!("{:<stage_w$}", "STAGE")),
        pal.cocoa(&format!("{:<6}", "TURN")),
        pal.cocoa("TIMESTAMP")
    );
    for cp in list {
        let sid = &cp.session_id[..8.min(cp.session_id.len())];
        let id_col = format!("cp={}", cp.id);
        let turn_col = cp
            .turn_id
            .map(|t| format!("#{t}"))
            .unwrap_or_else(|| "-".into());
        let ts_col = format_utc_ts(cp.ts);
        println!(
            "  {:<8} {:<10} {:<stage_w$} {:<6} {}",
            id_col, sid, cp.label, turn_col, ts_col
        );
    }
    Ok(())
}

async fn cmd_mcp(sub: McpCommands) -> Result<()> {
    match sub {
        McpCommands::Wrap { config } => {
            let paths = resolve_mcp_config_paths(config)?;
            let exe = std::env::current_exe().context("resolve agentguard binary path")?;
            for path in paths {
                let count = core_mcp::wrap_mcp_config(&path, &exe)?;
                println!("Wrapped {count} MCP server(s) in {}", path.display());
            }
            Ok(())
        }
        McpCommands::Unwrap { config } => {
            let paths = resolve_mcp_config_paths(config)?;
            for path in paths {
                let count = core_mcp::unwrap_mcp_config(&path)?;
                println!("Unwrapped {count} MCP server(s) in {}", path.display());
            }
            Ok(())
        }
        McpCommands::Run { server, command } => {
            let store = Store::open_default()?;
            let session_id = std::env::var("AGENTGUARD_SESSION_ID")
                .unwrap_or_else(|_| "mcp-standalone".into());
            let code = core_mcp::run_stdio_shim(
                &server,
                &command[0],
                &command[1..],
                store,
                session_id,
            )
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
    }
}

fn candidate_mcp_paths() -> Vec<(&'static str, PathBuf)> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    vec![
        ("Claude (global)", home.join(".claude.json")),
        ("Workspace .mcp.json", PathBuf::from(".mcp.json")),
        ("Cursor (workspace)", PathBuf::from(".cursor").join("mcp.json")),
        ("Cursor (global)", home.join(".cursor").join("mcp.json")),
        ("Antigravity (global)", home.join(".gemini").join("config").join("mcp_config.json")),
        ("Antigravity (legacy)", home.join(".gemini").join("antigravity").join("mcp_config.json")),
    ]
}

fn resolve_mcp_config_paths(explicit: Option<PathBuf>) -> Result<Vec<PathBuf>> {
    if let Some(p) = explicit {
        return Ok(vec![p]);
    }
    let found: Vec<PathBuf> = candidate_mcp_paths()
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.exists())
        .collect();
    if found.is_empty() {
        bail!(
            "no MCP config found (.mcp.json, .cursor/mcp.json, ~/.gemini/config/mcp_config.json, ~/.claude.json); pass --config <path>"
        );
    }
    Ok(found)
}

async fn cmd_hook(sub: HookCommands) -> Result<()> {
    match sub {
        HookCommands::Check { tool, format } => {
            let mut raw = String::new();
            std::io::stdin().read_to_string(&mut raw)?;
            let raw_clean = raw.trim_start_matches('\u{feff}');
            let val: serde_json::Value = if raw_clean.trim().is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_str(raw_clean).unwrap_or_else(|_| serde_json::json!({ "raw": raw_clean }))
            };

            let has_tool_call = val.get("toolCall").is_some();
            if matches!(format, HookFormat::Cursor)
                && (has_tool_call || tool.is_some() || !val["tool_input"].is_object()
                    || val["tool_name"].as_str().is_none_or(|s| s.trim().is_empty()))
            {
                println!("{}", serde_json::json!({"permission":"deny","user_message":"Invalid Cursor tool request"}));
                return Ok(());
            }
            let use_antigravity = match format {
                HookFormat::Antigravity => true,
                HookFormat::Claude | HookFormat::Cursor => false,
                HookFormat::Auto => has_tool_call,
            };

            let (tool_name, input_json) = if has_tool_call {
                let tc = &val["toolCall"];
                let name = tool
                    .or_else(|| tc.get("name").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_else(|| "run_command".into());
                let args = tc.get("args").cloned().unwrap_or_else(|| tc.clone());
                (name, args)
            } else {
                let name = tool
                    .or_else(|| val.get("tool_name").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_else(|| "Bash".into());
                let input = val.get("tool_input").cloned().unwrap_or(val);
                (name, input)
            };

            let ep = default_ipc_endpoint();
            let req = IpcRequest::HookCheck {
                session_id: std::env::var("AGENTGUARD_SESSION_ID").ok(),
                tool_name: tool_name.clone(),
                input_json: input_json.clone(),
            };
            let (mut allow, mut reason) = match send_ipc_request(&ep, &req).await {
                Ok(IpcResponse::HookVerdict { allow, reason }) => (allow, reason),
                _ => evaluate_hook_tool_use(&tool_name, &input_json),
            };
            if allow && let Some(scope) = std::env::var_os(policy::SCOPE_ENV) {
                let cwd = core_store::canonicalize_clean(&std::env::current_dir()?);
                if let Err(err) = policy::check(&scope.to_string_lossy(), &cwd, &tool_name, &input_json) {
                    allow = false;
                    reason = Some(format!("AgentGuard task policy: {err}"));
                }
            }

            if matches!(format, HookFormat::Cursor) {
                let verdict = if allow {
                    serde_json::json!({"permission": "allow"})
                } else {
                    serde_json::json!({"permission":"deny","user_message":reason.unwrap_or_else(|| "Invalid or blocked Cursor tool request".into())})
                };
                println!("{verdict}");
                return Ok(());
            }
            if use_antigravity {
                let resp = if allow {
                    serde_json::json!({ "decision": "allow" })
                } else {
                    serde_json::json!({
                        "decision": "deny",
                        "reason": reason.unwrap_or_else(|| "Blocked by AgentGuard".into()),
                    })
                };
                println!("{resp}");
                return Ok(());
            }

            if !allow {
                let msg = reason.unwrap_or_else(|| "Blocked by AgentGuard".into());
                eprintln!("{msg}");
                std::process::exit(2);
            }
            Ok(())
        }
        HookCommands::Install { target, workspace } => {
            let ws = match workspace {
                Some(w) => w,
                None => std::env::current_dir()?,
            };
            let exe = std::env::current_exe().context("resolve agentguard binary path")?;
            let quoted_exe = if exe.to_string_lossy().contains(' ') {
                format!("\"{}\"", exe.display())
            } else {
                exe.display().to_string()
            };
            match target {
                HookTarget::Cursor => {
                    let dir = ws.join(".cursor");
                    std::fs::create_dir_all(&dir)?;
                    if dir.canonicalize()?.parent() != Some(ws.canonicalize()?.as_path()) {
                        bail!("Cursor configuration is outside the workspace");
                    }
                    let path = dir.join("hooks.json");
                    let config = serde_json::json!({"version":1,"hooks":{"preToolUse":[{
                        "command":"agentguard hook check --format cursor", "failClosed":true
                    }]}});
                    let mut file = std::fs::File::create_new(&path)
                        .context("Cannot create .cursor/hooks.json. For existing hooks, merge the AgentGuard preToolUse entry manually.")?;
                    serde_json::to_writer_pretty(&mut file, &config)?;
                    println!("Created {}. Ensure AgentGuard 0.1.4 or later is on Cursor's PATH.", path.display());
                }
                HookTarget::Antigravity => {
                    let path = ws.join(".agents").join("hooks.json");
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut doc: serde_json::Value = if path.is_file() {
                        serde_json::from_str(&std::fs::read_to_string(&path)?)?
                    } else {
                        serde_json::json!({})
                    };
                    {
                        let obj = doc.as_object_mut().context("expected a hooks object")?;
                        obj.insert(
                            "agentguard-pretool".into(),
                            serde_json::json!({
                                "PreToolUse": [{
                                    "matcher": "run_command|write_to_file|replace_file_content|multi_replace_file_content|view_file",
                                    "hooks": [{
                                        "type": "command",
                                        "command": format!("{quoted_exe} hook check --format antigravity"),
                                        "timeout": 5
                                    }]
                                }]
                            }),
                        );
                    }
                    std::fs::write(&path, serde_json::to_string_pretty(&doc)?)?;
                    println!("Installed Antigravity PreToolUse hook in {}", path.display());
                }
                HookTarget::Claude => {
                    let path = ws.join(".claude").join("settings.local.json");
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut doc: serde_json::Value = if path.is_file() {
                        serde_json::from_str(&std::fs::read_to_string(&path)?)?
                    } else {
                        serde_json::json!({})
                    };
                    let root = doc.as_object_mut().context("expected a settings object")?;
                    let hooks = root
                        .entry("hooks")
                        .or_insert_with(|| serde_json::json!({}));
                    {
                        let hobj = hooks.as_object_mut().context("expected a hooks object")?;
                        let pre = hobj
                            .entry("PreToolUse")
                            .or_insert_with(|| serde_json::json!([]));
                        {
                            let arr = pre.as_array_mut().context("expected a PreToolUse array")?;
                            let cmd_str = format!("{quoted_exe} hook check --format claude");
                            let already = arr.iter().any(|item| item.to_string().contains("hook check"));
                            if !already {
                                arr.push(serde_json::json!({
                                    "matcher": "Bash|Write|Edit|Read",
                                    "hooks": [{
                                        "type": "command",
                                        "command": cmd_str
                                    }]
                                }));
                            }
                        }
                    }
                    std::fs::write(&path, serde_json::to_string_pretty(&doc)?)?;
                    println!("Installed Claude Code PreToolUse hook in {}", path.display());
                }
            }
            Ok(())
        }
    }
}

fn cmd_doctor(json: bool) -> Result<()> {
    let ca_dir = core_store::ca_dir();
    let root_ca = ca_dir.join("root.pem");
    let bundle_ca = ca_dir.join("bundle.pem");
    let ca_trusted = check_ca_trusted(&root_ca);
    let ui_bin = find_ui_binary();
    let on_path = binary_on_path(if cfg!(windows) { "agentguard.exe" } else { "agentguard" });
    let configs: Vec<serde_json::Value> = candidate_mcp_paths()
        .into_iter()
        .map(|(label, p)| {
            serde_json::json!({
                "name": label,
                "path": p.display().to_string(),
                "present": p.is_file(),
            })
        })
        .collect();
    let agy_hook = Path::new(".agents").join("hooks.json");

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "on_path": on_path,
                "ui_binary": ui_bin.as_ref().map(|p| p.display().to_string()),
                "root_ca": root_ca.display().to_string(),
                "root_ca_exists": root_ca.is_file(),
                "combined_bundle_exists": bundle_ca.is_file(),
                "os_ca_trusted": ca_trusted,
                "sandbox": if cfg!(windows) {
                    "windows_restricted_token_job"
                } else if cfg!(target_os = "linux") {
                    "linux_landlock"
                } else if cfg!(target_os = "macos") {
                    "macos_seatbelt"
                } else {
                    "unsupported"
                },
                "mcp_configs": configs,
                "antigravity_hook_present": agy_hook.is_file(),
            }))?
        );
        return Ok(());
    }

    let pal = AnsiPalette::stdout();
    print_stdout_brand_header(
        &pal,
        &format!("System Diagnostics ({}/{})", std::env::consts::OS, std::env::consts::ARCH),
    );
    println!();
    let check_line = |ok: bool, label: &str, detail: &str| {
        let mark = if ok {
            pal.teal("OK   ")
        } else {
            pal.crimson_bold("MISS ")
        };
        println!("  {} {:<22} {}", mark, label, detail);
    };

    let opt_line = |ok: bool, label: &str, ok_detail: &str, opt_detail: &str| {
        let mark = if ok { pal.teal("OK   ") } else { pal.cocoa("OPT  ") };
        let detail = if ok { ok_detail } else { opt_detail };
        println!("  {} {:<22} {}", mark, label, detail);
    };

    check_line(on_path, "CLI on PATH", if on_path { "resolvable in shell" } else { "add release dir to PATH" });
    check_line(
        ui_bin.is_some(),
        "Desktop UI binary",
        &ui_bin
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "agentguard-ui not found beside agentguard".into()),
    );
    opt_line(
        root_ca.is_file() && bundle_ca.is_file(),
        "Env CA bundle",
        &bundle_ca.display().to_string(),
        "auto-created locally on first `agentguard run` (zero OS changes)",
    );
    opt_line(
        ca_trusted,
        "OS CA trust store",
        "trusted (`agentguard untrust-ca` removes it)",
        "not modified (optional; only needed for Go/static binaries)",
    );
    check_line(
        cfg!(any(windows, target_os = "linux", target_os = "macos")),
        "OS Sandbox",
        if cfg!(windows) {
            "Windows Restricted Token + Job Object"
        } else if cfg!(target_os = "linux") {
            "Linux Landlock"
        } else {
            "macOS Seatbelt"
        },
    );

    println!("\n  {}", pal.cocoa("Discovered Integrations:"));
    for item in configs {
        let present = item["present"].as_bool().unwrap_or(false);
        let mark = if present { pal.teal("found") } else { "none ".into() };
        println!(
            "    {}  {:<22} {}",
            mark,
            item["name"].as_str().unwrap_or(""),
            item["path"].as_str().unwrap_or("")
        );
    }
    println!(
        "    {}  {:<22} {}",
        if agy_hook.is_file() { pal.teal("found") } else { "none ".into() },
        "Antigravity Hook",
        agy_hook.display()
    );
    Ok(())
}

fn check_ca_trusted(root_ca: &Path) -> bool {
    #[cfg(windows)]
    {
        let _ = root_ca;
        std::process::Command::new("certutil")
            .args(["-user", "-verifystore", "Root", "AgentGuard Local Root CA"])
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("security")
            .args(["verify-cert", "-c"])
            .arg(root_ca)
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = root_ca;
        Path::new("/usr/local/share/ca-certificates/agentguard-ca.crt").is_file()
    }
}

fn binary_on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(name).is_file()))
        .unwrap_or(false)
}

fn cmd_status(json: bool) -> Result<()> {
    let store = Store::open_default()?;
    let sessions = store.list_sessions(10)?;
    let events = store.list_security_events(10)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sessions": sessions,
                "security_events": events,
            }))?
        );
        return Ok(());
    }
    let pal = AnsiPalette::stdout();
    print_stdout_brand_header(&pal, &format!("Recent Sessions ({})", sessions.len()));
    println!();
    if !sessions.is_empty() {
        println!(
            "  {} {} {} {}",
            pal.cocoa(&format!("{:<10}", "SESSION")),
            pal.cocoa(&format!("{:<16}", "AGENT")),
            pal.cocoa(&format!("{:<11}", "STATUS")),
            pal.cocoa("WORKSPACE")
        );
        for s in sessions {
            let sid = &s.id[..8.min(s.id.len())];
            let agent_disp = truncate_column(&s.agent, 15);
            let status_txt = format_session_status(&s.status);
            let padded_status = format!("{status_txt:<11}");
            let styled_status = match s.status.as_str() {
                "error" => pal.crimson_bold(&padded_status),
                "running" => pal.teal(&padded_status),
                _ => padded_status,
            };
            println!(
                "  {:<10} {:<16} {} {}",
                sid,
                agent_disp,
                styled_status,
                clean_path_str(&s.workspace)
            );
        }
    }
    if !events.is_empty() {
        println!("\n{} ({})", pal.crimson_bold("Security Alerts"), events.len());
        for ev in events {
            println!(
                "  {}  {:<22} {}",
                pal.crimson_bold(&format!("[{}]", ev.severity.to_ascii_uppercase())),
                ev.kind,
                ev.detail
            );
        }
    }
    Ok(())
}

fn cmd_rules(json: bool, sub: Option<RuleCommands>) -> Result<()> {
    let store = Store::open_default()?;
    match sub {
        None => {
            let rules = store.list_host_rules()?;
            if json {
                let items: Vec<_> = rules
                    .into_iter()
                    .map(|(host, method, action)| {
                        serde_json::json!({
                            "host": host,
                            "method": method,
                            "action": format_rule_action(&action),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            let pal = AnsiPalette::stdout();
            if rules.is_empty() {
                println!(
                    "{} No custom host rules (using Smart Guard defaults).",
                    pal.teal("◧ AgentGuard")
                );
            } else {
                print_stdout_brand_header(&pal, &format!("Host Policy Rules ({})", rules.len()));
                println!();
                println!(
                    "  {} {} {}",
                    pal.cocoa(&format!("{:<8}", "METHOD")),
                    pal.cocoa(&format!("{:<30}", "HOST")),
                    pal.cocoa("POLICY")
                );
                for (host, method, action) in rules {
                    let pol = format_rule_action(&action);
                    let styled_pol = match action {
                        RuleAction::Allow => pal.teal(pol),
                        RuleAction::AllowReadOnly => pol.to_string(),
                        RuleAction::Block => pal.crimson_bold(pol),
                    };
                    println!("  {:<8} {:<30} {}", method, host, styled_pol);
                }
            }
        }
        Some(RuleCommands::Allow { host, method }) => {
            store.set_host_rule(&host, &method, RuleAction::Allow)?;
            println!("Allowed {method} {host}");
        }
        Some(RuleCommands::AllowReadonly { host }) => {
            store.set_host_rule(&host, "*", RuleAction::AllowReadOnly)?;
            println!("Allowed read-only * {host}");
        }
        Some(RuleCommands::Block { host, method }) => {
            store.set_host_rule(&host, &method, RuleAction::Block)?;
            println!("Blocked {method} {host}");
        }
    }
    Ok(())
}

struct AnsiPalette {
    enabled: bool,
}

impl AnsiPalette {
    fn stdout() -> Self {
        Self {
            enabled: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    fn stderr() -> Self {
        Self {
            enabled: std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    fn teal(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;46;141;150m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn cocoa(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;196;168;144m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn crimson_bold(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;224;72;86m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn espresso(&self, text: &str) -> String {
        if self.enabled {
            format!("\x1b[1;38;2;196;168;144m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

/// Renders the AgentGuard split-monogram mark (Espresso `#4A342B`, Teal `#1F6A71`,
/// Cream `#FCF8F2` 'A', Crimson `#B02531' pip) using Unicode half-blocks (`▀`/`▄`/`█`).
fn render_brand_logo(compact: bool) -> Vec<String> {
    const E: Option<(u8, u8, u8)> = Some((74, 52, 43));   // #4A342B Espresso
    const T: Option<(u8, u8, u8)> = Some((31, 106, 113)); // #1F6A71 Teal
    const C: Option<(u8, u8, u8)> = Some((252, 248, 242)); // #FCF8F2 Cream
    const R: Option<(u8, u8, u8)> = Some((176, 37, 49));  // #B02531 Crimson
    const X: Option<(u8, u8, u8)> = None;

    const FULL_GRID: [[Option<(u8, u8, u8)>; 14]; 10] = [
        [X, X, E, E, E, E, E, T, T, T, T, T, X, X],
        [X, E, E, E, E, E, E, T, T, T, T, T, T, X],
        [E, E, E, E, E, E, C, C, T, T, R, R, T, T],
        [E, E, E, E, E, C, E, T, C, T, R, R, T, T],
        [E, E, E, E, E, C, E, T, C, T, T, T, T, T],
        [E, E, E, E, C, C, C, C, C, C, T, T, T, T],
        [E, E, E, E, C, E, T, T, T, C, T, T, T, T],
        [E, E, E, C, E, T, T, T, T, T, C, T, T, T],
        [X, E, E, E, T, T, T, T, T, T, T, T, T, X],
        [X, X, E, E, T, T, T, T, T, T, T, T, X, X],
    ];
    const COMPACT_GRID: [[Option<(u8, u8, u8)>; 8]; 4] = [
        [X, E, E, E, T, T, R, X],
        [E, E, C, T, C, T, T, T],
        [E, C, C, C, C, T, T, T],
        [X, C, E, T, C, T, T, X],
    ];

    let rows: Vec<&[Option<(u8, u8, u8)>]> = if compact {
        COMPACT_GRID.iter().map(|r| r.as_slice()).collect()
    } else {
        FULL_GRID.iter().map(|r| r.as_slice()).collect()
    };

    let mut out = Vec::with_capacity(rows.len() / 2);
    for pair in rows.chunks_exact(2) {
        let top = pair[0];
        let bot = pair[1];
        let mut line = String::new();
        for (t, b) in top.iter().zip(bot.iter()) {
            match (t, b) {
                (Some(tc), Some(bc)) if tc == bc => {
                    line.push_str(&format!("\x1b[38;2;{};{};{}m█\x1b[0m", tc.0, tc.1, tc.2));
                }
                (Some(tc), Some(bc)) => {
                    line.push_str(&format!(
                        "\x1b[38;2;{};{};{};48;2;{};{};{}m▀\x1b[0m",
                        tc.0, tc.1, tc.2, bc.0, bc.1, bc.2
                    ));
                }
                (Some(tc), None) => {
                    line.push_str(&format!("\x1b[38;2;{};{};{}m▀\x1b[0m", tc.0, tc.1, tc.2));
                }
                (None, Some(bc)) => {
                    line.push_str(&format!("\x1b[38;2;{};{};{}m▄\x1b[0m", bc.0, bc.1, bc.2));
                }
                (None, None) => line.push(' '),
            }
        }
        out.push(line);
    }
    out
}

fn print_stdout_brand_header(pal: &AnsiPalette, subtitle: &str) {
    if !pal.enabled {
        println!("◧ AgentGuard · {subtitle}");
        return;
    }
    let mark = render_brand_logo(false);
    let ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    let text_lines = [
        String::new(),
        format!("{}  {}", pal.teal("AgentGuard"), pal.cocoa(&ver)),
        pal.espresso(subtitle),
        String::new(),
        String::new(),
    ];
    for (badge, info) in mark.iter().zip(text_lines.iter()) {
        if info.is_empty() {
            println!("  {badge}");
        } else {
            println!("  {badge}   {info}");
        }
    }
}

fn print_run_startup_banner(
    pal: &AnsiPalette,
    short_sid: &str,
    proxy_addr: SocketAddr,
    baseline_cp: i64,
    secrets_len: usize,
    sandbox: bool,
) {
    if !pal.enabled {
        eprintln!(
            "◧ agentguard session={short_sid}  proxy=http://{proxy_addr}  baseline_cp={baseline_cp}  secrets={secrets_len}"
        );
        return;
    }
    let mark = render_brand_logo(true);
    let sb = if sandbox { "on" } else { "off" };
    let line1 = format!(
        "{} {}  session={}  proxy=http://{}",
        pal.teal("AgentGuard"),
        pal.cocoa(&format!("v{}", env!("CARGO_PKG_VERSION"))),
        short_sid,
        proxy_addr
    );
    let line2 = format!(
        "baseline_cp={}  secrets={}  sandbox={}",
        baseline_cp, secrets_len, sb
    );
    eprintln!("{}  {}", mark[0], line1);
    eprintln!("{}  {}", mark[1], line2);
}

struct SessionCleanupGuard {
    store: Store,
    session_id: String,
    finalized: bool,
}

impl SessionCleanupGuard {
    fn new(store: Store, session_id: String) -> Self {
        Self {
            store,
            session_id,
            finalized: false,
        }
    }

    fn disarm(&mut self) {
        self.finalized = true;
    }
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = restore_session_files(&self.session_id);
            let _ = self.store.end_session(&self.session_id, "error");
        }
    }
}

async fn wait_for_interrupt() {
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let mut brk = windows::ctrl_break().ok();
        let mut cls = windows::ctrl_close().ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match brk.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match cls.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match sighup.as_mut() {
                    Some(s) => { let _ = s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn truncate_column(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn clean_path_str(raw: &str) -> &str {
    if let Some(s) = raw.strip_prefix(r"\\?\UNC\") {
        s
    } else if let Some(s) = raw.strip_prefix(r"\\?\") {
        s
    } else {
        raw
    }
}

fn format_session_status(status: &str) -> &str {
    match status {
        "running" => "active",
        "exited" => "completed",
        "error" => "failed",
        other => other,
    }
}

fn format_rule_action(action: &RuleAction) -> &str {
    match action {
        RuleAction::Allow => "Allow",
        RuleAction::AllowReadOnly => "Read-Only",
        RuleAction::Block => "Block",
    }
}

/// Formats epoch milliseconds into compact `YYYY-MM-DD HH:MM:SS UTC` using Howard Hinnant's civil calendar math.
fn format_utc_ts(ms: i64) -> String {
    let secs = (ms / 1000).max(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}Z")
}

async fn cmd_daemon() -> Result<()> {
    let store = Store::open_default()?;
    let tracker = SupervisorTracker::new();
    let state = IpcServerState::new(store, tracker, Arc::new(NoopApprovals));
    let mut srv = IpcServer::start(state, None).await?;
    println!("agentguard daemon listening on {}", srv.endpoint);
    tokio::signal::ctrl_c().await?;
    srv.shutdown();
    Ok(())
}

fn has_live_toast_ui(ui_child: &Arc<std::sync::Mutex<Option<std::process::Child>>>) -> bool {
    if let Ok(mut guard) = ui_child.lock() {
        if let Some(child) = guard.as_mut() {
            return matches!(child.try_wait(), Ok(None));
        }
    }
    false
}

fn ensure_approval_ui_running(
    ui_child: &Arc<std::sync::Mutex<Option<std::process::Child>>>,
    ui_ep: &str,
    ui_tok: &str,
    console_session: Option<&str>,
) -> bool {
    let Ok(mut guard) = ui_child.lock() else {
        return false;
    };
    let alive = guard
        .as_mut()
        .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
    if alive {
        return true;
    }
    if let Some(ui_bin) = find_ui_binary() {
        let mut args = vec!["--endpoint".to_string(), ui_ep.to_string()];
        if let Some(id) = console_session {
            args.extend(["--mode=mission-control".into(), format!("--session={id}")]);
        } else {
            args.push("--mode=toast".into());
        }
        if let Ok(spawned) = spawn_ui_process(&ui_bin, &args, ui_tok) {
            *guard = Some(spawned);
            return true;
        }
    }
    false
}

fn find_ui_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) {
        "agentguard-ui.exe"
    } else {
        "agentguard-ui"
    };
    let cand = dir.join(name);
    if cand.is_file() {
        return Some(cand);
    }
    None
}

fn cmd_ui(session: Option<String>) -> Result<()> {
    let Some(ui_bin) = find_ui_binary() else {
        bail!("agentguard-ui binary not found beside agentguard");
    };
    let mut args = vec![
        "--mode=mission-control".to_string(),
        "--endpoint".to_string(),
        default_ipc_endpoint(),
    ];
    if let Some(sid) = session {
        args.push("--session".into());
        args.push(sid);
    }
    let mut child = spawn_ui_process(&ui_bin, &args, "")?;
    let _ = child.wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mission_control_uses_a_single_approval_channel() {
        assert!(matches!(
            Cli::try_parse_from(["agentguard", "run", "--mission-control", "--", "codex"])
                .unwrap().cmd,
            Some(Commands::Run { mission_control: true, .. })
        ));
        for other in ["--no-ui", "--interactive"] {
            assert!(Cli::try_parse_from([
                "agentguard", "run", "--mission-control", other, "--", "codex"
            ]).is_err());
        }
    }

    #[test]
    fn cli_supports_rewind_alias_positional_id_and_claude_default_hook() {
        let cli = Cli::try_parse_from(["agentguard", "rewind", "42"]).unwrap();
        match cli.cmd {
            Some(Commands::Rollback {
                id,
                turn,
                checkpoint,
                ..
            }) => {
                assert_eq!(id, Some(42));
                assert_eq!(turn, None);
                assert_eq!(checkpoint, None);
            }
            _ => panic!("expected Rollback command"),
        }

        let cli_flag = Cli::try_parse_from(["agentguard", "rollback", "--checkpoint", "7"]).unwrap();
        match cli_flag.cmd {
            Some(Commands::Rollback { checkpoint, id, .. }) => {
                assert_eq!(checkpoint, Some(7));
                assert_eq!(id, None);
            }
            _ => panic!("expected Rollback command"),
        }

        let cli_hook = Cli::try_parse_from(["agentguard", "hook", "install"]).unwrap();
        match cli_hook.cmd {
            Some(Commands::Hook {
                sub: HookCommands::Install { target, .. },
            }) => assert_eq!(target, HookTarget::Claude),
            _ => panic!("expected Hook Install command"),
        }

        let full = render_brand_logo(false);
        assert_eq!(full.len(), 5);
        assert!(full.iter().any(|l| l.contains("74;52;43")));
        assert!(full.iter().any(|l| l.contains("31;106;113")));
        assert!(full.iter().any(|l| l.contains("252;248;242")));
        assert!(full.iter().any(|l| l.contains("176;37;49")));

        let mini = render_brand_logo(true);
        assert_eq!(mini.len(), 2);
    }
}
