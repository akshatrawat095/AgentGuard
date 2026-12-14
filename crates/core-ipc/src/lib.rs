use std::path::PathBuf;
use std::sync::Arc;

use core_snapshot::{rollback_to_checkpoint, rollback_to_turn};
use core_store::{RuleAction, SecurityEventRecord, SessionRecord, SessionTimeline, Store};
use core_supervisor::SupervisorTracker;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, oneshot};

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store error: {0}")]
    Store(#[from] core_store::StoreError),
    #[error("ipc rejected: {0}")]
    Rejected(String),
}

pub type Result<T> = std::result::Result<T, IpcError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcApprovalAction {
    AllowOnce,
    AllowReadOnlyForHost,
    AllowAllForHost,
    BlockAndMock403,
    KillAndRewind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPromptView {
    pub id: String,
    pub session_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub reason: String,
    pub secret_hits: usize,
    pub client_timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    ListPending,
    ListRules,
    AddRule {
        ui_auth_token: String,
        host: String,
        method: String,
        action: RuleAction,
    },
    ResolveApproval {
        ui_auth_token: String,
        id: String,
        action: IpcApprovalAction,
    },
    DisableGuard {
        ui_auth_token: String,
    },
    HookCheck {
        session_id: Option<String>,
        tool_name: String,
        input_json: serde_json::Value,
    },
    GetTimeline {
        session_id: String,
    },
    Rollback {
        ui_auth_token: String,
        checkpoint_id: Option<i64>,
        turn_id: Option<i64>,
        workspace: PathBuf,
    },
    SubscribeEvents {
        ui_auth_token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum IpcStreamEvent {
    ApprovalRequired(PendingPromptView),
    ApprovalClientTimedOut {
        id: String,
    },
    ApprovalResolved {
        id: String,
        action: IpcApprovalAction,
    },
    TurnUpdated {
        session_id: String,
        turn_id: i64,
        kind: String,
    },
    SecurityAlert {
        kind: String,
        severity: String,
        detail: String,
    },
    SessionEnded {
        session_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        version: String,
        active_sessions: usize,
    },
    Status {
        active_sessions: usize,
        sessions: Vec<SessionRecord>,
        pending: Vec<PendingPromptView>,
        security_events: Vec<SecurityEventRecord>,
    },
    Pending {
        items: Vec<PendingPromptView>,
    },
    Rules {
        items: Vec<(String, String, RuleAction)>,
    },
    Timeline {
        timeline: Option<SessionTimeline>,
    },
    RollbackDone {
        pre_rollback_checkpoint_id: i64,
        restored_files: usize,
        deleted_files: usize,
        #[serde(default)]
        preserved_databases: usize,
        elapsed_ms: u64,
    },
    Ok {
        message: String,
    },
    HookVerdict {
        allow: bool,
        reason: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

pub trait ApprovalHandler: Send + Sync + 'static {
    fn list_pending(&self) -> Vec<PendingPromptView>;
    fn resolve(&self, id: &str, action: IpcApprovalAction) -> bool;
}

pub struct NoopApprovals;

impl ApprovalHandler for NoopApprovals {
    fn list_pending(&self) -> Vec<PendingPromptView> {
        Vec::new()
    }
    fn resolve(&self, _id: &str, _action: IpcApprovalAction) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct IpcServerState {
    pub store: Store,
    pub tracker: SupervisorTracker,
    pub approvals: Arc<dyn ApprovalHandler>,
    pub ui_auth_token: String,
    pub events_tx: broadcast::Sender<IpcStreamEvent>,
}

impl IpcServerState {
    pub fn new(
        store: Store,
        tracker: SupervisorTracker,
        approvals: Arc<dyn ApprovalHandler>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            store,
            tracker,
            approvals,
            ui_auth_token: generate_ui_auth_token(),
            events_tx,
        }
    }
}

pub struct IpcServer {
    pub endpoint: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl IpcServer {
    pub async fn start(state: IpcServerState, custom_endpoint: Option<String>) -> Result<Self> {
        let endpoint = custom_endpoint.unwrap_or_else(default_ipc_endpoint);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        start_platform_server(endpoint.clone(), state, shutdown_rx).await?;
        Ok(Self {
            endpoint,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn generate_ui_auth_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn default_ipc_endpoint() -> String {
    if let Ok(custom) = std::env::var("AGENTGUARD_IPC_ENDPOINT") {
        if !custom.trim().is_empty() {
            return custom;
        }
    }
    #[cfg(windows)]
    {
        let sid = current_user_sid_string().unwrap_or_else(|| "default".into());
        let hash = fnv1a_hex(sid.as_bytes());
        format!(r"\\.\pipe\agentguard-{hash}")
    }
    #[cfg(not(windows))]
    {
        core_store::runtime_dir()
            .join("ipc.sock")
            .to_string_lossy()
            .into_owned()
    }
}

/// Session-scoped IPC endpoint so concurrent `agentguard run` instances and `tray`/`daemon`
/// never collide on `default_ipc_endpoint()` or steal each other's approvals.
pub fn session_ipc_endpoint(session_id: &str) -> String {
    let short: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(12)
        .collect();
    #[cfg(windows)]
    {
        format!("{}-{short}", default_ipc_endpoint())
    }
    #[cfg(not(windows))]
    {
        core_store::runtime_dir()
            .join(format!("ipc-{short}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(windows)]
fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn evaluate_hook_tool_use(tool_name: &str, input: &serde_json::Value) -> (bool, Option<String>) {
    let lower_tool = tool_name.to_ascii_lowercase();
    let raw = input.to_string().to_ascii_lowercase();

    if matches!(
        lower_tool.as_str(),
        "bash" | "shell" | "run_shell_command" | "run_command" | "execute" | "terminal" | "exec_command"
    ) {
        let cmd = input
            .get("command")
            .or_else(|| input.get("CommandLine"))
            .or_else(|| input.get("cmd"))
            .and_then(|v| v.as_str())
            .unwrap_or(&raw)
            .to_ascii_lowercase();

        let dangerous = [
            "rm -rf",
            "rm -fr",
            "git push --force",
            "git push -f",
            "mkfs",
            "dd if=",
            ".ssh/",
            ".aws/",
            ".ssh\\",
            ".aws\\",
            "id_rsa",
            "id_ed25519",
            "unset http_proxy",
            "unset https_proxy",
            "del /s",
            "del /f /s",
            "rmdir /s",
            "rd /s",
            "remove-item -recurse",
            "format-volume",
        ];
        if cmd_targets_sensitive_env(&cmd) {
            return (
                false,
                Some("Blocked by AgentGuard PreToolUse policy: reading or modifying .env* secret files is forbidden.".into()),
            );
        }
        for pat in dangerous {
            if cmd.contains(pat) {
                return (
                    false,
                    Some(format!(
                        "Blocked by AgentGuard PreToolUse policy (matched '{pat}'). Ask the user before running destructive or credential-access commands."
                    )),
                );
            }
        }
    }

    if matches!(
        lower_tool.as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "write"
            | "write_file"
            | "write_to_file"
            | "edit"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "delete_file"
    ) {
        let path_val = input
            .get("file_path")
            .or_else(|| input.get("path"))
            .or_else(|| input.get("TargetFile"))
            .or_else(|| input.get("AbsolutePath"))
            .or_else(|| input.get("target_file"))
            .and_then(|v| v.as_str())
            .unwrap_or(&raw)
            .to_ascii_lowercase()
            .replace('\\', "/");
        if path_is_sensitive_env(&path_val)
            || path_val.contains("/.ssh")
            || path_val.starts_with(".ssh")
            || path_val.contains("/.aws")
            || path_val.starts_with(".aws")
            || path_val.ends_with("id_rsa")
            || path_val.ends_with("id_ed25519")
        {
            return (
                false,
                Some("Blocked by AgentGuard PreToolUse policy: direct access to .env*, ~/.ssh, or ~/.aws is forbidden.".into()),
            );
        }
    }

    (true, None)
}

fn is_sensitive_env_filename(name: &str) -> bool {
    name.starts_with(".env")
        && !matches!(
            name,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        )
}

fn path_is_sensitive_env(path_norm: &str) -> bool {
    let base = path_norm.rsplit('/').next().unwrap_or(path_norm);
    is_sensitive_env_filename(base)
}

fn cmd_targets_sensitive_env(cmd_lower: &str) -> bool {
    cmd_lower
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '=' | '`'
                )
        })
        .any(|tok| {
            let norm = tok.replace('\\', "/");
            let base = norm.rsplit('/').next().unwrap_or(&norm);
            is_sensitive_env_filename(base)
        })
}

async fn handle_request(state: &IpcServerState, peer_pid: Option<u32>, req: IpcRequest) -> IpcResponse {
    let is_privileged = matches!(
        req,
        IpcRequest::AddRule { .. }
            | IpcRequest::ResolveApproval { .. }
            | IpcRequest::DisableGuard { .. }
            | IpcRequest::Rollback { .. }
            | IpcRequest::SubscribeEvents { .. }
    );

    if is_privileged {
        if let Some(pid) = peer_pid {
            if state.tracker.is_pid_supervised(pid) {
                let msg = format!(
                    "Self-Approval Attempt Blocked: supervised child PID {pid} attempted privileged IPC operation"
                );
                let _ = state
                    .store
                    .log_security_event(None, "self_approval_attempt", "critical", &msg);
                let _ = state.events_tx.send(IpcStreamEvent::SecurityAlert {
                    kind: "self_approval_attempt".into(),
                    severity: "critical".into(),
                    detail: msg.clone(),
                });
                return IpcResponse::Error {
                    code: "SELF_APPROVAL_BLOCKED".into(),
                    message: msg,
                };
            }
        } else {
            return IpcResponse::Error {
                code: "PEER_IDENTITY_REQUIRED".into(),
                message: "Could not verify peer PID for privileged IPC operation".into(),
            };
        }

        let provided_token = match &req {
            IpcRequest::AddRule { ui_auth_token, .. }
            | IpcRequest::ResolveApproval { ui_auth_token, .. }
            | IpcRequest::DisableGuard { ui_auth_token }
            | IpcRequest::Rollback { ui_auth_token, .. }
            | IpcRequest::SubscribeEvents { ui_auth_token } => ui_auth_token.as_str(),
            _ => "",
        };

        if !ct_eq(provided_token, &state.ui_auth_token) {
            let msg = format!(
                "Unauthorized privileged IPC request from PID {:?}",
                peer_pid
            );
            let _ = state
                .store
                .log_security_event(None, "ipc_auth_failed", "high", &msg);
            return IpcResponse::Error {
                code: "INVALID_UI_AUTH_TOKEN".into(),
                message: "Invalid in-memory ui_auth_token".into(),
            };
        }
    }

    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            version: env!("CARGO_PKG_VERSION").into(),
            active_sessions: state.tracker.active_count(),
        },
        IpcRequest::Status => IpcResponse::Status {
            active_sessions: state.tracker.active_count(),
            sessions: state.store.list_sessions(20).unwrap_or_default(),
            pending: state.approvals.list_pending(),
            security_events: state.store.list_security_events(25).unwrap_or_default(),
        },
        IpcRequest::ListPending => IpcResponse::Pending {
            items: state.approvals.list_pending(),
        },
        IpcRequest::ListRules => IpcResponse::Rules {
            items: state.store.list_host_rules().unwrap_or_default(),
        },
        IpcRequest::AddRule {
            host,
            method,
            action,
            ..
        } => match state.store.set_host_rule(&host, &method, action) {
            Ok(()) => IpcResponse::Ok {
                message: format!("Rule saved for {method} {host}"),
            },
            Err(e) => IpcResponse::Error {
                code: "STORE_ERROR".into(),
                message: e.to_string(),
            },
        },
        IpcRequest::ResolveApproval { id, action, .. } => {
            if state.approvals.resolve(&id, action) {
                IpcResponse::Ok {
                    message: format!("Resolved approval {id}"),
                }
            } else {
                IpcResponse::Error {
                    code: "NOT_FOUND".into(),
                    message: format!("Pending approval {id} not found"),
                }
            }
        }
        IpcRequest::DisableGuard { .. } => {
            state.tracker.kill_all();
            IpcResponse::Ok {
                message: "Guard sessions terminated".into(),
            }
        }
        IpcRequest::HookCheck {
            session_id,
            tool_name,
            input_json,
        } => {
            let (allow, reason) = evaluate_hook_tool_use(&tool_name, &input_json);
            if !allow {
                let _ = state.store.log_security_event(
                    session_id.as_deref(),
                    "hook_blocked",
                    "high",
                    reason.as_deref().unwrap_or("blocked"),
                );
            }
            IpcResponse::HookVerdict { allow, reason }
        }
        IpcRequest::GetTimeline { session_id } => {
            match state.store.get_session_timeline(&session_id) {
                Ok(timeline) => IpcResponse::Timeline { timeline },
                Err(e) => IpcResponse::Error {
                    code: "STORE_ERROR".into(),
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::Rollback {
            checkpoint_id,
            turn_id,
            workspace,
            ..
        } => {
            let res = if let Some(cp_id) = checkpoint_id {
                rollback_to_checkpoint(&state.store, &workspace, cp_id)
            } else if let Some(tid) = turn_id {
                rollback_to_turn(&state.store, &workspace, tid)
            } else {
                return IpcResponse::Error {
                    code: "BAD_REQUEST".into(),
                    message: "checkpoint_id or turn_id required".into(),
                };
            };
            match res {
                Ok(report) => IpcResponse::RollbackDone {
                    pre_rollback_checkpoint_id: report.pre_rollback_checkpoint_id,
                    restored_files: report.restored_files,
                    deleted_files: report.deleted_files,
                    preserved_databases: report.preserved_databases,
                    elapsed_ms: report.elapsed_ms,
                },
                Err(e) => IpcResponse::Error {
                    code: "ROLLBACK_ERROR".into(),
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::SubscribeEvents { .. } => IpcResponse::Ok {
            message: "subscribed".into(),
        },
    }
}

pub async fn send_ipc_request(endpoint: &str, req: &IpcRequest) -> Result<IpcResponse> {
    let line = serde_json::to_string(req)?;
    #[cfg(windows)]
    {
        let mut client = open_win_pipe_with_retry(endpoint).await?;
        client.write_all(line.as_bytes()).await?;
        client.write_all(b"\n").await?;
        client.flush().await?;
        let mut reader = BufReader::new(client);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await?;
        let resp: IpcResponse = serde_json::from_str(resp_line.trim())?;
        Ok(resp)
    }
    #[cfg(unix)]
    {
        use tokio::net::UnixStream;
        let mut stream = UnixStream::connect(endpoint).await?;
        stream.write_all(line.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await?;
        let resp: IpcResponse = serde_json::from_str(resp_line.trim())?;
        Ok(resp)
    }
}

pub async fn subscribe_events_stream(
    endpoint: &str,
    ui_auth_token: &str,
    tx: tokio::sync::mpsc::UnboundedSender<IpcStreamEvent>,
) -> Result<()> {
    let req = serde_json::to_string(&IpcRequest::SubscribeEvents {
        ui_auth_token: ui_auth_token.to_string(),
    })?;

    #[cfg(windows)]
    let stream = open_win_pipe_with_retry(endpoint).await?;
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(endpoint).await?;

    let (r, mut w) = tokio::io::split(stream);
    w.write_all(req.as_bytes()).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;

    let mut lines = BufReader::new(r).lines();
    let Some(ack_line) = lines.next_line().await? else {
        return Err(IpcError::Rejected("event stream closed before ack".into()));
    };
    let ack: IpcResponse = serde_json::from_str(ack_line.trim())?;
    if let IpcResponse::Error { message, .. } = ack {
        return Err(IpcError::Rejected(message));
    }

    while let Ok(Some(line)) = lines.next_line().await {
        if let Ok(ev) = serde_json::from_str::<IpcStreamEvent>(&line) {
            if tx.send(ev).is_err() {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn open_win_pipe_with_retry(
    endpoint: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let mut attempts = 0u8;
    loop {
        match ClientOptions::new().open(endpoint) {
            Ok(c) => return Ok(c),
            Err(e) if e.raw_os_error() == Some(231) && attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(windows)]
async fn start_platform_server(
    endpoint: String,
    state: IpcServerState,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let mut server = create_restricted_pipe_server(&endpoint, true)?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = server.connect() => {
                    if res.is_err() {
                        break;
                    }
                    let connected = server;
                    server = match create_restricted_pipe_server(&endpoint, false) {
                        Ok(next) => next,
                        Err(_) => break,
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        let peer_pid = win_pipe_client_pid(&connected);
                        serve_stream(connected, st, peer_pid).await;
                    });
                }
                _ = &mut shutdown_rx => break,
            }
        }
    });
    Ok(())
}

#[cfg(unix)]
async fn start_platform_server(
    endpoint: String,
    state: IpcServerState,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let path = PathBuf::from(&endpoint);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    if path.exists() {
        // Refuse to unlink a socket actively served by another running session or daemon.
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            return Err(IpcError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("IPC socket already active at {}", path.display()),
            )));
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let peer_pid = unix_peer_pid(&stream);
                    let st = state.clone();
                    tokio::spawn(async move {
                        serve_stream(stream, st, peer_pid).await;
                    });
                }
                _ = &mut shutdown_rx => break,
            }
        }
        let _ = std::fs::remove_file(&path);
    });
    Ok(())
}

async fn serve_stream<S>(stream: S, state: IpcServerState, peer_pid: Option<u32>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<IpcRequest>(&line);
        let wants_stream = matches!(parsed, Ok(IpcRequest::SubscribeEvents { .. }));
        // Subscribe before reading list_pending() so no ApprovalRequired or ApprovalResolved falls in the gap.
        let pre_rx = if wants_stream {
            Some(state.events_tx.subscribe())
        } else {
            None
        };
        let resp = match parsed {
            Ok(req) => handle_request(&state, peer_pid, req).await,
            Err(e) => IpcResponse::Error {
                code: "BAD_REQUEST".into(),
                message: e.to_string(),
            },
        };
        let is_ok = matches!(resp, IpcResponse::Ok { .. });
        let encoded = serde_json::to_string(&resp).unwrap_or_else(|e| {
            serde_json::to_string(&IpcResponse::Error {
                code: "ENCODE_ERROR".into(),
                message: e.to_string(),
            })
            .unwrap_or_else(|_| r#"{"status":"error","code":"ENCODE_ERROR","message":"failed"}"#.into())
        });
        if w.write_all(encoded.as_bytes()).await.is_err() {
            break;
        }
        if w.write_all(b"\n").await.is_err() {
            break;
        }
        let _ = w.flush().await;
        if wants_stream && is_ok {
            let mut rx = pre_rx.unwrap_or_else(|| state.events_tx.subscribe());
            for pending in state.approvals.list_pending() {
                if let Ok(encoded) = serde_json::to_string(&IpcStreamEvent::ApprovalRequired(pending)) {
                    if w.write_all(encoded.as_bytes()).await.is_err() {
                        return;
                    }
                    if w.write_all(b"\n").await.is_err() {
                        return;
                    }
                }
            }
            let _ = w.flush().await;
            let mut eof_buf = [0u8; 16];
            loop {
                tokio::select! {
                    recv = rx.recv() => {
                        match recv {
                            Ok(ev) => {
                                if let Ok(encoded) = serde_json::to_string(&ev) {
                                    if w.write_all(encoded.as_bytes()).await.is_err() {
                                        return;
                                    }
                                    if w.write_all(b"\n").await.is_err() {
                                        return;
                                    }
                                    let _ = w.flush().await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                    read_res = lines.get_mut().get_mut().read(&mut eof_buf) => {
                        match read_res {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
fn create_restricted_pipe_server(
    endpoint: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::core::PCWSTR;

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first);

    let sid = current_user_sid_string();
    if let Some(sid_str) = sid {
        let sddl = format!("D:(A;;GA;;;{sid_str})");
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut psd = PSECURITY_DESCRIPTOR::default();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut psd,
                None,
            )
        };
        if ok.is_ok() {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: psd.0,
                bInheritHandle: false.into(),
            };
            let res = unsafe {
                opts.create_with_security_attributes_raw(
                    endpoint,
                    &mut sa as *mut _ as *mut c_void,
                )
            };
            unsafe {
                let _ = LocalFree(Some(HLOCAL(psd.0)));
            }
            return res.map_err(Into::into);
        }
    }

    opts.create(endpoint).map_err(Into::into)
}

#[cfg(windows)]
fn win_pipe_client_pid(server: &tokio::net::windows::named_pipe::NamedPipeServer) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle()), &mut pid) };
    if ok.is_ok() && pid > 0 {
        Some(pid)
    } else {
        None
    }
}

#[cfg(windows)]
fn current_user_sid_string() -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        if ok.is_err() {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut str_ptr = PWSTR::null();
        if ConvertSidToStringSidW(user.User.Sid, &mut str_ptr).is_err() || str_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *str_ptr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_ptr.0, len);
        let sid = String::from_utf16_lossy(slice);
        let _ = LocalFree(Some(HLOCAL(str_ptr.0 as *mut _)));
        Some(sid)
    }
}

#[cfg(target_os = "linux")]
fn unix_peer_pid(stream: &tokio::net::UnixStream) -> Option<u32> {
    stream
        .peer_cred()
        .ok()
        .and_then(|c| c.pid())
        .map(|p| p as u32)
}

#[cfg(target_os = "macos")]
fn unix_peer_pid(stream: &tokio::net::UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && pid > 0 {
        Some(pid as u32)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use core_supervisor::{LaunchConfig, spawn_supervised};

    use super::*;

    #[tokio::test]
    async fn ipc_rejects_privileged_call_from_supervised_child_and_invalid_token() {
        let dir = std::env::temp_dir().join(format!("ag-ipc-{}", core_store::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let tracker = SupervisorTracker::new();
        let state = IpcServerState::new(store.clone(), tracker.clone(), Arc::new(NoopApprovals));
        let token = state.ui_auth_token.clone();
        let events_tx = state.events_tx.clone();

        #[cfg(windows)]
        let ep = format!(r"\\.\pipe\ag-test-{}", std::process::id());
        #[cfg(not(windows))]
        let ep = dir.join("test.sock").to_string_lossy().into_owned();

        let mut srv = IpcServer::start(state.clone(), Some(ep.clone())).await.unwrap();

        // 1. Wrong ui_auth_token from non-supervised PID must fail.
        let bad_resp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            send_ipc_request(
                &ep,
                &IpcRequest::AddRule {
                    ui_auth_token: "wrong_token".into(),
                    host: "api.railway.com".into(),
                    method: "DELETE".into(),
                    action: RuleAction::Allow,
                },
            ),
        )
        .await
        .expect("step 1 timeout")
        .unwrap();
        assert!(matches!(bad_resp, IpcResponse::Error { code, .. } if code == "INVALID_UI_AUTH_TOKEN"));

        // 2. Valid ui_auth_token from non-supervised PID succeeds.
        let good_resp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            send_ipc_request(
                &ep,
                &IpcRequest::AddRule {
                    ui_auth_token: token.clone(),
                    host: "api.github.com".into(),
                    method: "GET".into(),
                    action: RuleAction::Allow,
                },
            ),
        )
        .await
        .expect("step 2 timeout")
        .unwrap();
        assert!(matches!(good_resp, IpcResponse::Ok { .. }));

        // 3. Supervised child PID attempting privileged approval even WITH the right token must be blocked.
        #[cfg(windows)]
        let (prog, args) = (
            "powershell".to_string(),
            vec![
                "-NoProfile".into(),
                "-Command".into(),
                "Start-Sleep -Milliseconds 1200".into(),
            ],
        );
        #[cfg(not(windows))]
        let (prog, args) = ("sleep".to_string(), vec!["1.2".into()]);

        let child = spawn_supervised(
            &tracker,
            "s-child",
            &LaunchConfig {
                program: prog,
                args,
                workdir: PathBuf::from(&dir),
                proxy_addr: "127.0.0.1:1".parse().unwrap(),
                ca_cert_path: dir.join("ca.pem"),
                env_overrides: Default::default(),
                extra_env: Default::default(),
            },
        )
        .unwrap();
        assert!(tracker.is_pid_supervised(child.pid));

        // 3b. Authenticated event stream push & timeline query work over IPC.
        let sid = store.start_session("claude", &dir).unwrap();
        let tl_resp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            send_ipc_request(&ep, &IpcRequest::GetTimeline { session_id: sid.clone() }),
        )
        .await
        .expect("step 3b timeline timeout")
        .unwrap();
        assert!(matches!(tl_resp, IpcResponse::Timeline { timeline: Some(tl) } if tl.session.id == sid));

        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::unbounded_channel();
        let sub_ep = ep.clone();
        let sub_tok = token.clone();
        let sub_task = tokio::spawn(async move {
            let _ = subscribe_events_stream(&sub_ep, &sub_tok, stream_tx).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let _ = events_tx.send(IpcStreamEvent::SecurityAlert {
            kind: "test_alert".into(),
            severity: "high".into(),
            detail: "push ok".into(),
        });
        let pushed = tokio::time::timeout(std::time::Duration::from_secs(2), stream_rx.recv())
            .await
            .expect("step 3b stream timeout")
            .unwrap();
        assert!(matches!(pushed, IpcStreamEvent::SecurityAlert { kind, .. } if kind == "test_alert"));
        sub_task.abort();

        // Direct handler check simulating the supervised child's PID connecting over IPC.
        let child_resp = handle_request(
            &state,
            Some(child.pid),
            IpcRequest::ResolveApproval {
                ui_auth_token: "ignored".into(),
                id: "req-1".into(),
                action: IpcApprovalAction::AllowOnce,
            },
        )
        .await;
        assert!(matches!(child_resp, IpcResponse::Error { code, .. } if code == "SELF_APPROVAL_BLOCKED"));
        let events = store.list_security_events(10).unwrap();
        assert!(events.iter().any(|e| e.kind == "self_approval_attempt"));

        child.kill_tree();
        srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn subscribe_events_replays_already_pending_approvals() {
        struct FixedPending(Vec<PendingPromptView>);
        impl ApprovalHandler for FixedPending {
            fn list_pending(&self) -> Vec<PendingPromptView> {
                self.0.clone()
            }
            fn resolve(&self, _id: &str, _action: IpcApprovalAction) -> bool {
                false
            }
        }

        let dir = std::env::temp_dir().join(format!("ag-ipc-replay-{}", core_store::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let tracker = SupervisorTracker::new();
        let prompt = PendingPromptView {
            id: "pending-cold-1".into(),
            session_id: "sess-1".into(),
            method: "DELETE".into(),
            host: "httpbin.org".into(),
            path: "/delete".into(),
            reason: "Destructive HTTP verb".into(),
            secret_hits: 0,
            client_timed_out: false,
        };
        let state = IpcServerState::new(store, tracker, Arc::new(FixedPending(vec![prompt.clone()])));
        let token = state.ui_auth_token.clone();

        #[cfg(windows)]
        let ep = format!(r"\\.\pipe\ag-test-replay-{}", std::process::id());
        #[cfg(not(windows))]
        let ep = dir.join("replay.sock").to_string_lossy().into_owned();

        let mut srv = IpcServer::start(state, Some(ep.clone())).await.unwrap();

        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::unbounded_channel();
        let sub_ep = ep.clone();
        let sub_task = tokio::spawn(async move {
            let _ = subscribe_events_stream(&sub_ep, &token, stream_tx).await;
        });

        let replayed = tokio::time::timeout(std::time::Duration::from_secs(2), stream_rx.recv())
            .await
            .expect("replay timeout")
            .unwrap();
        assert!(
            matches!(replayed, IpcStreamEvent::ApprovalRequired(p) if p.id == prompt.id && p.method == "DELETE")
        );

        sub_task.abort();
        srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn universal_hook_blocks_antigravity_and_windows_patterns() {
        let (ok, reason) = evaluate_hook_tool_use(
            "run_command",
            &serde_json::json!({"CommandLine": "rm -rf src/"}),
        );
        assert!(!ok && reason.unwrap().contains("rm -rf"));

        let (ok_win, _) = evaluate_hook_tool_use(
            "run_command",
            &serde_json::json!({"CommandLine": "rmdir /s /q C:\\temp"}),
        );
        assert!(!ok_win);

        let (ok_file, _) = evaluate_hook_tool_use(
            "view_file",
            &serde_json::json!({"AbsolutePath": r"C:\Users\dev\.ssh\id_ed25519"}),
        );
        assert!(!ok_file);

        let (ok_safe, _) = evaluate_hook_tool_use(
            "run_command",
            &serde_json::json!({"CommandLine": "cargo test --workspace"}),
        );
        assert!(ok_safe);

        let (ok_env_cmd, _) = evaluate_hook_tool_use(
            "run_command",
            &serde_json::json!({"CommandLine": "cat .env.local"}),
        );
        assert!(!ok_env_cmd);

        let (ok_env_file, _) = evaluate_hook_tool_use(
            "view_file",
            &serde_json::json!({"AbsolutePath": r"E:\portfolio\.env"}),
        );
        assert!(!ok_env_file);

        let (ok_env_example, _) = evaluate_hook_tool_use(
            "view_file",
            &serde_json::json!({"AbsolutePath": r"E:\portfolio\.env.example"}),
        );
        assert!(ok_env_example);
    }

    #[test]
    fn session_ipc_endpoint_is_distinct_from_default() {
        let def = default_ipc_endpoint();
        let sess = session_ipc_endpoint("71c12b24-2319-46cf");
        assert_ne!(def, sess);
        assert!(sess.contains("71c12b24-231"));
    }
}
