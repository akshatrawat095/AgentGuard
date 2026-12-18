use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use core_sandbox::{ContainedProcess, SandboxPolicy, default_backend};
use thiserror::Error;
use tokio::process::{Child, Command};

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("empty command")]
    EmptyCommand,
    #[error("os process containment error: {0}")]
    Os(String),
    #[error("sandbox error: {0}")]
    Sandbox(#[from] core_sandbox::SandboxError),
}

pub type Result<T> = std::result::Result<T, SupervisorError>;

const UNDICI_SHIM_JS: &str = include_str!("undici-shim.cjs");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLlmTarget {
    pub env_var: String,
    pub upstream_origin: String,
    pub base_path: String,
    pub provider: String,
}

/// Detects local loopback LLM runtimes (`OLLAMA_HOST` or live `127.0.0.1:11434`,
/// plus loopback `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`) so they can be routed
/// through dedicated reverse listeners while `NO_PROXY` keeps local apps untouched.
pub fn detect_local_llm_targets() -> Vec<LocalLlmTarget> {
    detect_local_llm_targets_with(
        |k| std::env::var(k).ok(),
        |addr| TcpStream::connect_timeout(&addr, Duration::from_millis(15)).is_ok(),
    )
}

pub fn detect_local_llm_targets_with<F, P>(get_env: F, probe_tcp: P) -> Vec<LocalLlmTarget>
where
    F: Fn(&str) -> Option<String>,
    P: Fn(SocketAddr) -> bool,
{
    let mut out = Vec::new();

    if let Some(raw_ollama) = get_env("OLLAMA_HOST").filter(|s| !s.trim().is_empty()) {
        if let Some((upstream_origin, base_path)) = parse_loopback_origin(&raw_ollama, "http", 11434) {
            out.push(LocalLlmTarget {
                env_var: "OLLAMA_HOST".into(),
                upstream_origin,
                base_path,
                provider: "ollama".into(),
            });
        }
    } else if probe_tcp(SocketAddr::from(([127, 0, 0, 1], 11434))) {
        out.push(LocalLlmTarget {
            env_var: "OLLAMA_HOST".into(),
            upstream_origin: "http://127.0.0.1:11434".into(),
            base_path: String::new(),
            provider: "ollama".into(),
        });
    }

    for (env_var, provider) in [
        ("OPENAI_BASE_URL", "openai"),
        ("ANTHROPIC_BASE_URL", "anthropic"),
    ] {
        if let Some(raw) = get_env(env_var).filter(|s| !s.trim().is_empty()) {
            if let Some((upstream_origin, base_path)) = parse_loopback_origin(&raw, "http", 80) {
                out.push(LocalLlmTarget {
                    env_var: env_var.into(),
                    upstream_origin,
                    base_path,
                    provider: provider.into(),
                });
            }
        }
    }

    out
}

pub fn format_local_llm_env_value(local_proxy_port: u16, target: &LocalLlmTarget) -> String {
    format!("http://127.0.0.1:{local_proxy_port}{}", target.base_path)
}

fn parse_loopback_origin(
    raw: &str,
    default_scheme: &str,
    default_port: u16,
) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if trimmed.contains("://") {
        return None;
    } else {
        (default_scheme, trimmed)
    };

    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }

    let scheme_default_port = if default_scheme == scheme {
        default_port
    } else if scheme == "https" {
        443
    } else {
        80
    };

    let (host, port) = split_authority_host_port(authority, scheme_default_port)?;
    let lower_host = host.to_ascii_lowercase();
    let connect_host = match lower_host.as_str() {
        "127.0.0.1" | "localhost" | "0.0.0.0" | "::" => lower_host
            .as_str()
            .eq("0.0.0.0")
            .then_some("127.0.0.1")
            .or_else(|| lower_host.as_str().eq("::").then_some("127.0.0.1"))
            .unwrap_or(&lower_host)
            .to_string(),
        "::1" | "[::1]" => "[::1]".to_string(),
        _ => return None,
    };

    let base_path = tail.trim_end_matches('/').to_string();
    Some((format!("{scheme}://{connect_host}:{port}"), base_path))
}

fn split_authority_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket.find(']')?;
        let host = &after_bracket[..end];
        let rest = after_bracket[end + 1..].trim();
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if rest.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((format!("[{host}]"), port));
    }

    if authority == "::1" || authority == "::" {
        return Some((authority.to_string(), default_port));
    }
    if let Some(port_only) = authority.strip_prefix(':') {
        let port = port_only.parse::<u16>().ok()?;
        return Some(("127.0.0.1".into(), port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            let port = p.parse::<u16>().ok()?;
            return Some((h.to_string(), port));
        }
    }
    Some((authority.to_string(), default_port))
}

#[derive(Debug, Clone)]
pub struct LaunchConfig {
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub proxy_addr: std::net::SocketAddr,
    pub ca_cert_path: PathBuf,
    pub env_overrides: HashMap<String, String>,
    pub extra_env: HashMap<String, String>,
}

#[derive(Clone, Default)]
pub struct SupervisorTracker {
    inner: Arc<Mutex<TrackerState>>,
}

#[derive(Default)]
struct TrackerState {
    sessions: HashMap<String, SupervisedHandle>,
}

struct SupervisedHandle {
    #[cfg(windows)]
    job: Option<JobHandle>,
    #[cfg(unix)]
    pgid: u32,
    root_pid: u32,
}

impl SupervisorTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pid_supervised(&self, pid: u32) -> bool {
        let state = self.inner.lock().expect("tracker lock poisoned");
        if state.sessions.values().any(|s| s.root_pid == pid) {
            return true;
        }
        #[cfg(windows)]
        {
            for s in state.sessions.values() {
                if let Some(job) = &s.job {
                    if win_is_pid_in_job(pid, job) {
                        return true;
                    }
                }
            }
            false
        }
        #[cfg(unix)]
        {
            unix_is_pid_descendant_of_any(pid, &state.sessions)
        }
        #[cfg(not(any(windows, unix)))]
        {
            false
        }
    }

    pub fn kill_session(&self, session_id: &str) -> bool {
        let mut state = self.inner.lock().expect("tracker lock poisoned");
        let Some(handle) = state.sessions.remove(session_id) else {
            return false;
        };
        drop(state);
        terminate_handle(handle);
        true
    }

    pub fn kill_all(&self) {
        let mut state = self.inner.lock().expect("tracker lock poisoned");
        let drained: Vec<_> = state.sessions.drain().map(|(_, h)| h).collect();
        drop(state);
        for h in drained {
            terminate_handle(h);
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().expect("tracker lock poisoned").sessions.len()
    }

    fn register(&self, session_id: String, handle: SupervisedHandle) {
        let mut state = self.inner.lock().expect("tracker lock poisoned");
        state.sessions.insert(session_id, handle);
    }

    pub fn unregister(&self, session_id: &str) {
        let mut state = self.inner.lock().expect("tracker lock poisoned");
        state.sessions.remove(session_id);
    }
}

pub struct SupervisedChild {
    inner: SupervisedInner,
    pub pid: u32,
    session_id: String,
    tracker: SupervisorTracker,
}

enum SupervisedInner {
    Standard(Child),
    Contained(Arc<Mutex<Option<ContainedProcess>>>),
}

impl SupervisedChild {
    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        let status = match &mut self.inner {
            SupervisedInner::Standard(c) => c.wait().await?,
            // Keep the handle available for cancellation while we wait.
            SupervisedInner::Contained(arc) => loop {
                let status = arc.lock().expect("contained lock poisoned")
                    .as_mut().expect("contained process missing").try_wait()?;
                if let Some(status) = status {
                    break status;
                }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            },
        };
        self.tracker.unregister(&self.session_id);
        Ok(status)
    }

    pub fn kill_tree(&self) -> bool {
        if let SupervisedInner::Contained(arc) = &self.inner {
            if let Some(proc_ref) = arc.lock().expect("contained lock poisoned").as_mut() {
                let _ = proc_ref.kill();
            }
        }
        self.tracker.kill_session(&self.session_id)
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.tracker.unregister(&self.session_id);
    }
}

pub fn materialize_undici_shim() -> Result<PathBuf> {
    let hash = blake3::hash(UNDICI_SHIM_JS.as_bytes());
    let short = &hash.to_hex()[..12];
    let dir = core_store::data_dir().join("runtime");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("undici-shim-{short}.cjs"));
    if !path.exists() {
        std::fs::write(&path, UNDICI_SHIM_JS.as_bytes())?;
    }
    Ok(path)
}

pub fn build_injected_env(cfg: &LaunchConfig, shim_path: Option<&Path>) -> HashMap<String, String> {
    let mut env: HashMap<String, String> = std::env::vars().collect();
    let proxy_url = format!("http://{}", cfg.proxy_addr);
    let ca_str = cfg.ca_cert_path.to_string_lossy().into_owned();
    let bundle_candidate = cfg.ca_cert_path.with_file_name("bundle.pem");
    let effective_bundle = if bundle_candidate.is_file() {
        bundle_candidate.to_string_lossy().into_owned()
    } else {
        ca_str.clone()
    };

    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.insert(key.into(), proxy_url.clone());
    }
    let merged_no_proxy = merge_no_proxy(
        env.get("NO_PROXY")
            .or_else(|| env.get("no_proxy"))
            .map(String::as_str),
    );
    for key in ["NO_PROXY", "no_proxy"] {
        env.insert(key.into(), merged_no_proxy.clone());
    }

    env.insert("NODE_USE_ENV_PROXY".into(), "1".into());
    let has_user_node_ca = env
        .get("NODE_EXTRA_CA_CERTS")
        .is_some_and(|v| !v.trim().is_empty() && v != &ca_str && v != &effective_bundle);
    env.insert(
        "NODE_EXTRA_CA_CERTS".into(),
        if has_user_node_ca {
            effective_bundle.clone()
        } else {
            ca_str
        },
    );
    env.insert("SSL_CERT_FILE".into(), effective_bundle.clone());
    env.insert("REQUESTS_CA_BUNDLE".into(), effective_bundle.clone());
    env.insert("CURL_CA_BUNDLE".into(), effective_bundle.clone());
    env.insert("DENO_CERT".into(), effective_bundle.clone());
    if env
        .get("GIT_SSL_CAINFO")
        .is_none_or(|v| v.trim().is_empty())
    {
        env.insert("GIT_SSL_CAINFO".into(), effective_bundle.clone());
    }
    if env
        .get("CARGO_HTTP_CAINFO")
        .is_none_or(|v| v.trim().is_empty())
    {
        env.insert("CARGO_HTTP_CAINFO".into(), effective_bundle.clone());
    }
    #[cfg(windows)]
    {
        if env
            .get("CARGO_HTTP_CHECK_REVOKE")
            .is_none_or(|v| v.trim().is_empty())
        {
            env.insert("CARGO_HTTP_CHECK_REVOKE".into(), "false".into());
        }
        // Git for Windows defaults to Schannel in global gitconfig, ignoring CURL_CA_BUNDLE.
        // Inject OpenSSL + bundle.pem via GIT_CONFIG_COUNT unless GIT_SSL_BACKEND is set.
        if env
            .get("GIT_SSL_BACKEND")
            .is_none_or(|v| v.trim().is_empty())
        {
            let base_idx = env
                .get("GIT_CONFIG_COUNT")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            env.insert(format!("GIT_CONFIG_KEY_{base_idx}"), "http.sslBackend".into());
            env.insert(format!("GIT_CONFIG_VALUE_{base_idx}"), "openssl".into());
            env.insert(format!("GIT_CONFIG_KEY_{}", base_idx + 1), "http.sslCAInfo".into());
            env.insert(format!("GIT_CONFIG_VALUE_{}", base_idx + 1), effective_bundle);
            env.insert("GIT_CONFIG_COUNT".into(), (base_idx + 2).to_string());
        }
    }

    if let Some(shim) = shim_path {
        // Node's NODE_OPTIONS parser treats backslashes inside quotes as escapes, so force `/`.
        let fwd = shim.to_string_lossy().replace('\\', "/");
        let flag = format!(r#"--require="{fwd}""#);
        let merged = match env.get("NODE_OPTIONS") {
            Some(existing) if !existing.trim().is_empty() => {
                if existing.contains(&fwd) {
                    existing.clone()
                } else {
                    format!("{existing} {flag}")
                }
            }
            _ => flag,
        };
        env.insert("NODE_OPTIONS".into(), merged);
    }

    for (k, v) in &cfg.env_overrides {
        env.insert(k.clone(), v.clone());
    }
    for (k, v) in &cfg.extra_env {
        env.insert(k.clone(), v.clone());
    }
    // Editor handshakes, billing admin credentials and release secrets belong to the parent.
    env.retain(|name, _| !["AGENTGUARD_EDITOR_KEYS", "OPENAI_ADMIN_KEY",
        "ANTHROPIC_ADMIN_API_KEY", "CARGO_REGISTRY_TOKEN", "HOMEBREW_TAP_TOKEN",
        "WINGET_TOKEN"].iter().any(|key| name.eq_ignore_ascii_case(key)));
    env
}

pub fn spawn_supervised(
    tracker: &SupervisorTracker,
    session_id: &str,
    cfg: &LaunchConfig,
) -> Result<SupervisedChild> {
    if cfg.program.trim().is_empty() {
        return Err(SupervisorError::EmptyCommand);
    }
    let shim_path = materialize_undici_shim()?;
    let env = build_injected_env(cfg, Some(&shim_path));

    let mut cmd = build_platform_command(&cfg.program, &cfg.args, &cfg.workdir, &env);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    #[cfg(windows)]
    let job = win_create_kill_on_close_job()?;

    let child = cmd.spawn()?;
    let pid = child.id().unwrap_or(0);

    #[cfg(windows)]
    {
        if let Some(raw) = child.raw_handle() {
            win_assign_handle_to_job(&job, raw)?;
        }
        tracker.register(
            session_id.to_string(),
            SupervisedHandle {
                job: Some(job),
                root_pid: pid,
            },
        );
    }

    #[cfg(unix)]
    {
        tracker.register(
            session_id.to_string(),
            SupervisedHandle {
                pgid: pid,
                root_pid: pid,
            },
        );
    }

    Ok(SupervisedChild {
        inner: SupervisedInner::Standard(child),
        pid,
        session_id: session_id.to_string(),
        tracker: tracker.clone(),
    })
}

pub fn spawn_contained_supervised(
    tracker: &SupervisorTracker,
    session_id: &str,
    cfg: &LaunchConfig,
) -> Result<SupervisedChild> {
    spawn_contained_supervised_with_ports(tracker, session_id, cfg, &[])
}

pub fn spawn_contained_supervised_with_ports(
    tracker: &SupervisorTracker,
    session_id: &str,
    cfg: &LaunchConfig,
    extra_allowed_ports: &[u16],
) -> Result<SupervisedChild> {
    if cfg.program.trim().is_empty() {
        return Err(SupervisorError::EmptyCommand);
    }
    let shim_path = materialize_undici_shim()?;
    let env = build_injected_env(cfg, Some(&shim_path));
    let policy = SandboxPolicy::for_workspace(cfg.workdir.clone(), cfg.proxy_addr)
        .with_extra_allowed_ports(extra_allowed_ports.to_vec());
    let backend = default_backend();
    let proc = backend.spawn_contained(&cfg.program, &cfg.args, &env, &policy)?;
    let pid = proc.pid;

    #[cfg(windows)]
    tracker.register(
        session_id.to_string(),
        SupervisedHandle {
            job: None,
            root_pid: pid,
        },
    );

    #[cfg(unix)]
    tracker.register(
        session_id.to_string(),
        SupervisedHandle {
            pgid: pid,
            root_pid: pid,
        },
    );

    Ok(SupervisedChild {
        inner: SupervisedInner::Contained(Arc::new(Mutex::new(Some(proc)))),
        pid,
        session_id: session_id.to_string(),
        tracker: tracker.clone(),
    })
}

/// Launches `agentguard-ui` passing the ephemeral 256-bit `ui_auth_token` solely
/// via an inherited stdin pipe (never via command-line flags or disk files).
pub fn spawn_ui_process(
    ui_bin: &Path,
    args: &[String],
    ui_auth_token: &str,
) -> Result<std::process::Child> {
    let mut cmd = std::process::Command::new(ui_bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{ui_auth_token}");
    }
    Ok(child)
}

fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries = Vec::new();
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty()
                && !entries
                    .iter()
                    .any(|e: &String| e.eq_ignore_ascii_case(trimmed))
            {
                entries.push(trimmed.to_string());
            }
        }
    }
    for req in ["localhost", "127.0.0.1", "::1"] {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(req)) {
            entries.push(req.to_string());
        }
    }
    entries.join(",")
}

fn build_platform_command(
    program: &str,
    args: &[String],
    workdir: &Path,
    env: &HashMap<String, String>,
) -> Command {
    // On Windows, CLIs like claude/codex/gemini/npx are often npm .cmd/.bat shims.
    #[cfg(windows)]
    let mut cmd = {
        let resolved = core_store::resolve_windows_program(program);
        if core_store::is_windows_batch_script(&resolved) {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(&resolved).args(args);
            c
        } else {
            let mut c = Command::new(&resolved);
            c.args(args);
            c
        }
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new(program);
        c.args(args);
        c
    };

    cmd.current_dir(core_store::strip_windows_verbatim(workdir.to_path_buf()));
    cmd.env_clear();
    cmd.envs(env);
    cmd
}

fn terminate_handle(handle: SupervisedHandle) {
    #[cfg(windows)]
    {
        if let Some(job) = handle.job {
            win_terminate_job(&job);
            drop(job);
        }
    }
    #[cfg(unix)]
    {
        if handle.pgid > 0 {
            unsafe {
                libc::kill(-(handle.pgid as i32), libc::SIGTERM);
                std::thread::sleep(std::time::Duration::from_millis(120));
                libc::kill(-(handle.pgid as i32), libc::SIGKILL);
            }
        }
    }
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    use super::{Result, SupervisorError};

    pub struct JobHandle(pub HANDLE);

    unsafe impl Send for JobHandle {}
    unsafe impl Sync for JobHandle {}

    impl Drop for JobHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    pub fn create_kill_on_close_job() -> Result<JobHandle> {
        unsafe {
            let job = CreateJobObjectW(None, None)
                .map_err(|e| SupervisorError::Os(format!("CreateJobObjectW: {e}")))?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| {
                let _ = CloseHandle(job);
                SupervisorError::Os(format!("SetInformationJobObject: {e}"))
            })?;
            Ok(JobHandle(job))
        }
    }

    pub fn assign_handle_to_job(job: &JobHandle, raw_process: *mut c_void) -> Result<()> {
        unsafe {
            AssignProcessToJobObject(job.0, HANDLE(raw_process))
                .map_err(|e| SupervisorError::Os(format!("AssignProcessToJobObject: {e}")))
        }
    }

    pub fn terminate_job(job: &JobHandle) {
        unsafe {
            let _ = TerminateJobObject(job.0, 1);
        }
    }

    pub fn is_pid_in_job(pid: u32, job: &JobHandle) -> bool {
        if pid == 0 {
            return false;
        }
        unsafe {
            let Ok(proc_h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let mut in_job = windows::core::BOOL(0);
            let ok = IsProcessInJob(proc_h, Some(job.0), &mut in_job).is_ok();
            let _ = CloseHandle(proc_h);
            ok && in_job.as_bool()
        }
    }
}

#[cfg(windows)]
use win_job::{
    JobHandle, assign_handle_to_job as win_assign_handle_to_job,
    create_kill_on_close_job as win_create_kill_on_close_job, is_pid_in_job as win_is_pid_in_job,
    terminate_job as win_terminate_job,
};

#[cfg(unix)]
fn unix_is_pid_descendant_of_any(pid: u32, sessions: &HashMap<String, SupervisedHandle>) -> bool {
    if pid <= 1 {
        return false;
    }
    let pgids: Vec<u32> = sessions.values().map(|s| s.pgid).collect();
    let root_pids: Vec<u32> = sessions.values().map(|s| s.root_pid).collect();
    let caller_pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
    if caller_pgid > 0 && pgids.contains(&(caller_pgid as u32)) {
        return true;
    }

    // Walk up the parent chain toward PID 1 so reparented/setsid children are caught too.
    let mut cur = pid;
    for _ in 0..64 {
        if root_pids.contains(&cur) {
            return true;
        }
        let Some(ppid) = read_unix_ppid(cur) else {
            break;
        };
        if ppid <= 1 || ppid == cur {
            break;
        }
        cur = ppid;
    }
    false
}

#[cfg(target_os = "linux")]
fn read_unix_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 2..)?;
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse().ok()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read_unix_ppid(pid: u32) -> Option<u32> {
    let out = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_injection_quotes_forward_slashes_for_spaces() {
        let cfg = LaunchConfig {
            program: "node".into(),
            args: vec![],
            workdir: PathBuf::from("."),
            proxy_addr: "127.0.0.1:49999".parse().unwrap(),
            ca_cert_path: PathBuf::from(r"C:\Users\Test User\.agentguard\ca\root.pem"),
            env_overrides: HashMap::new(),
            extra_env: HashMap::new(),
        };
        let shim = PathBuf::from(r"C:\Users\Test User\.agentguard\runtime\undici-shim-123.cjs");
        let env = build_injected_env(&cfg, Some(&shim));
        let node_opts = env.get("NODE_OPTIONS").unwrap();
        assert!(node_opts.contains(r#"--require="C:/Users/Test User/.agentguard/runtime/undici-shim-123.cjs""#));
        assert_eq!(env.get("NODE_USE_ENV_PROXY").unwrap(), "1");
        assert_eq!(env.get("HTTPS_PROXY").unwrap(), "http://127.0.0.1:49999");
    }

    #[test]
    fn merges_corporate_no_proxy_and_prefers_combined_bundle() {
        let dir = std::env::temp_dir().join(format!("ag-sup-bundle-{}", core_store::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let root_pem = dir.join("root.pem");
        let bundle_pem = dir.join("bundle.pem");
        std::fs::write(&root_pem, "root").unwrap();
        std::fs::write(&bundle_pem, "bundle").unwrap();

        assert_eq!(
            merge_no_proxy(Some("*.corp.internal,10.0.0.0/8,localhost")),
            "*.corp.internal,10.0.0.0/8,localhost,127.0.0.1,::1"
        );

        let cfg = LaunchConfig {
            program: "python".into(),
            args: vec![],
            workdir: dir.clone(),
            proxy_addr: "127.0.0.1:49999".parse().unwrap(),
            ca_cert_path: root_pem,
            env_overrides: HashMap::new(),
            extra_env: HashMap::from([("openai_admin_key".into(), "fixture".into())]),
        };
        let env = build_injected_env(&cfg, None);
        assert!(!env.contains_key("openai_admin_key"));
        assert_eq!(
            env.get("SSL_CERT_FILE").unwrap(),
            &bundle_pem.to_string_lossy().into_owned()
        );
        assert_eq!(
            env.get("REQUESTS_CA_BUNDLE").unwrap(),
            &bundle_pem.to_string_lossy().into_owned()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_local_llm_targets_and_rewrites_only_loopback_vars() {
        let map: HashMap<String, String> = [
            ("OLLAMA_HOST".into(), "http://localhost:11434".into()),
            ("OPENAI_BASE_URL".into(), "http://127.0.0.1:1234/v1/".into()),
            ("ANTHROPIC_BASE_URL".into(), "https://api.anthropic.com/v1".into()),
        ]
        .into_iter()
        .collect();

        let targets = detect_local_llm_targets_with(|k| map.get(k).cloned(), |_| false);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].env_var, "OLLAMA_HOST");
        assert_eq!(targets[0].upstream_origin, "http://localhost:11434");
        assert_eq!(format_local_llm_env_value(49152, &targets[0]), "http://127.0.0.1:49152");

        assert_eq!(targets[1].env_var, "OPENAI_BASE_URL");
        assert_eq!(targets[1].upstream_origin, "http://127.0.0.1:1234");
        assert_eq!(
            format_local_llm_env_value(49153, &targets[1]),
            "http://127.0.0.1:49153/v1"
        );

        // When OLLAMA_HOST is unset, live TCP listener on 127.0.0.1:11434 is auto-detected.
        let probed = detect_local_llm_targets_with(|_| None, |addr| addr.port() == 11434);
        assert_eq!(probed.len(), 1);
        assert_eq!(probed[0].env_var, "OLLAMA_HOST");
        assert_eq!(probed[0].upstream_origin, "http://127.0.0.1:11434");

        // When 11434 is unreachable and env is empty, nothing is injected.
        let empty = detect_local_llm_targets_with(|_| None, |_| false);
        assert!(empty.is_empty());

        // NO_PROXY remains strictly loopback-exempt so localhost:3000/DBs bypass the forward proxy.
        let mut extra = HashMap::new();
        extra.insert(
            targets[0].env_var.clone(),
            format_local_llm_env_value(49152, &targets[0]),
        );
        let env = build_injected_env(
            &LaunchConfig {
                program: "python".into(),
                args: vec![],
                workdir: PathBuf::from("."),
                proxy_addr: "127.0.0.1:49999".parse().unwrap(),
                ca_cert_path: PathBuf::from("root.pem"),
                env_overrides: HashMap::new(),
                extra_env: extra,
            },
            None,
        );
        assert_eq!(env.get("OLLAMA_HOST").unwrap(), "http://127.0.0.1:49152");
        assert!(env.get("NO_PROXY").unwrap().contains("localhost,127.0.0.1,::1"));
        assert_eq!(env.get("GIT_SSL_CAINFO").unwrap(), "root.pem");
        assert_eq!(env.get("CARGO_HTTP_CAINFO").unwrap(), "root.pem");
    }
}
