use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandbox setup failed: {0}")]
    Os(String),
    #[error("empty command")]
    EmptyCommand,
}

pub type Result<T> = std::result::Result<T, SandboxError>;

#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    pub workspace: PathBuf,
    pub temp_dir: PathBuf,
    pub proxy_addr: SocketAddr,
    pub extra_allowed_ports: Vec<u16>,
    pub allow_sensitive_home_reads: bool,
}

impl SandboxPolicy {
    pub fn for_workspace(workspace: PathBuf, proxy_addr: SocketAddr) -> Self {
        Self {
            workspace,
            temp_dir: std::env::temp_dir(),
            proxy_addr,
            extra_allowed_ports: Vec::new(),
            allow_sensitive_home_reads: false,
        }
    }

    pub fn with_extra_allowed_ports(mut self, ports: Vec<u16>) -> Self {
        self.extra_allowed_ports = ports;
        self
    }

    pub fn denied_home_subpaths(&self) -> Vec<PathBuf> {
        if self.allow_sensitive_home_reads {
            return Vec::new();
        }
        let home = home_dir();
        let mut out = vec![home.join(".ssh"), home.join(".aws"), home.join(".gnupg")];
        #[cfg(windows)]
        {
            if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                out.push(PathBuf::from(&local).join("Google").join("Chrome").join("User Data"));
                out.push(PathBuf::from(&local).join("Microsoft").join("Edge").join("User Data"));
            }
            if let Some(roaming) = std::env::var_os("APPDATA") {
                out.push(PathBuf::from(roaming).join("Mozilla").join("Firefox"));
            }
        }
        #[cfg(target_os = "macos")]
        {
            out.push(home.join("Library/Application Support/Google/Chrome"));
            out.push(home.join("Library/Keychains"));
        }
        #[cfg(target_os = "linux")]
        {
            out.push(home.join(".config/google-chrome"));
            out.push(home.join(".mozilla/firefox"));
        }
        out
    }

    pub fn is_path_denied(&self, path: &Path) -> bool {
        let norm = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.denied_home_subpaths()
            .into_iter()
            .any(|denied| norm.starts_with(&denied))
    }
}

pub trait SandboxBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn spawn_contained(
        &self,
        program: &str,
        args: &[String],
        env: &HashMap<String, String>,
        policy: &SandboxPolicy,
    ) -> Result<ContainedProcess>;
}

pub struct ContainedProcess {
    pub pid: u32,
    inner: PlatformProcess,
}

impl ContainedProcess {
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        match &mut self.inner {
            #[cfg(windows)]
            PlatformProcess::Win { process_handle, .. } => win_impl::try_wait_process(process_handle),
            #[cfg(unix)]
            PlatformProcess::Unix { child, temp_profile } => {
                let status = child.try_wait()?;
                if status.is_some() {
                    if let Some(p) = temp_profile.take() {
                        let _ = std::fs::remove_file(p);
                    }
                }
                Ok(status)
            }
        }
    }

    pub fn wait(&mut self) -> Result<ExitStatus> {
        self.inner.wait()
    }

    pub fn kill(&mut self) -> Result<()> {
        self.inner.kill()
    }
}

pub fn default_backend() -> Box<dyn SandboxBackend> {
    #[cfg(windows)]
    {
        Box::new(WindowsSandbox)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(SeatbeltSandbox)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(LandlockSandbox)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        compile_error!("unsupported target OS for core-sandbox");
    }
}

fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

#[cfg(windows)]
pub struct WindowsSandbox;

#[cfg(windows)]
impl SandboxBackend for WindowsSandbox {
    fn name(&self) -> &'static str {
        "windows-restricted-job"
    }

    fn spawn_contained(
        &self,
        program: &str,
        args: &[String],
        env: &HashMap<String, String>,
        policy: &SandboxPolicy,
    ) -> Result<ContainedProcess> {
        win_impl::spawn_with_restricted_token(program, args, env, policy)
    }
}

#[cfg(windows)]
enum PlatformProcess {
    Win {
        process_handle: win_impl::OwnedHandle,
        _job: win_impl::OwnedHandle,
    },
}

#[cfg(windows)]
impl PlatformProcess {
    fn wait(&mut self) -> Result<ExitStatus> {
        match self {
            PlatformProcess::Win { process_handle, .. } => win_impl::wait_process(process_handle),
        }
    }

    fn kill(&mut self) -> Result<()> {
        match self {
            PlatformProcess::Win { _job, .. } => {
                win_impl::terminate_job(_job);
                Ok(())
            }
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::ExitStatus;

    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ALL_ACCESS,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_EXITWINDOWS,
        JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    };
    use windows::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, OpenProcessToken, PROCESS_INFORMATION, ResumeThread,
        STARTUPINFOW, STARTF_USESTDHANDLES, WaitForSingleObject,
    };
    use windows::core::{PCWSTR, PWSTR};

    use super::{ContainedProcess, PlatformProcess, Result, SandboxError, SandboxPolicy};

    pub struct OwnedHandle(pub HANDLE);

    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn spawn_with_restricted_token(
        program: &str,
        args: &[String],
        env: &HashMap<String, String>,
        policy: &SandboxPolicy,
    ) -> Result<ContainedProcess> {
        if program.trim().is_empty() {
            return Err(SandboxError::EmptyCommand);
        }

        let cmdline = build_windows_cmdline(program, args);
        let mut cmdline_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
        let clean_workspace = strip_windows_verbatim_path(&policy.workspace);
        let dir_w: Vec<u16> = clean_workspace
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let env_block = build_unicode_env_block(env);

        unsafe {
            let mut cur_token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut cur_token)
                .map_err(|e| SandboxError::Os(format!("OpenProcessToken: {e}")))?;
            let cur_guard = OwnedHandle(cur_token);

            let mut restricted = HANDLE::default();
            CreateRestrictedToken(
                cur_guard.0,
                DISABLE_MAX_PRIVILEGE,
                None,
                None,
                None,
                &mut restricted,
            )
            .map_err(|e| SandboxError::Os(format!("CreateRestrictedToken: {e}")))?;
            let restricted_guard = OwnedHandle(restricted);

            let job = CreateJobObjectW(None, None)
                .map_err(|e| SandboxError::Os(format!("CreateJobObjectW: {e}")))?;
            let job_guard = OwnedHandle(job);

            let mut ext_info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            ext_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job_guard.0,
                JobObjectExtendedLimitInformation,
                &ext_info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| SandboxError::Os(format!("SetInformationJobObject(ext): {e}")))?;

            let ui_info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS
                    | JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS,
            };
            SetInformationJobObject(
                job_guard.0,
                JobObjectBasicUIRestrictions,
                &ui_info as *const _ as *const c_void,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
            .map_err(|e| SandboxError::Os(format!("SetInformationJobObject(ui): {e}")))?;

            let mut si = STARTUPINFOW::default();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            si.dwFlags = STARTF_USESTDHANDLES;
            // Inherit standard handles cleanly when available.
            si.hStdInput = windows::Win32::System::Console::GetStdHandle(
                windows::Win32::System::Console::STD_INPUT_HANDLE,
            )
            .unwrap_or_default();
            si.hStdOutput = windows::Win32::System::Console::GetStdHandle(
                windows::Win32::System::Console::STD_OUTPUT_HANDLE,
            )
            .unwrap_or_default();
            si.hStdError = windows::Win32::System::Console::GetStdHandle(
                windows::Win32::System::Console::STD_ERROR_HANDLE,
            )
            .unwrap_or_default();

            let mut pi = PROCESS_INFORMATION::default();
            CreateProcessAsUserW(
                Some(restricted_guard.0),
                PCWSTR::null(),
                Some(PWSTR(cmdline_w.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                Some(env_block.as_ptr() as *const c_void),
                PCWSTR(dir_w.as_ptr()),
                &si,
                &mut pi,
            )
            .map_err(|e| SandboxError::Os(format!("CreateProcessAsUserW: {e}")))?;

            let proc_guard = OwnedHandle(pi.hProcess);
            let thread_guard = OwnedHandle(pi.hThread);

            // Bind to Job Object while suspended so no child process escapes before containment.
            AssignProcessToJobObject(job_guard.0, proc_guard.0)
                .map_err(|e| SandboxError::Os(format!("AssignProcessToJobObject: {e}")))?;
            ResumeThread(thread_guard.0);

            Ok(ContainedProcess {
                pid: pi.dwProcessId,
                inner: PlatformProcess::Win {
                    process_handle: proc_guard,
                    _job: job_guard,
                },
            })
        }
    }

    pub fn try_wait_process(handle: &OwnedHandle) -> Result<Option<ExitStatus>> {
        use windows::Win32::Foundation::WAIT_TIMEOUT;
        match unsafe { WaitForSingleObject(handle.0, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => wait_process(handle).map(Some),
            _ => Err(SandboxError::Os("WaitForSingleObject failed".into())),
        }
    }

    pub fn wait_process(handle: &OwnedHandle) -> Result<ExitStatus> {
        unsafe {
            let wait_res = WaitForSingleObject(handle.0, INFINITE);
            if wait_res != WAIT_OBJECT_0 {
                return Err(SandboxError::Os("WaitForSingleObject failed".into()));
            }
            let mut code = 1u32;
            GetExitCodeProcess(handle.0, &mut code)
                .map_err(|e| SandboxError::Os(format!("GetExitCodeProcess: {e}")))?;
            Ok(ExitStatus::from_raw(code))
        }
    }

    pub fn terminate_job(job: &OwnedHandle) {
        unsafe {
            let _ = TerminateJobObject(job.0, 1);
        }
    }

    fn build_windows_cmdline(program: &str, args: &[String]) -> String {
        let resolved = resolve_windows_program(program);
        let lower = resolved.to_ascii_lowercase();
        let mut full_args = Vec::new();
        if lower.ends_with(".cmd") || lower.ends_with(".bat") {
            full_args.push("cmd.exe".to_string());
            full_args.push("/C".to_string());
            full_args.push(resolved);
        } else {
            full_args.push(resolved);
        }
        full_args.extend(args.iter().cloned());
        full_args
            .into_iter()
            .map(|a| quote_win_arg(&a))
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn resolve_windows_program(program: &str) -> String {
        let p = Path::new(program);
        if p.extension().is_some() || p.components().count() > 1 {
            return program.to_string();
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                for ext in [".exe", ".cmd", ".bat"] {
                    let cand = dir.join(format!("{program}{ext}"));
                    if cand.is_file() {
                        return cand.to_string_lossy().into_owned();
                    }
                }
            }
        }
        program.to_string()
    }

    fn strip_windows_verbatim_path(path: &Path) -> std::path::PathBuf {
        if let Some(s) = path.to_str() {
            if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
                return std::path::PathBuf::from(format!(r"\\{unc_rest}"));
            }
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                return std::path::PathBuf::from(rest);
            }
        }
        path.to_path_buf()
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"', '&', '|', '<', '>', '^']) {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.push_str(&"\\".repeat(backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    fn build_unicode_env_block(env: &HashMap<String, String>) -> Vec<u16> {
        let mut keys: Vec<(&String, &String)> = env.iter().collect();
        keys.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
        let mut block = Vec::new();
        for (k, v) in keys {
            let entry = format!("{k}={v}");
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }
}

#[cfg(target_os = "macos")]
pub struct SeatbeltSandbox;

#[cfg(target_os = "macos")]
impl SandboxBackend for SeatbeltSandbox {
    fn name(&self) -> &'static str {
        "macos-seatbelt"
    }

    fn spawn_contained(
        &self,
        program: &str,
        args: &[String],
        env: &HashMap<String, String>,
        policy: &SandboxPolicy,
    ) -> Result<ContainedProcess> {
        if program.trim().is_empty() {
            return Err(SandboxError::EmptyCommand);
        }
        let profile = build_seatbelt_profile(policy);
        let profile_path = std::env::temp_dir().join(format!(
            "ag-seatbelt-{}.sb",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(&profile_path, profile)?;

        let mut cmd = std::process::Command::new("/usr/bin/sandbox-exec");
        cmd.arg("-f")
            .arg(&profile_path)
            .arg(program)
            .args(args)
            .current_dir(&policy.workspace);
        cmd.env_clear();
        cmd.envs(env);
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok(ContainedProcess {
            pid,
            inner: PlatformProcess::Unix {
                child,
                temp_profile: Some(profile_path),
            },
        })
    }
}

#[cfg(target_os = "macos")]
pub fn build_seatbelt_profile(policy: &SandboxPolicy) -> String {
    let ws = std::fs::canonicalize(&policy.workspace)
        .unwrap_or_else(|_| policy.workspace.clone());
    let tmp = std::fs::canonicalize(&policy.temp_dir)
        .unwrap_or_else(|_| policy.temp_dir.clone());
    let ws_str = ws.to_string_lossy();
    let tmp_str = tmp.to_string_lossy();
    let proxy_port = policy.proxy_addr.port();
    let mut denies = String::new();
    for p in policy.denied_home_subpaths() {
        let resolved = std::fs::canonicalize(&p).unwrap_or(p);
        denies.push_str(&format!("  (subpath \"{}\")\n", resolved.to_string_lossy()));
    }
    let fs_rules = if denies.is_empty() {
        String::new()
    } else {
        format!(
            "(deny file-read* file-write*\n\
             {denies})\n\
             (allow file-read* file-write*\n\
               (subpath \"{ws_str}\")\n\
               (subpath \"{tmp_str}\"))\n"
        )
    };
    let mut net_allows = format!("  (remote ip \"localhost:{proxy_port}\")\n");
    for port in &policy.extra_allowed_ports {
        net_allows.push_str(&format!("  (remote ip \"localhost:{port}\")\n"));
    }
    format!(
        "(version 1)\n\
         (allow default)\n\
         {fs_rules}\
         (deny network-outbound)\n\
         (allow network-outbound\n\
         {net_allows})\n"
    )
}

#[cfg(target_os = "linux")]
pub struct LandlockSandbox;

#[cfg(target_os = "linux")]
impl SandboxBackend for LandlockSandbox {
    fn name(&self) -> &'static str {
        "linux-landlock"
    }

    fn spawn_contained(
        &self,
        program: &str,
        args: &[String],
        env: &HashMap<String, String>,
        policy: &SandboxPolicy,
    ) -> Result<ContainedProcess> {
        use std::os::unix::process::CommandExt;

        if program.trim().is_empty() {
            return Err(SandboxError::EmptyCommand);
        }
        let ws = policy.workspace.clone();
        let tmp = policy.temp_dir.clone();
        let proxy_port = policy.proxy_addr.port();
        let extra_ports = policy.extra_allowed_ports.clone();

        let mut cmd = std::process::Command::new(program);
        cmd.args(args).current_dir(&policy.workspace);
        cmd.env_clear();
        cmd.envs(env);
        unsafe {
            cmd.pre_exec(move || {
                apply_landlock(&ws, &tmp, proxy_port, &extra_ports);
                Ok(())
            });
        }
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok(ContainedProcess {
            pid,
            inner: PlatformProcess::Unix {
                child,
                temp_profile: None,
            },
        })
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock(workspace: &Path, temp_dir: &Path, proxy_port: u16, extra_ports: &[u16]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }
    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    #[repr(C)]
    struct NetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;
    const ACCESS_FS_READ_EXEC: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const ACCESS_FS_RW_V1: u64 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    unsafe {
        let abi = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if abi < 1 {
            return;
        }
        let handled_fs = if abi >= 3 {
            ACCESS_FS_RW_V1 | ACCESS_FS_TRUNCATE
        } else {
            ACCESS_FS_RW_V1
        };
        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: if abi >= 4 { ACCESS_NET_CONNECT_TCP } else { 0 },
        };
        let attr_size = if abi >= 4 {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        let ruleset_fd = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const _,
            attr_size,
            0u32,
        ) as i32;
        if ruleset_fd < 0 {
            return;
        }

        let add_path = |p: &Path, access: u64| {
            let Ok(cstr) = CString::new(p.as_os_str().as_bytes()) else { return; };
            let fd = libc::open(cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 {
                return;
            }
            let rule = PathBeneathAttr {
                allowed_access: access & handled_fs,
                parent_fd: fd,
            };
            let _ = libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const _,
                0u32,
            );
            libc::close(fd);
        };

        for ro in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/proc"] {
            add_path(Path::new(ro), ACCESS_FS_READ_EXEC);
        }
        // Grant /dev/null and /dev/urandom explicit file rw (without dir-only bits, which Landlock rejects on non-dirs).
        add_path(Path::new("/dev"), ACCESS_FS_READ_EXEC);
        for dev in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            add_path(Path::new(dev), (1 << 1) | (1 << 2));
        }
        add_path(workspace, handled_fs);
        add_path(temp_dir, handled_fs);

        if abi >= 4 {
            for port in std::iter::once(proxy_port).chain(extra_ports.iter().copied()) {
                let net_rule = NetPortAttr {
                    allowed_access: ACCESS_NET_CONNECT_TCP,
                    port: port as u64,
                };
                let _ = libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &net_rule as *const _,
                    0u32,
                );
            }
        }

        let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let _ = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
        libc::close(ruleset_fd);
    }
}

#[cfg(unix)]
enum PlatformProcess {
    Unix {
        child: std::process::Child,
        temp_profile: Option<PathBuf>,
    },
}

#[cfg(unix)]
impl PlatformProcess {
    fn wait(&mut self) -> Result<ExitStatus> {
        match self {
            PlatformProcess::Unix { child, temp_profile } => {
                let st = child.wait()?;
                if let Some(p) = temp_profile.take() {
                    let _ = std::fs::remove_file(p);
                }
                Ok(st)
            }
        }
    }

    fn kill(&mut self) -> Result<()> {
        match self {
            PlatformProcess::Unix { child, .. } => child.kill().map_err(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sandbox_spawns_and_policy_flags_sensitive_home_dirs() {
        let dir = std::env::temp_dir().join("ag-sbx-test");
        std::fs::create_dir_all(&dir).unwrap();
        let policy = SandboxPolicy::for_workspace(dir.clone(), "127.0.0.1:44444".parse().unwrap());

        let home = home_dir();
        assert!(policy.is_path_denied(&home.join(".ssh").join("id_rsa")));
        assert!(policy.is_path_denied(&home.join(".aws").join("credentials")));
        assert!(!policy.is_path_denied(&dir.join("main.rs")));

        let backend = default_backend();
        let env: HashMap<String, String> = std::env::vars().collect();
        #[cfg(windows)]
        let (prog, args) = ("cmd.exe", vec!["/c".into(), "echo sandbox_ok".into()]);
        #[cfg(not(windows))]
        let (prog, args) = ("echo", vec!["sandbox_ok".into()]);

        let mut proc = backend.spawn_contained(prog, &args, &env, &policy).unwrap();
        assert!(proc.pid > 0);
        let status = proc.wait().unwrap();
        assert!(status.success());

        #[cfg(target_os = "linux")]
        {
            // Verify Landlock blocks reading files outside workspace/temp while permitting workspace writes.
            let secret_dir = home_dir().join(format!(".ag-ll-probe-{}", std::process::id()));
            std::fs::create_dir_all(&secret_dir).unwrap();
            let secret_file = secret_dir.join("secret.txt");
            std::fs::write(&secret_file, "topsecret").unwrap();

            let mut deny_proc = backend
                .spawn_contained(
                    "sh",
                    &["-c".into(), format!("cat '{}'", secret_file.display())],
                    &env,
                    &policy,
                )
                .unwrap();
            let deny_status = deny_proc.wait().unwrap();
            assert!(!deny_status.success(), "Landlock should block reading outside workspace");

            let mut allow_proc = backend
                .spawn_contained(
                    "sh",
                    &[
                        "-c".into(),
                        format!("echo ok > '{}' && cat '{}'", dir.join("w.txt").display(), dir.join("w.txt").display()),
                    ],
                    &env,
                    &policy,
                )
                .unwrap();
            let allow_status = allow_proc.wait().unwrap();
            assert!(allow_status.success(), "Landlock should allow writes inside workspace");

            // Verify Landlock ABI v4+ TCP connect restriction allows only proxy_addr.port().
            let allowed_srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let allowed_port = allowed_srv.local_addr().unwrap().port();
            let blocked_srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let blocked_port = blocked_srv.local_addr().unwrap().port();
            let net_policy = SandboxPolicy::for_workspace(
                dir.clone(),
                format!("127.0.0.1:{allowed_port}").parse().unwrap(),
            );
            let py_script = format!(
                "import socket\n\
                 s1 = socket.create_connection(('127.0.0.1', {allowed_port}), timeout=1)\n\
                 s1.close()\n\
                 try:\n\
                 \x20   socket.create_connection(('127.0.0.1', {blocked_port}), timeout=1)\n\
                 \x20   raise SystemExit(1)\n\
                 except PermissionError:\n\
                 \x20   print('LANDLOCK_TCP_OK')\n"
            );
            let mut net_proc = backend
                .spawn_contained("python3", &["-c".into(), py_script], &env, &net_policy)
                .unwrap();
            let net_status = net_proc.wait().unwrap();
            assert!(net_status.success(), "Landlock ABI v4 TCP port filter check failed");

            let _ = std::fs::remove_dir_all(&secret_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
