use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use aho_corasick::AhoCorasick;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error")]
    Crypto,
    #[error("refusing to mask git-tracked file {0}")]
    GitTrackedRefusal(PathBuf),
    #[error("refusing to mask duplicate environment keys in {0}")]
    DuplicateEnvKey(PathBuf),
}

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationMode {
    SafeEnvOnly,
    StrictFileMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MethodPolicy {
    AutoAllowReadOnly,
    PromptWrite,
    AllowAll,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPattern(pub String);

impl HostPattern {
    pub fn matches(&self, host: &str) -> bool {
        let pat = self.0.to_ascii_lowercase();
        let h = host.to_ascii_lowercase();
        if let Some(suffix) = pat.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == pat
        }
    }
}

#[derive(Clone)]
pub struct ScopedSecret {
    pub key: String,
    pub phantom: String,
    pub real_value: Zeroizing<String>,
    pub allowed_hosts: Vec<HostPattern>,
    pub allowed_methods: MethodPolicy,
}

#[derive(Debug, Clone)]
pub struct LeakMatch {
    pub key: String,
    pub encoding: &'static str,
}

#[derive(Debug, Clone)]
struct PatternMeta {
    secret_idx: usize,
    encoding: &'static str,
}

pub struct Vault {
    secrets: Vec<ScopedSecret>,
    leak_matcher: Option<AhoCorasick>,
    leak_meta: Vec<PatternMeta>,
    llm_matcher: Option<AhoCorasick>,
    llm_replacements: Vec<String>,
    phantom_matcher: Option<AhoCorasick>,
    phantom_secret_indices: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
struct RecoveryJournal {
    session_id: String,
    workspace: PathBuf,
    files: Vec<MaskedFileBackup>,
}

#[derive(Serialize, Deserialize)]
struct MaskedFileBackup {
    path: PathBuf,
    /// Map of env var key -> (phantom token written, original raw value).
    entries: BTreeMap<String, (String, String)>,
}

impl Vault {
    pub fn from_workspace(
        session_id: &str,
        workspace: &Path,
        mode: IsolationMode,
        force_tracked: bool,
    ) -> Result<Self> {
        let mut discovered = discover_env_secrets(workspace)?;
        // Also scan inherited process environment for high-confidence provider secrets.
        for (k, v) in std::env::vars() {
            if !discovered.iter().any(|(ek, _)| ek == &k) && looks_like_env_secret(&k, &v) {
                discovered.push((k, Zeroizing::new(v)));
            }
        }

        let mut secrets = Vec::with_capacity(discovered.len());
        let mut by_key_phantom = HashMap::new();
        for (key, real) in discovered {
            let phantom = format_preserving_phantom(&key, &real, session_id);
            let allowed_hosts = infer_allowed_hosts(&key, &real);
            by_key_phantom.insert(key.clone(), phantom.clone());
            secrets.push(ScopedSecret {
                key,
                phantom,
                real_value: real,
                allowed_hosts,
                allowed_methods: MethodPolicy::AllowAll,
            });
        }

        if mode == IsolationMode::StrictFileMask && !secrets.is_empty() {
            apply_strict_file_mask(session_id, workspace, &secrets, force_tracked)?;
        }

        Ok(Self::from_secrets(secrets))
    }

    pub fn from_secrets(secrets: Vec<ScopedSecret>) -> Self {
        let mut leak_patterns: Vec<String> = Vec::new();
        let mut leak_meta: Vec<PatternMeta> = Vec::new();
        let mut llm_patterns: Vec<String> = Vec::new();
        let mut llm_replacements: Vec<String> = Vec::new();
        let mut phantom_patterns: Vec<String> = Vec::new();
        let mut phantom_secret_indices: Vec<usize> = Vec::new();

        for (idx, s) in secrets.iter().enumerate() {
            let raw = s.real_value.as_str();
            if raw.is_empty() {
                continue;
            }

            let mut push_leak = |pat: String, encoding: &'static str, redactable: bool| {
                if pat.len() >= 8 && !leak_patterns.contains(&pat) {
                    if redactable {
                        llm_patterns.push(pat.clone());
                        llm_replacements.push(s.phantom.clone());
                    }
                    leak_patterns.push(pat);
                    leak_meta.push(PatternMeta {
                        secret_idx: idx,
                        encoding,
                    });
                }
            };

            push_leak(raw.to_string(), "raw", true);

            // JSON-escaped form (e.g. newlines/quotes inside Read tool output payloads).
            if let Ok(json_quoted) = serde_json::to_string(raw) {
                let inner = &json_quoted[1..json_quoted.len() - 1];
                if inner != raw {
                    push_leak(inner.to_string(), "json_escaped", true);
                }
            }

            let b64_std = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
            push_leak(b64_std, "base64", false);

            let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
            push_leak(b64_url, "base64url", false);

            let url_enc = urlencoding::encode(raw).into_owned();
            if url_enc != raw {
                push_leak(url_enc, "urlencoded", false);
            }

            if !phantom_patterns.contains(&s.phantom) {
                phantom_patterns.push(s.phantom.clone());
                phantom_secret_indices.push(idx);
            }
        }

        let leak_matcher = if leak_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build(&leak_patterns)
                .ok()
        };

        let llm_matcher = if llm_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build(&llm_patterns)
                .ok()
        };

        let phantom_matcher = if phantom_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build(&phantom_patterns)
                .ok()
        };

        Self {
            secrets,
            leak_matcher,
            leak_meta,
            llm_matcher,
            llm_replacements,
            phantom_matcher,
            phantom_secret_indices,
        }
    }

    pub fn env_overrides(&self) -> HashMap<String, String> {
        self.secrets
            .iter()
            .map(|s| (s.key.clone(), s.phantom.clone()))
            .collect()
    }

    pub fn secrets(&self) -> &[ScopedSecret] {
        &self.secrets
    }

    pub fn scan_outbound_leaks(&self, data: &[u8]) -> Vec<LeakMatch> {
        let Some(ac) = &self.leak_matcher else {
            return Vec::new();
        };
        let mut hits = Vec::new();
        for m in ac.find_iter(data) {
            let meta = &self.leak_meta[m.pattern().as_usize()];
            let key = &self.secrets[meta.secret_idx].key;
            if !hits.iter().any(|h: &LeakMatch| h.key == *key && h.encoding == meta.encoding) {
                hits.push(LeakMatch {
                    key: key.clone(),
                    encoding: meta.encoding,
                });
            }
        }
        hits
    }

    /// Replaces real secrets (raw and JSON-escaped) with format-preserving phantoms
    /// before forwarding context payloads to LLM inference hosts.
    pub fn redact_for_llm(&self, data: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.llm_matcher else {
            return (data.to_vec(), 0);
        };
        let mut out = Vec::with_capacity(data.len());
        let mut count = 0usize;
        let mut last = 0usize;
        for m in ac.find_iter(data) {
            out.extend_from_slice(&data[last..m.start()]);
            out.extend_from_slice(self.llm_replacements[m.pattern().as_usize()].as_bytes());
            last = m.end();
            count += 1;
        }
        if count == 0 {
            return (data.to_vec(), 0);
        }
        out.extend_from_slice(&data[last..]);
        (out, count)
    }

    /// Swaps phantom tokens back to real secrets strictly for bound allowed_hosts.
    pub fn unmask_for_host(&self, host: &str, method: &str, data: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.phantom_matcher else {
            return (data.to_vec(), 0);
        };
        let is_read = matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS");
        let mut out = Vec::with_capacity(data.len());
        let mut swapped = 0usize;
        let mut last = 0usize;

        for m in ac.find_iter(data) {
            let s = &self.secrets[self.phantom_secret_indices[m.pattern().as_usize()]];
            let host_ok = s.allowed_hosts.iter().any(|hp| hp.matches(host));
            let method_ok = match s.allowed_methods {
                MethodPolicy::AllowAll => true,
                MethodPolicy::AutoAllowReadOnly => is_read,
                MethodPolicy::PromptWrite => true,
            };
            if host_ok && method_ok {
                out.extend_from_slice(&data[last..m.start()]);
                out.extend_from_slice(s.real_value.as_bytes());
                last = m.end();
                swapped += 1;
            }
        }
        if swapped == 0 {
            return (data.to_vec(), 0);
        }
        out.extend_from_slice(&data[last..]);
        (out, swapped)
    }

    pub fn is_host_allowed_for_phantom(&self, phantom: &str, host: &str) -> bool {
        self.secrets
            .iter()
            .find(|s| s.phantom == phantom)
            .is_some_and(|s| s.allowed_hosts.iter().any(|hp| hp.matches(host)))
    }
}

/// Hold this lock from before writing the recovery journal until restoration
/// completes. The operating system drops the lock if the supervisor dies.
pub fn claim_recovery(session_id: &str) -> Result<Option<File>> {
    let path = recovery_path(session_id).with_extension("lock");
    std::fs::create_dir_all(path.parent().unwrap())?;
    let file = File::options().create(true).write(true).truncate(false).open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

pub fn restore_session_files(session_id: &str) -> Result<usize> {
    let rec_path = recovery_path(session_id);
    if !rec_path.exists() {
        return Ok(0);
    }
    let master = load_or_create_master_key()?;
    let ciphertext = std::fs::read(&rec_path)?;
    let plaintext = decrypt(&master, &ciphertext)?;
    let journal: RecoveryJournal = serde_json::from_slice(&plaintext)?;

    let mut restored_files = 0usize;
    for backup in &journal.files {
        if !backup.path.exists() {
            continue;
        }
        let current = std::fs::read_to_string(&backup.path)?;
        let merged = key_level_merge_restore(&current, &backup.entries);
        write_atomic(&backup.path, merged.as_bytes())?;
        restored_files += 1;
    }

    let _ = std::fs::remove_file(&rec_path);
    Ok(restored_files)
}

pub fn recover_pending_sessions() -> Result<usize> {
    let dir = core_store::vault_dir().join("recovery");
    if !dir.exists() {
        return Ok(0);
    }
    let mut count = 0usize;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("enc") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                let Some(_claim) = claim_recovery(stem)? else { continue };
                if restore_session_files(stem)? > 0 {
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

fn discover_env_secrets(workspace: &Path) -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(workspace) else {
        return Ok(out);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_secret_env_filename(name) {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(&path) {
            for (k, v) in parse_env_entries(&content) {
                if should_exclude_value(&v) {
                    continue;
                }
                if !out.iter().any(|(ek, _)| ek == &k) {
                    out.push((k, Zeroizing::new(v)));
                }
            }
        }
    }
    Ok(out)
}

fn is_secret_env_filename(name: &str) -> bool {
    if !name.starts_with(".env") {
        return false;
    }
    !matches!(name, ".env.example" | ".env.sample" | ".env.template" | ".env.dist")
}

fn looks_like_env_secret(key: &str, val: &str) -> bool {
    if should_exclude_value(val) {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    let sensitive_key = upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("PASSWORD")
        || upper.ends_with("_KEY");
    let known_prefix = val.starts_with("ghp_")
        || val.starts_with("github_pat_")
        || val.starts_with("sk_live_")
        || val.starts_with("sk_test_")
        || val.starts_with("sk-ant-")
        || val.starts_with("sk-proj-")
        || val.starts_with("xoxb-")
        || val.starts_with("AIza");
    sensitive_key || known_prefix
}

pub fn should_exclude_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.len() < 10 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "development" | "production" | "staging" | "localhost"
    ) {
        return true;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // Never break local database/cache connections or raw wire protocols.
    if lower.starts_with("postgres://")
        || lower.starts_with("postgresql://")
        || lower.starts_with("redis://")
        || lower.starts_with("rediss://")
        || lower.starts_with("mongodb://")
        || lower.starts_with("mongodb+srv://")
        || lower.starts_with("mysql://")
        || lower.starts_with("amqp://")
        || lower.contains("://localhost")
        || lower.contains("://127.0.0.1")
        || lower.contains("://[::1]")
    {
        return true;
    }
    false
}

fn parse_env_entries(content: &str) -> Vec<(String, String)> {
    let mut res = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim_start();
        let Some((k, raw_v)) = body.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let v = raw_v.trim();
        let unquoted = if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
            || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
        {
            v[1..v.len() - 1].to_string()
        } else {
            v.split(" #").next().unwrap_or(v).trim().to_string()
        };
        res.push((key.to_string(), unquoted));
    }
    res
}

fn format_preserving_phantom(key: &str, real: &str, session_id: &str) -> String {
    let hash = blake3::hash(format!("{session_id}:{key}:{real}").as_bytes());
    let hex = &hash.to_hex()[..12];

    let prefix = if real.starts_with("ghp_") {
        "ghp_PHANTOM_"
    } else if real.starts_with("github_pat_") {
        "github_pat_PHANTOM_"
    } else if real.starts_with("sk_live_") {
        "sk_live_PHANTOM_"
    } else if real.starts_with("sk_test_") {
        "sk_test_PHANTOM_"
    } else if real.starts_with("sk-ant-") {
        "sk-ant-PHANTOM-"
    } else if real.starts_with("sk-proj-") {
        "sk-proj-PHANTOM-"
    } else if real.starts_with("sk-") {
        "sk-PHANTOM-"
    } else if real.starts_with("xoxb-") {
        "xoxb-PHANTOM-"
    } else if real.starts_with("AIza") {
        "AIzaPHANTOM_"
    } else {
        return format!("PHANTOM_{}_{}", sanitize_ident(key), hex);
    };
    format!("{prefix}{hex}")
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn infer_allowed_hosts(key: &str, real: &str) -> Vec<HostPattern> {
    let upper = key.to_ascii_uppercase();
    if real.starts_with("ghp_") || real.starts_with("github_pat_") || upper.contains("GITHUB") {
        return vec![
            HostPattern("api.github.com".into()),
            HostPattern("uploads.github.com".into()),
            HostPattern("github.com".into()),
        ];
    }
    if real.starts_with("sk_live_") || real.starts_with("sk_test_") || upper.contains("STRIPE") {
        return vec![HostPattern("api.stripe.com".into())];
    }
    if real.starts_with("sk-ant-") || upper.contains("ANTHROPIC") {
        return vec![HostPattern("api.anthropic.com".into())];
    }
    if real.starts_with("sk-proj-") || upper.contains("OPENAI") {
        return vec![HostPattern("api.openai.com".into())];
    }
    if real.starts_with("AIza") || upper.contains("GEMINI") || upper.contains("GOOGLE") {
        return vec![HostPattern("generativelanguage.googleapis.com".into())];
    }
    if upper.contains("RAILWAY") {
        return vec![HostPattern("backboard.railway.app".into()), HostPattern("api.railway.com".into())];
    }
    if upper.contains("VERCEL") {
        return vec![HostPattern("api.vercel.com".into())];
    }
    if upper.contains("SUPABASE") {
        return vec![HostPattern("*.supabase.co".into()), HostPattern("api.supabase.com".into())];
    }
    if upper.contains("CLOUDFLARE") {
        return vec![HostPattern("api.cloudflare.com".into())];
    }
    // Unbound tokens stay unswapped everywhere until an explicit host rule grants them.
    Vec::new()
}

fn apply_strict_file_mask(
    session_id: &str,
    workspace: &Path,
    secrets: &[ScopedSecret],
    force_tracked: bool,
) -> Result<()> {
    let map: HashMap<&str, &str> = secrets
        .iter()
        .map(|s| (s.key.as_str(), s.phantom.as_str()))
        .collect();

    let mut backups = Vec::new();
    let mut pending_writes: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let entries = std::fs::read_dir(workspace)?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_secret_env_filename(name) {
            continue;
        }
        if path.is_symlink() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "cannot mask a linked environment file").into());
        }
        if !force_tracked && is_git_tracked(workspace, &path) {
            return Err(VaultError::GitTrackedRefusal(path));
        }

        let content = std::fs::read_to_string(&path)?;
        let mut masked_entries = BTreeMap::new();
        let mut masked = String::new();

        for (line, ending) in lines_with_endings(&content) {
            if let Some((replaced, key, phantom, orig)) = replace_line_secret(line, &map) {
                if masked_entries.insert(key, (phantom, orig)).is_some() {
                    return Err(VaultError::DuplicateEnvKey(path));
                }
                masked.push_str(&replaced);
            } else {
                masked.push_str(line);
            }
            masked.push_str(ending);
        }

        if !masked_entries.is_empty() {
            pending_writes.push((path.clone(), masked.into_bytes()));
            backups.push(MaskedFileBackup {
                path: path.clone(),
                entries: masked_entries,
            });
        }
    }

    if backups.is_empty() {
        return Ok(());
    }

    let journal = RecoveryJournal {
        session_id: session_id.to_string(),
        workspace: workspace.to_path_buf(),
        files: backups,
    };
    let master = load_or_create_master_key()?;
    let encoded = serde_json::to_vec(&journal)?;
    let encrypted = encrypt(&master, &encoded)?;
    let rec_path = recovery_path(session_id);
    if let Some(parent) = rec_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_atomic(&rec_path, &encrypted)?;

    for (path, bytes) in pending_writes {
        write_atomic(&path, &bytes)?;
    }

    Ok(())
}

fn replace_line_secret(
    line: &str,
    map: &HashMap<&str, &str>,
) -> Option<(String, String, String, String)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let eq_idx = line.find('=')?;
    let lhs = &line[..eq_idx];
    let key = lhs
        .trim()
        .strip_prefix("export ")
        .unwrap_or(lhs.trim())
        .trim();
    let phantom = map.get(key)?;
    let orig_rhs = line[eq_idx + 1..].to_string();
    Some((
        format!("{lhs}={phantom}"),
        key.to_string(),
        (*phantom).to_string(),
        orig_rhs,
    ))
}

fn lines_with_endings(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.split_inclusive('\n').map(|s| {
        let line = s.strip_suffix("\r\n").or_else(|| s.strip_suffix('\n')).unwrap_or(s);
        (line, &s[line.len()..])
    })
}

/// Key-level merge restore: only reverts lines whose current value still equals
/// the phantom token we wrote, preserving any edits or new keys added during the session.
pub fn key_level_merge_restore(
    current: &str,
    entries: &BTreeMap<String, (String, String)>,
) -> String {
    let mut out = String::new();
    for (line, ending) in lines_with_endings(current) {
        if let Some(eq_idx) = line.find('=') {
            let lhs = &line[..eq_idx];
            let key = lhs
                .trim()
                .strip_prefix("export ")
                .unwrap_or(lhs.trim())
                .trim();
            let rhs = line[eq_idx + 1..].trim();
            if let Some((phantom, orig_rhs)) = entries.get(key) {
                if rhs == phantom {
                    out.push_str(&format!("{lhs}={orig_rhs}{ending}"));
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push_str(ending);
    }
    out
}

fn is_git_tracked(workspace: &Path, file: &Path) -> bool {
    let rel = file.strip_prefix(workspace).unwrap_or(file);
    Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["ls-files", "--error-unmatch"])
        .arg(rel)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn recovery_path(session_id: &str) -> PathBuf {
    core_store::vault_dir()
        .join("recovery")
        .join(format!("{session_id}.enc"))
}

fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>> {
    let key_path = core_store::vault_dir().join("master.key");
    std::fs::create_dir_all(core_store::vault_dir())?;
    let guard = File::options().create(true).write(true).truncate(false)
        .open(key_path.with_extension("lock"))?;
    guard.lock()?;
    if key_path.exists() {
        let bytes = std::fs::read(&key_path)?;
        if bytes.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        return Err(VaultError::Crypto);
    }
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *key);
    write_atomic(&key_path, &*key)?;
    Ok(key)
}

fn encrypt(master: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master));
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| VaultError::Crypto)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt(master: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() < 12 {
        return Err(VaultError::Crypto);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master));
    let nonce = Nonce::from_slice(&payload[..12]);
    cipher
        .decrypt(nonce, &payload[12..])
        .map_err(|_| VaultError::Crypto)
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_file_name(format!(".ag-{:016x}.tmp", rand::random::<u64>()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    let _ = File::open(path.parent().unwrap_or(Path::new("."))).and_then(|d| d.sync_all());
    if path.exists() {
        if let Ok(mut perms) = std::fs::metadata(path).map(|m| m.permissions()) {
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
    std::fs::rename(tmp, path)?;
    #[cfg(unix)]
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_secret_blocks_cross_host_unmask_and_redacts_llm() {
        let vault = Vault::from_secrets(vec![
            ScopedSecret {
                key: "GITHUB_TOKEN".into(),
                phantom: "ghp_PHANTOM_112233445566".into(),
                real_value: Zeroizing::new("ghp_realSecretTokenValue99".into()),
                allowed_hosts: vec![HostPattern("api.github.com".into())],
                allowed_methods: MethodPolicy::AllowAll,
            },
            ScopedSecret {
                key: "STRIPE_KEY".into(),
                phantom: "sk_live_PHANTOM_aabbccddeeff".into(),
                real_value: Zeroizing::new("sk_live_realStripeSecretKey".into()),
                allowed_hosts: vec![HostPattern("api.stripe.com".into())],
                allowed_methods: MethodPolicy::AllowAll,
            },
        ]);

        let body = br#"{"Authorization":"Bearer ghp_PHANTOM_112233445566"}"#;
        // Must NEVER unmask a GitHub phantom when sending to api.stripe.com.
        let (to_stripe, swapped_stripe) = vault.unmask_for_host("api.stripe.com", "POST", body);
        assert_eq!(swapped_stripe, 0);
        assert_eq!(&to_stripe, body);

        // Must unmask only on api.github.com.
        let (to_gh, swapped_gh) = vault.unmask_for_host("api.github.com", "POST", body);
        assert_eq!(swapped_gh, 1);
        assert!(String::from_utf8_lossy(&to_gh).contains("ghp_realSecretTokenValue99"));

        // Safe Mode LLM context redaction catches raw and base64 leaks.
        let llm_prompt = br#"{"content":"here is ghp_realSecretTokenValue99 from .env"}"#;
        let (redacted, count) = vault.redact_for_llm(llm_prompt);
        assert_eq!(count, 1);
        assert!(!String::from_utf8_lossy(&redacted).contains("ghp_realSecretTokenValue99"));
        assert!(String::from_utf8_lossy(&redacted).contains("ghp_PHANTOM_112233445566"));

        let b64 = base64::engine::general_purpose::STANDARD.encode("ghp_realSecretTokenValue99");
        let leaks = vault.scan_outbound_leaks(b64.as_bytes());
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].encoding, "base64");
    }

    #[test]
    fn key_level_merge_preserves_session_edits() {
        let current = "PORT=3000\nGITHUB_TOKEN=ghp_PHANTOM_112233445566\nNEW_VAR=added_by_agent\nSTRIPE_KEY=sk_live_edited_by_user\n";
        let mut entries = BTreeMap::new();
        entries.insert(
            "GITHUB_TOKEN".into(),
            ("ghp_PHANTOM_112233445566".into(), "ghp_original".into()),
        );
        entries.insert(
            "STRIPE_KEY".into(),
            ("sk_live_PHANTOM_aabbccddeeff".into(), "sk_live_original".into()),
        );

        let merged = key_level_merge_restore(current, &entries);
        assert!(merged.contains("GITHUB_TOKEN=ghp_original"));
        assert!(merged.contains("NEW_VAR=added_by_agent"));
        assert!(merged.contains("STRIPE_KEY=sk_live_edited_by_user"));
    }

    #[test]
    fn excludes_local_db_urls_and_short_values() {
        assert!(should_exclude_value("postgres://user:pass@localhost:5432/app"));
        assert!(should_exclude_value("redis://127.0.0.1:6379"));
        assert!(should_exclude_value("3000"));
        assert!(should_exclude_value("true"));
        assert!(!should_exclude_value("ghp_realSecretTokenValue99"));
    }
}
