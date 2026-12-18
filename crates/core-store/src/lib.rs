use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("checkpoint {0} not found")]
    CheckpointNotFound(i64),
    #[error("turn {0} has no checkpoint")]
    TurnCheckpointNotFound(i64),
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("AGENTGUARD_HOME") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    home_dir().join(".agentguard")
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

pub fn blobs_dir() -> PathBuf {
    data_dir().join("blobs")
}

pub fn ca_dir() -> PathBuf {
    data_dir().join("ca")
}

pub fn vault_dir() -> PathBuf {
    data_dir().join("vault")
}

pub fn runtime_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("agentguard");
        }
    }
    #[cfg(target_os = "macos")]
    {
        return home_dir().join("Library").join("Caches").join("agentguard");
    }
    #[allow(unreachable_code)]
    data_dir().join("run")
}

/// Strips the Windows verbatim `\\?\` prefix (`\\?\C:\...` -> `C:\...`,
/// `\\?\UNC\server\share` -> `\\server\share`) so `cmd.exe`, `.cmd` shims,
/// and path-watcher events resolve the same canonical strings.
pub fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{unc_rest}"));
            }
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

/// Resolves symlinks/relative segments like `std::fs::canonicalize` without
/// returning a `\\?\` extended prefix on Windows.
pub fn canonicalize_clean(path: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim(resolved)
}

/// Resolves a bare Windows command name along `PATH` across `.exe`, `.cmd`, and `.bat`.
pub fn resolve_windows_program(program: &str) -> String {
    #[cfg(windows)]
    {
        let p = Path::new(program);
        if p.extension().is_none() && p.components().count() <= 1 {
            if let Ok(path_var) = std::env::var("PATH") {
                for dir in std::env::split_paths(&path_var) {
                    for ext in [".exe", ".cmd", ".bat"] {
                        let candidate = dir.join(format!("{program}{ext}"));
                        if candidate.is_file() {
                            return candidate.to_string_lossy().into_owned();
                        }
                    }
                }
            }
        }
    }
    program.to_string()
}

/// Returns true when the resolved Windows command should execute via `cmd.exe /C`.
pub fn is_windows_batch_script(resolved: &str) -> bool {
    let lower = resolved.to_ascii_lowercase();
    lower.ends_with(".cmd") || lower.ends_with(".bat")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    AllowReadOnly,
    Block,
}

impl RuleAction {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowReadOnly => "allow_read_only",
            Self::Block => "block",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(Self::Allow),
            "allow_read_only" => Some(Self::AllowReadOnly),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub agent: String,
    pub workspace: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCallRecord {
    pub session_id: String,
    pub turn_id: Option<i64>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub decision: String,
    pub secret_hits: usize,
    pub body_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpFrameRecord {
    pub session_id: String,
    pub turn_id: Option<i64>,
    pub server: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub decision: String,
    pub schema_drift: bool,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub id: i64,
    pub session_id: String,
    pub turn_id: Option<i64>,
    pub label: String,
    pub ts: i64,
    pub manifest_json: String,
    pub db_states_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventRecord {
    pub id: i64,
    pub session_id: Option<String>,
    pub ts: i64,
    pub kind: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnRecord {
    pub id: i64,
    pub session_id: String,
    pub turn_seq: i64,
    pub provider: String,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCallDetail {
    pub id: i64,
    pub session_id: String,
    pub turn_id: Option<i64>,
    pub ts: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub decision: String,
    pub secret_hits: usize,
    pub body_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpFrameDetail {
    pub id: i64,
    pub session_id: String,
    pub turn_id: Option<i64>,
    pub ts: i64,
    pub server: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub decision: String,
    pub schema_drift: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileDiffSummary {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub changed_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointSummary {
    pub id: i64,
    pub turn_id: Option<i64>,
    pub label: String,
    pub ts: i64,
    pub diff: FileDiffSummary,
    pub db_states_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTimeline {
    pub session: SessionRecord,
    pub turns: Vec<TurnRecord>,
    pub http_calls: Vec<HttpCallDetail>,
    pub mcp_frames: Vec<McpFrameDetail>,
    pub checkpoints: Vec<CheckpointSummary>,
    pub security_events: Vec<SecurityEventRecord>,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open_default() -> Result<Self> {
        let dir = data_dir();
        std::fs::create_dir_all(&dir)?;
        Self::open(&dir.join("flight_recorder.db"))
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn start_session(&self, agent: &str, workspace: &Path) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO sessions (id, agent, workspace, started_at, status) VALUES (?1, ?2, ?3, ?4, 'running')",
            params![id, agent, workspace.to_string_lossy().as_ref(), now_ms()],
        )?;
        Ok(id)
    }

    pub fn session_workspace(&self, session_id: &str) -> Result<PathBuf> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let path: String = conn.query_row(
            "SELECT workspace FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(PathBuf::from(path))
    }

    pub fn end_session(&self, session_id: &str, status: &str) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE sessions SET ended_at = ?2, status = ?3 WHERE id = ?1",
            params![session_id, now_ms(), status],
        )?;
        Ok(())
    }

    pub fn start_turn(&self, session_id: &str, turn_seq: i64, provider: &str) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO turns (session_id, turn_seq, provider, started_at) VALUES (?1, ?2, ?3, ?4)",
            params![session_id, turn_seq, provider, now_ms()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn complete_turn(&self, turn_id: i64, tools: &[String]) -> Result<()> {
        let tools_json = serde_json::to_string(tools)?;
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE turns SET completed_at = ?2, tools_json = ?3 WHERE id = ?1",
            params![turn_id, now_ms(), tools_json],
        )?;
        Ok(())
    }

    pub fn log_http_call(&self, rec: &HttpCallRecord) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO http_calls (session_id, turn_id, ts, method, host, path, status, decision, secret_hits, body_preview)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.session_id,
                rec.turn_id,
                now_ms(),
                rec.method,
                rec.host,
                rec.path,
                rec.status.map(|s| s as i64),
                rec.decision,
                rec.secret_hits as i64,
                rec.body_preview,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn log_mcp_frame(&self, rec: &McpFrameRecord) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO mcp_frames (session_id, turn_id, ts, server, method, tool_name, decision, schema_drift, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.session_id,
                rec.turn_id,
                now_ms(),
                rec.server,
                rec.method,
                rec.tool_name,
                rec.decision,
                if rec.schema_drift { 1i64 } else { 0i64 },
                rec.payload_json,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn insert_checkpoint(
        &self,
        session_id: &str,
        turn_id: Option<i64>,
        label: &str,
        manifest_json: &str,
        db_states_json: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO checkpoints (session_id, turn_id, label, ts, manifest_json, db_states_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session_id,
                turn_id,
                label,
                now_ms(),
                manifest_json,
                db_states_json
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_checkpoint_db_states(&self, checkpoint_id: i64, db_states_json: &str) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE checkpoints SET db_states_json = ?2 WHERE id = ?1",
            params![checkpoint_id, db_states_json],
        )?;
        Ok(())
    }

    pub fn update_checkpoint_manifest(
        &self,
        checkpoint_id: i64,
        manifest_json: &str,
        db_states_json: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE checkpoints SET manifest_json = ?2, db_states_json = ?3 WHERE id = ?1",
            params![checkpoint_id, manifest_json, db_states_json],
        )?;
        Ok(())
    }

    pub fn get_checkpoint(&self, checkpoint_id: i64) -> Result<CheckpointRecord> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id, session_id, turn_id, label, ts, manifest_json, db_states_json FROM checkpoints WHERE id = ?1",
            params![checkpoint_id],
            row_to_checkpoint,
        )
        .optional()?
        .ok_or(StoreError::CheckpointNotFound(checkpoint_id))
    }

    pub fn get_checkpoint_for_turn(&self, turn_id: i64) -> Result<CheckpointRecord> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id, session_id, turn_id, label, ts, manifest_json, db_states_json
             FROM checkpoints WHERE turn_id = ?1 ORDER BY id DESC LIMIT 1",
            params![turn_id],
            row_to_checkpoint,
        )
        .optional()?
        .ok_or(StoreError::TurnCheckpointNotFound(turn_id))
    }

    pub fn latest_checkpoint_for_session(&self, session_id: &str) -> Result<Option<CheckpointRecord>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id, session_id, turn_id, label, ts, manifest_json, db_states_json
             FROM checkpoints WHERE session_id = ?1 ORDER BY id DESC LIMIT 1",
            params![session_id],
            row_to_checkpoint,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Keep full file manifests out of editor polling responses.
    pub fn workspace_history(&self, workspace: &Path) -> Result<Vec<WorkspaceCheckpoint>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT c.id, c.label, c.ts, s.agent, s.id, s.status
             FROM checkpoints c JOIN sessions s ON s.id = c.session_id
             WHERE s.workspace = ?1 ORDER BY c.id DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([workspace.to_string_lossy().as_ref()], |row| {
            Ok(WorkspaceCheckpoint {
                id: row.get(0)?,
                label: row.get(1)?,
                ts: row.get(2)?,
                agent: row.get(3)?,
                session_id: row.get(4)?,
                status: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn list_checkpoints(&self, session_id: Option<&str>, limit: usize) -> Result<Vec<CheckpointRecord>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut out = Vec::new();
        if let Some(sid) = session_id {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, turn_id, label, ts, manifest_json, db_states_json
                 FROM checkpoints WHERE session_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![sid, limit as i64], row_to_checkpoint)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, turn_id, label, ts, manifest_json, db_states_json
                 FROM checkpoints ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_checkpoint)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn set_host_rule(&self, host: &str, method: &str, action: RuleAction) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO host_rules (host, method, action, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host, method) DO UPDATE SET action = excluded.action, created_at = excluded.created_at",
            params![host.to_ascii_lowercase(), method.to_ascii_uppercase(), action.as_str(), now_ms()],
        )?;
        Ok(())
    }

    pub fn lookup_host_rule(&self, host: &str, method: &str) -> Result<Option<RuleAction>> {
        let host = host.to_ascii_lowercase();
        let method = method.to_ascii_uppercase();
        let conn = self.conn.lock().expect("store lock poisoned");
        for cand_method in [method.as_str(), "*"] {
            let action: Option<String> = conn
                .query_row(
                    "SELECT action FROM host_rules WHERE host = ?1 AND method = ?2",
                    params![host, cand_method],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(s) = action {
                if let Some(parsed) = RuleAction::from_str(&s) {
                    return Ok(Some(parsed));
                }
            }
        }
        Ok(None)
    }

    pub fn list_host_rules(&self) -> Result<Vec<(String, String, RuleAction)>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare("SELECT host, method, action FROM host_rules ORDER BY host, method")?;
        let rows = stmt.query_map([], |row| {
            let host: String = row.get(0)?;
            let method: String = row.get(1)?;
            let action: String = row.get(2)?;
            Ok((host, method, action))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (h, m, a) = row?;
            if let Some(act) = RuleAction::from_str(&a) {
                out.push((h, m, act));
            }
        }
        Ok(out)
    }

    pub fn log_security_event(
        &self,
        session_id: Option<&str>,
        kind: &str,
        severity: &str,
        detail: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO security_events (session_id, ts, kind, severity, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![session_id, now_ms(), kind, severity, detail],
        )?;
        Ok(())
    }

    pub fn list_security_events(&self, limit: usize) -> Result<Vec<SecurityEventRecord>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, session_id, ts, kind, severity, detail FROM security_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(SecurityEventRecord {
                id: row.get(0)?,
                session_id: row.get(1)?,
                ts: row.get(2)?,
                kind: row.get(3)?,
                severity: row.get(4)?,
                detail: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_sessions(&self, limit: usize) -> Result<Vec<SessionRecord>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, agent, workspace, started_at, ended_at, status FROM sessions ORDER BY started_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(SessionRecord {
                id: row.get(0)?,
                agent: row.get(1)?,
                workspace: row.get(2)?,
                started_at: row.get(3)?,
                ended_at: row.get(4)?,
                status: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn lookup_turn_id_by_seq(&self, session_id: &str, turn_seq: i64) -> Result<Option<i64>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id FROM turns WHERE session_id = ?1 AND turn_seq = ?2",
            params![session_id, turn_seq],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Streaming totals are cumulative. Duplicate frames must not be summed.
    pub fn record_token_total(&self, turn: i64, total: i64) -> Result<()> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO turn_usage (turn_id, tokens) VALUES (?1, ?2)
             ON CONFLICT(turn_id) DO UPDATE SET tokens = MAX(tokens, excluded.tokens)",
            params![turn, total],
        )?;
        Ok(())
    }

    pub fn reported_usage(&self, session: &str) -> Result<(Option<i64>, i64)> {
        let conn = self.conn.lock().expect("store lock poisoned");
        Ok(conn.query_row(
            "SELECT SUM(u.tokens), COUNT(*) FROM turns t
             JOIN turn_usage u ON t.id = u.turn_id WHERE t.session_id = ?1",
            [session],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    pub fn count_http_calls(&self, session_id: &str) -> Result<usize> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM http_calls WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    pub fn get_session_timeline(&self, session_id: &str) -> Result<Option<SessionTimeline>> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let session = conn
            .query_row(
                "SELECT id, agent, workspace, started_at, ended_at, status FROM sessions WHERE id = ?1",
                params![session_id],
                |row| {
                    Ok(SessionRecord {
                        id: row.get(0)?,
                        agent: row.get(1)?,
                        workspace: row.get(2)?,
                        started_at: row.get(3)?,
                        ended_at: row.get(4)?,
                        status: row.get(5)?,
                    })
                },
            )
            .optional()?;

        let Some(session) = session else {
            return Ok(None);
        };

        let mut turns = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, turn_seq, provider, started_at, completed_at, tools_json
                 FROM turns WHERE session_id = ?1 ORDER BY turn_seq ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let tools_json: Option<String> = row.get(6)?;
                let tools = tools_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                    .unwrap_or_default();
                Ok(TurnRecord {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    turn_seq: row.get(2)?,
                    provider: row.get(3)?,
                    started_at: row.get(4)?,
                    completed_at: row.get(5)?,
                    tools,
                })
            })?;
            for r in rows {
                turns.push(r?);
            }
        }

        let mut http_calls = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, turn_id, ts, method, host, path, status, decision, secret_hits, body_preview
                 FROM http_calls WHERE session_id = ?1 ORDER BY ts ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let status: Option<i64> = row.get(7)?;
                let hits: i64 = row.get(9)?;
                Ok(HttpCallDetail {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    turn_id: row.get(2)?,
                    ts: row.get(3)?,
                    method: row.get(4)?,
                    host: row.get(5)?,
                    path: row.get(6)?,
                    status: status.map(|s| s as u16),
                    decision: row.get(8)?,
                    secret_hits: hits as usize,
                    body_preview: row.get(10)?,
                })
            })?;
            for r in rows {
                http_calls.push(r?);
            }
        }

        let mut mcp_frames = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, turn_id, ts, server, method, tool_name, decision, schema_drift
                 FROM mcp_frames WHERE session_id = ?1 ORDER BY ts ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let drift: i64 = row.get(8)?;
                Ok(McpFrameDetail {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    turn_id: row.get(2)?,
                    ts: row.get(3)?,
                    server: row.get(4)?,
                    method: row.get(5)?,
                    tool_name: row.get(6)?,
                    decision: row.get(7)?,
                    schema_drift: drift != 0,
                })
            })?;
            for r in rows {
                mcp_frames.push(r?);
            }
        }

        let mut checkpoints = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, turn_id, label, ts, manifest_json, db_states_json
                 FROM checkpoints WHERE session_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                let id: i64 = row.get(0)?;
                let turn_id: Option<i64> = row.get(1)?;
                let label: String = row.get(2)?;
                let ts: i64 = row.get(3)?;
                let manifest_json: String = row.get(4)?;
                let db_states_json: String = row.get(5)?;
                Ok((id, turn_id, label, ts, manifest_json, db_states_json))
            })?;
            let mut prev_files: Option<std::collections::BTreeMap<String, String>> = None;
            for r in rows {
                let (id, turn_id, label, ts, manifest_json, db_states_json) = r?;
                let cur_files = parse_manifest_hashes(&manifest_json);
                let diff = match &prev_files {
                    Some(prev) => compute_manifest_diff(prev, &cur_files),
                    None => FileDiffSummary::default(),
                };
                prev_files = Some(cur_files);
                checkpoints.push(CheckpointSummary {
                    id,
                    turn_id,
                    label,
                    ts,
                    diff,
                    db_states_json,
                });
            }
        }

        let mut security_events = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, session_id, ts, kind, severity, detail
                 FROM security_events WHERE session_id = ?1 OR session_id IS NULL ORDER BY id DESC LIMIT 50",
            )?;
            let rows = stmt.query_map(params![session_id], |row| {
                Ok(SecurityEventRecord {
                    id: row.get(0)?,
                    session_id: row.get(1)?,
                    ts: row.get(2)?,
                    kind: row.get(3)?,
                    severity: row.get(4)?,
                    detail: row.get(5)?,
                })
            })?;
            for r in rows {
                security_events.push(r?);
            }
        }

        Ok(Some(SessionTimeline {
            session,
            turns,
            http_calls,
            mcp_frames,
            checkpoints,
            security_events,
        }))
    }
}

fn parse_manifest_hashes(manifest_json: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(manifest_json) else {
        return out;
    };
    if let Some(files) = val.get("files").and_then(|v| v.as_object()) {
        for (path, meta) in files {
            if let Some(hash) = meta.get("blake3").and_then(|h| h.as_str()) {
                out.insert(path.clone(), hash.to_string());
            }
        }
    }
    out
}

fn compute_manifest_diff(
    prev: &std::collections::BTreeMap<String, String>,
    curr: &std::collections::BTreeMap<String, String>,
) -> FileDiffSummary {
    let mut summary = FileDiffSummary::default();
    for (p, h) in curr {
        match prev.get(p) {
            None => {
                summary.added += 1;
                summary.changed_paths.push(format!("+ {p}"));
            }
            Some(old_h) if old_h != h => {
                summary.modified += 1;
                summary.changed_paths.push(format!("~ {p}"));
            }
            _ => {}
        }
    }
    for p in prev.keys() {
        if !curr.contains_key(p) {
            summary.deleted += 1;
            summary.changed_paths.push(format!("- {p}"));
        }
    }
    summary
}

fn row_to_checkpoint(row: &rusqlite::Row<'_>) -> rusqlite::Result<CheckpointRecord> {
    Ok(CheckpointRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        turn_id: row.get(2)?,
        label: row.get(3)?,
        ts: row.get(4)?,
        manifest_json: row.get(5)?,
        db_states_json: row.get(6)?,
    })
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            agent TEXT NOT NULL,
            workspace TEXT NOT NULL,
            started_at INTEGER NOT NULL,
            ended_at INTEGER,
            status TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS turns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_seq INTEGER NOT NULL,
            provider TEXT NOT NULL,
            started_at INTEGER NOT NULL,
            completed_at INTEGER,
            tools_json TEXT
        );

        CREATE TABLE IF NOT EXISTS turn_usage (
            turn_id INTEGER PRIMARY KEY REFERENCES turns(id) ON DELETE CASCADE,
            tokens INTEGER NOT NULL CHECK(tokens >= 0)
        );

        CREATE TABLE IF NOT EXISTS http_calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_id INTEGER,
            ts INTEGER NOT NULL,
            method TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            status INTEGER,
            decision TEXT NOT NULL,
            secret_hits INTEGER NOT NULL DEFAULT 0,
            body_preview TEXT
        );

        CREATE TABLE IF NOT EXISTS mcp_frames (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_id INTEGER,
            ts INTEGER NOT NULL,
            server TEXT NOT NULL,
            method TEXT NOT NULL,
            tool_name TEXT,
            decision TEXT NOT NULL,
            schema_drift INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            turn_id INTEGER,
            label TEXT NOT NULL,
            ts INTEGER NOT NULL,
            manifest_json TEXT NOT NULL,
            db_states_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS host_rules (
            host TEXT NOT NULL,
            method TEXT NOT NULL,
            action TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (host, method)
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            ts INTEGER NOT NULL,
            kind TEXT NOT NULL,
            severity TEXT NOT NULL,
            detail TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_turns_session ON turns(session_id, turn_seq);
        CREATE INDEX IF NOT EXISTS idx_http_session ON http_calls(session_id, ts);
        CREATE INDEX IF NOT EXISTS idx_checkpoints_turn ON checkpoints(turn_id);
        CREATE INDEX IF NOT EXISTS idx_checkpoints_session ON checkpoints(session_id, ts);
        ",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_rule_precedence_and_checkpoints() {
        let dir = std::env::temp_dir().join(format!("ag-store-{}", Uuid::new_v4()));
        let store = Store::open(&dir.join("db.sqlite")).unwrap();

        let sid = store.start_session("claude", &dir).unwrap();
        let tid = store.start_turn(&sid, 1, "anthropic").unwrap();
        let cid = store
            .insert_checkpoint(&sid, Some(tid), "pre_bash", "{}", "[]")
            .unwrap();

        let cp = store.get_checkpoint_for_turn(tid).unwrap();
        assert_eq!(cp.id, cid);

        store.set_host_rule("api.github.com", "*", RuleAction::AllowReadOnly).unwrap();
        store.set_host_rule("api.github.com", "POST", RuleAction::Allow).unwrap();
        assert_eq!(
            store.lookup_host_rule("api.github.com", "POST").unwrap(),
            Some(RuleAction::Allow)
        );
        assert_eq!(
            store.lookup_host_rule("api.github.com", "GET").unwrap(),
            Some(RuleAction::AllowReadOnly)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceCheckpoint {
    pub id: i64,
    pub label: String,
    pub ts: i64,
    pub agent: String,
    pub session_id: String,
    pub status: String,
}
