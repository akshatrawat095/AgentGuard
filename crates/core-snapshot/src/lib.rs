use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_store::Store;
use dashmap::DashSet;
use ignore::WalkBuilder;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DEFAULT_DB_CAP_BYTES: u64 = 50 * 1024 * 1024;
const SYNC_SQLITE_DEADLINE_MS: u64 = 60;
const SQLITE_BUSY_TIMEOUT_MS: u64 = 35;

const IGNORED_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".git",
    "dist",
    ".venv",
    "__pycache__",
    ".next",
    ".turbo",
];

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] core_store::StoreError),
    #[error("notify error: {0}")]
    Notify(#[from] notify::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing blob {0}")]
    MissingBlob(String),
}

pub type Result<T> = std::result::Result<T, SnapshotError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    pub blake3: String,
    pub len: u64,
    pub mtime_ms: i64,
    pub readonly: bool,
    pub is_sqlite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DbBackupStatus {
    Captured,
    AsyncPending,
    AsyncCaptured,
    LockedSkipped,
    SkippedOversized,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStateEntry {
    pub rel_path: String,
    pub status: DbBackupStatus,
    pub size_bytes: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceManifest {
    pub files: BTreeMap<String, FileMeta>,
}

#[derive(Debug, Clone)]
pub struct CheckpointOutcome {
    pub checkpoint_id: i64,
    pub elapsed_ms: u64,
    pub files_hashed: usize,
    pub db_states: Vec<DbStateEntry>,
}

#[derive(Debug, Clone)]
pub struct RollbackReport {
    pub pre_rollback_checkpoint_id: i64,
    pub restored_files: usize,
    pub deleted_files: usize,
    pub elapsed_ms: u64,
}

pub struct SnapshotEngine {
    workspace: PathBuf,
    session_id: String,
    blobs_dir: PathBuf,
    store: Store,
    manifest: Arc<Mutex<HashMap<PathBuf, FileMeta>>>,
    dirty_paths: Arc<DashSet<PathBuf>>,
    watch_overflow: Arc<AtomicBool>,
    _watcher: Option<RecommendedWatcher>,
}

impl SnapshotEngine {
    pub fn open(workspace: PathBuf, session_id: String, store: Store) -> Result<Self> {
        let workspace = core_store::canonicalize_clean(&workspace);
        let blobs_dir = core_store::blobs_dir();
        std::fs::create_dir_all(&blobs_dir)?;

        let dirty_paths = Arc::new(DashSet::new());
        let watch_overflow = Arc::new(AtomicBool::new(false));
        let watcher = start_watcher(&workspace, dirty_paths.clone(), watch_overflow.clone()).ok();

        let engine = Self {
            workspace,
            session_id,
            blobs_dir,
            store,
            manifest: Arc::new(Mutex::new(HashMap::new())),
            dirty_paths,
            watch_overflow,
            _watcher: watcher,
        };
        engine.build_baseline()?;
        Ok(engine)
    }

    fn build_baseline(&self) -> Result<()> {
        let paths = walk_workspace(&self.workspace)?;
        let mut guard = self.manifest.lock().expect("manifest lock poisoned");
        for abs in paths {
            if let Ok(Some((meta, _))) = capture_file(&abs, &self.blobs_dir, true) {
                guard.insert(abs, meta);
            }
        }
        Ok(())
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty_paths.len() + usize::from(self.watch_overflow.load(Ordering::Acquire))
    }

    pub fn checkpoint(
        &self,
        turn_id: Option<i64>,
        label: &str,
        explicit_targets: &[PathBuf],
    ) -> Result<CheckpointOutcome> {
        self.checkpoint_inner(turn_id, label, explicit_targets, false)?
            .ok_or_else(|| SnapshotError::Io(std::io::Error::new(std::io::ErrorKind::Other, "unreachable")))
    }

    pub fn checkpoint_if_changed(
        &self,
        turn_id: Option<i64>,
        label: &str,
        explicit_targets: &[PathBuf],
    ) -> Result<Option<CheckpointOutcome>> {
        self.checkpoint_inner(turn_id, label, explicit_targets, true)
    }

    fn checkpoint_inner(
        &self,
        turn_id: Option<i64>,
        label: &str,
        explicit_targets: &[PathBuf],
        only_if_changed: bool,
    ) -> Result<Option<CheckpointOutcome>> {
        let started = Instant::now();
        if only_if_changed && explicit_targets.is_empty() && self.dirty_count() == 0 {
            return Ok(None);
        }
        let overflowed = self.watch_overflow.swap(false, Ordering::AcqRel);

        let candidates: Vec<PathBuf> = if overflowed {
            self.dirty_paths.clear();
            walk_workspace(&self.workspace)?
        } else {
            let mut set: HashSet<PathBuf> = HashSet::new();
            let drained: Vec<PathBuf> = self.dirty_paths.iter().map(|r| r.clone()).collect();
            for p in drained {
                self.dirty_paths.remove(&p);
                set.insert(p);
            }
            for target in explicit_targets {
                let raw = if target.is_absolute() {
                    target.clone()
                } else {
                    self.workspace.join(target)
                };
                set.insert(core_store::strip_windows_verbatim(raw));
            }
            set.into_iter().collect()
        };

        let mut db_candidates = Vec::new();
        let mut files_hashed = 0usize;
        let mut any_changed = false;

        {
            let mut guard = self.manifest.lock().expect("manifest lock poisoned");
            if overflowed {
                // Prune files deleted before overflow recovery.
                let live: HashSet<PathBuf> = candidates.iter().cloned().collect();
                let before_len = guard.len();
                guard.retain(|k, _| live.contains(k));
                if guard.len() != before_len {
                    any_changed = true;
                }
            }

            for abs in candidates {
                if has_ignored_component(&abs, &self.workspace) {
                    continue;
                }
                if !abs.exists() {
                    if guard.remove(&abs).is_some() {
                        any_changed = true;
                    }
                    continue;
                }
                if !abs.is_file() {
                    continue;
                }
                if is_sqlite_sidecar(&abs) {
                    if let Some(parent_db) = sqlite_db_from_sidecar(&abs) {
                        if parent_db.is_file() && !db_candidates.contains(&parent_db) {
                            db_candidates.push(parent_db);
                        }
                    }
                    continue;
                }
                if is_sqlite_db(&abs) {
                    if !db_candidates.contains(&abs) {
                        db_candidates.push(abs);
                    }
                    continue;
                }
                if let Ok(Some((meta, hashed))) = capture_file(&abs, &self.blobs_dir, false) {
                    if hashed {
                        files_hashed += 1;
                    }
                    let prev_hash = guard.get(&abs).map(|m| m.blake3.as_str());
                    if prev_hash != Some(meta.blake3.as_str()) {
                        any_changed = true;
                    }
                    guard.insert(abs, meta);
                }
            }
        }

        // Handle candidate SQLite DBs within the 60 ms hold budget.
        let mut db_states = Vec::new();
        let mut async_retries = Vec::new();
        let deadline = started + Duration::from_millis(SYNC_SQLITE_DEADLINE_MS);

        for db_path in db_candidates {
            let rel = rel_string(&self.workspace, &db_path);
            let size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            if size > DEFAULT_DB_CAP_BYTES {
                db_states.push(DbStateEntry {
                    rel_path: rel,
                    status: DbBackupStatus::SkippedOversized,
                    size_bytes: size,
                    note: Some(format!(
                        "Skipped: {} MB exceeds 50 MB cap",
                        size / (1024 * 1024)
                    )),
                });
                continue;
            }

            match sqlite_online_backup(&db_path, &self.blobs_dir, Some(deadline)) {
                Ok(meta) => {
                    files_hashed += 1;
                    let mut guard = self.manifest.lock().expect("manifest lock poisoned");
                    if guard.get(&db_path).map(|m| m.blake3.as_str()) != Some(meta.blake3.as_str()) {
                        any_changed = true;
                    }
                    guard.insert(db_path, meta);
                    db_states.push(DbStateEntry {
                        rel_path: rel,
                        status: DbBackupStatus::Captured,
                        size_bytes: size,
                        note: None,
                    });
                }
                Err(reason) => {
                    any_changed = true;
                    db_states.push(DbStateEntry {
                        rel_path: rel.clone(),
                        status: DbBackupStatus::AsyncPending,
                        size_bytes: size,
                        note: Some(reason),
                    });
                    async_retries.push((db_path, rel, size));
                }
            }
        }

        if only_if_changed && !any_changed {
            return Ok(None);
        }

        let serializable_manifest = self.build_serializable_manifest();
        let manifest_json = serde_json::to_string(&serializable_manifest)?;
        let db_states_json = serde_json::to_string(&db_states)?;
        let checkpoint_id = self.store.insert_checkpoint(
            &self.session_id,
            turn_id,
            label,
            &manifest_json,
            &db_states_json,
        )?;

        if !async_retries.is_empty() {
            self.spawn_async_db_retry(checkpoint_id, async_retries, db_states.clone());
        }

        Ok(Some(CheckpointOutcome {
            checkpoint_id,
            elapsed_ms: started.elapsed().as_millis() as u64,
            files_hashed,
            db_states,
        }))
    }

    fn spawn_async_db_retry(
        &self,
        checkpoint_id: i64,
        pending: Vec<(PathBuf, String, u64)>,
        mut db_states: Vec<DbStateEntry>,
    ) {
        let store = self.store.clone();
        let blobs_dir = self.blobs_dir.clone();
        let workspace = self.workspace.clone();
        let manifest = self.manifest.clone();

        tokio::spawn(async move {
            let mut unresolved = pending;
            for _attempt in 0..3 {
                tokio::time::sleep(Duration::from_millis(600)).await;
                let mut next_unresolved = Vec::new();
                for (db_path, rel, size) in unresolved {
                    let res = tokio::task::spawn_blocking({
                        let db_path = db_path.clone();
                        let blobs_dir = blobs_dir.clone();
                        move || sqlite_online_backup(&db_path, &blobs_dir, None)
                    })
                    .await;

                    match res {
                        Ok(Ok(meta)) => {
                            {
                                let mut guard = manifest.lock().expect("manifest lock poisoned");
                                guard.insert(db_path, meta);
                            }
                            if let Some(entry) = db_states.iter_mut().find(|e| e.rel_path == rel) {
                                entry.status = DbBackupStatus::AsyncCaptured;
                                entry.note = Some("Captured by async retry worker".into());
                            }
                        }
                        _ => next_unresolved.push((db_path, rel, size)),
                    }
                }
                unresolved = next_unresolved;
                if unresolved.is_empty() {
                    break;
                }
            }

            for (_, rel, _) in unresolved {
                if let Some(entry) = db_states.iter_mut().find(|e| e.rel_path == rel) {
                    entry.status = DbBackupStatus::LockedSkipped;
                    entry.note = Some("DB remained write-locked after 3 async retries".into());
                }
            }

            let manifest_snap = {
                let guard = manifest.lock().expect("manifest lock poisoned");
                let mut files = BTreeMap::new();
                for (abs, meta) in guard.iter() {
                    files.insert(rel_string(&workspace, abs), meta.clone());
                }
                WorkspaceManifest { files }
            };
            if let (Ok(mj), Ok(dj)) = (
                serde_json::to_string(&manifest_snap),
                serde_json::to_string(&db_states),
            ) {
                let _ = store.update_checkpoint_manifest(checkpoint_id, &mj, &dj);
            }
        });
    }

    fn build_serializable_manifest(&self) -> WorkspaceManifest {
        let guard = self.manifest.lock().expect("manifest lock poisoned");
        let mut files = BTreeMap::new();
        for (abs, meta) in guard.iter() {
            files.insert(rel_string(&self.workspace, abs), meta.clone());
        }
        WorkspaceManifest { files }
    }
}

/// Restores workspace to a specific checkpoint ID, creating a Pre-Rollback safety
/// checkpoint first so accidental rewinds are themselves undoable.
pub fn rollback_to_checkpoint(
    store: &Store,
    workspace: &Path,
    checkpoint_id: i64,
) -> Result<RollbackReport> {
    let started = Instant::now();
    let workspace = core_store::canonicalize_clean(workspace);
    let target_cp = store.get_checkpoint(checkpoint_id)?;
    let target_manifest: WorkspaceManifest = serde_json::from_str(&target_cp.manifest_json)?;

    // Record pre-rollback snapshot before modifying any workspace files.
    let blobs_dir = core_store::blobs_dir();
    std::fs::create_dir_all(&blobs_dir)?;
    let live_paths = walk_workspace(&workspace)?;
    let mut pre_manifest = WorkspaceManifest::default();
    for abs in &live_paths {
        if is_sqlite_sidecar(abs) {
            continue;
        }
        if is_sqlite_db(abs) {
            let size = std::fs::metadata(abs).map(|m| m.len()).unwrap_or(0);
            if size <= DEFAULT_DB_CAP_BYTES {
                if let Ok(meta) = sqlite_online_backup(abs, &blobs_dir, None) {
                    pre_manifest
                        .files
                        .insert(rel_string(&workspace, abs), meta);
                }
            }
        } else if let Ok(Some((meta, _))) = capture_file(abs, &blobs_dir, false) {
            pre_manifest
                .files
                .insert(rel_string(&workspace, abs), meta);
        }
    }
    let pre_id = store.insert_checkpoint(
        &target_cp.session_id,
        target_cp.turn_id,
        &format!("pre_rollback_to_{checkpoint_id}"),
        &serde_json::to_string(&pre_manifest)?,
        "[]",
    )?;

    let mut deleted = 0usize;
    let mut restored = 0usize;

    // 1. Delete files created after the target checkpoint (skip symlinks escaping workspace).
    for abs in live_paths {
        if is_sqlite_sidecar(&abs) {
            continue;
        }
        let rel = rel_string(&workspace, &abs);
        if !target_manifest.files.contains_key(&rel) {
            if ensure_safe_workspace_target(&workspace, &abs).is_ok() {
                if remove_workspace_file(&abs) {
                    deleted += 1;
                    if is_sqlite_db(&abs) {
                        remove_sqlite_sidecars(&abs);
                    }
                }
            }
        }
    }

    // 2. Restore missing or modified files from the content-addressed blob store.
    for (rel, meta) in &target_manifest.files {
        let abs = workspace.join(rel);
        ensure_safe_workspace_target(&workspace, &abs)?;
        let unchanged = if abs.exists() && !meta.is_sqlite {
            current_file_matches(&abs, meta)
        } else {
            false
        };
        if unchanged {
            continue;
        }

        let bytes = read_blob(&blobs_dir, &meta.blake3)?;
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if meta.is_sqlite {
            remove_sqlite_sidecars(&abs);
        }
        write_restored_file(&workspace, &abs, &bytes, meta.readonly)?;
        restored += 1;
    }

    Ok(RollbackReport {
        pre_rollback_checkpoint_id: pre_id,
        restored_files: restored,
        deleted_files: deleted,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

pub fn rollback_to_turn(store: &Store, workspace: &Path, turn_id: i64) -> Result<RollbackReport> {
    let cp = store.get_checkpoint_for_turn(turn_id)?;
    rollback_to_checkpoint(store, workspace, cp.id)
}

fn start_watcher(
    workspace: &Path,
    dirty_paths: Arc<DashSet<PathBuf>>,
    watch_overflow: Arc<AtomicBool>,
) -> Result<RecommendedWatcher> {
    let ws = workspace.to_path_buf();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| match res {
        Ok(ev) => {
            if ev.need_rescan() {
                watch_overflow.store(true, Ordering::Release);
                return;
            }
            for p in ev.paths {
                let norm = core_store::strip_windows_verbatim(p);
                if !has_ignored_component(&norm, &ws) {
                    dirty_paths.insert(norm);
                }
            }
        }
        Err(_) => {
            watch_overflow.store(true, Ordering::Release);
        }
    })?;
    watcher.watch(workspace, RecursiveMode::Recursive)?;
    Ok(watcher)
}

fn walk_workspace(workspace: &Path) -> Result<Vec<PathBuf>> {
    let mut out = HashSet::new();

    // Standard gitignore-aware walk.
    let walker = WalkBuilder::new(workspace)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| !is_ignored_dir_entry(entry.path()))
        .build();

    for entry in walker.flatten() {
        let p = entry.path().to_path_buf();
        if p.is_file() && !has_ignored_component(&p, workspace) {
            out.insert(p);
        }
    }

    // Force-include high-risk gitignored files (*.env*, *.db, *.sqlite*) outside build/git dirs.
    let force_walker = WalkBuilder::new(workspace)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .filter_entry(|entry| !is_ignored_dir_entry(entry.path()))
        .build();

    for entry in force_walker.flatten() {
        let p = entry.path().to_path_buf();
        if p.is_file() && !has_ignored_component(&p, workspace) && is_force_included(&p) {
            out.insert(p);
        }
    }

    Ok(out.into_iter().collect())
}

fn is_ignored_dir_entry(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| IGNORED_DIRS.contains(&name))
}

fn has_ignored_component(path: &Path, workspace: &Path) -> bool {
    let rel = path.strip_prefix(workspace).unwrap_or(path);
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|name| IGNORED_DIRS.contains(&name))
    })
}

fn is_force_included(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.starts_with(".env")
        || name.ends_with(".db")
        || name.ends_with(".sqlite")
        || name.ends_with(".sqlite3")
}

fn is_sqlite_db(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.ends_with(".db") || name.ends_with(".sqlite") || name.ends_with(".sqlite3")
}

fn is_sqlite_sidecar(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal")
}

fn sqlite_db_from_sidecar(path: &Path) -> Option<PathBuf> {
    let raw = path.to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        if let Some(base) = raw.strip_suffix(suffix) {
            return Some(PathBuf::from(base));
        }
    }
    None
}

fn remove_sqlite_sidecars(db_path: &Path) {
    let base = db_path.to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{base}{suffix}"));
    }
}

fn capture_file(
    abs: &Path,
    blobs_dir: &Path,
    force_sqlite_plain: bool,
) -> Result<Option<(FileMeta, bool)>> {
    if !abs.is_file() {
        return Ok(None);
    }
    if is_sqlite_db(abs) && force_sqlite_plain {
        let size = std::fs::metadata(abs)?.len();
        if size > DEFAULT_DB_CAP_BYTES {
            return Ok(None);
        }
        return match sqlite_online_backup(abs, blobs_dir, None) {
            Ok(meta) => Ok(Some((meta, true))),
            Err(_) => Ok(None),
        };
    }

    let md = std::fs::metadata(abs)?;
    let len = md.len();
    let mtime_ms = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let readonly = md.permissions().readonly();

    let bytes = std::fs::read(abs)?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let wrote = write_blob_if_missing(blobs_dir, &hash, &bytes)?;

    Ok(Some((
        FileMeta {
            blake3: hash,
            len,
            mtime_ms,
            readonly,
            is_sqlite: false,
        },
        wrote,
    )))
}

fn current_file_matches(abs: &Path, expected: &FileMeta) -> bool {
    let Ok(bytes) = std::fs::read(abs) else {
        return false;
    };
    if bytes.len() as u64 != expected.len {
        return false;
    }
    blake3::hash(&bytes).to_hex().as_str() == expected.blake3
}

/// Uses SQLite's Online Backup API in 64-page chunks with a strict deadline so
/// locked dev databases never stall an LLM stream beyond the SSE hold budget.
fn sqlite_online_backup(
    db_path: &Path,
    blobs_dir: &Path,
    deadline: Option<Instant>,
) -> std::result::Result<FileMeta, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let src = Connection::open_with_flags(db_path, flags).map_err(|e| e.to_string())?;
    src.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(|e| e.to_string())?;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = std::env::temp_dir().join(format!("ag-sqlbak-{stamp}.sqlite"));
    let mut dst = Connection::open(&tmp_path).map_err(|e| e.to_string())?;

    {
        let backup = rusqlite::backup::Backup::new(&src, &mut dst).map_err(|e| e.to_string())?;
        loop {
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    drop(backup);
                    drop(dst);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err("60ms synchronous hold deadline reached".into());
                }
            }
            match backup.step(64) {
                Ok(rusqlite::backup::StepResult::Done) => break,
                Ok(rusqlite::backup::StepResult::More | _) => continue,
                Err(e) => {
                    drop(backup);
                    drop(dst);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e.to_string());
                }
            }
        }
    }
    drop(dst);
    drop(src);

    let bytes = std::fs::read(&tmp_path).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp_path);
    let len = bytes.len() as u64;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    write_blob_if_missing(blobs_dir, &hash, &bytes).map_err(|e| e.to_string())?;

    Ok(FileMeta {
        blake3: hash,
        len,
        mtime_ms: core_store::now_ms(),
        readonly: false,
        is_sqlite: true,
    })
}

fn blob_path(blobs_dir: &Path, hash: &str) -> PathBuf {
    let prefix = &hash[..2.min(hash.len())];
    blobs_dir.join(prefix).join(format!("{hash}.zst"))
}

fn write_blob_if_missing(blobs_dir: &Path, hash: &str, data: &[u8]) -> Result<bool> {
    let path = blob_path(blobs_dir, hash);
    if path.exists() {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let compressed = zstd::stream::encode_all(data, 3)?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&compressed)?;
        f.sync_all()?;
    }
    std::fs::rename(tmp, path)?;
    Ok(true)
}

fn read_blob(blobs_dir: &Path, hash: &str) -> Result<Vec<u8>> {
    let path = blob_path(blobs_dir, hash);
    if !path.exists() {
        return Err(SnapshotError::MissingBlob(hash.to_string()));
    }
    let mut f = File::open(path)?;
    let mut compressed = Vec::new();
    f.read_to_end(&mut compressed)?;
    let out = zstd::stream::decode_all(&compressed[..])?;
    Ok(out)
}

fn ensure_safe_workspace_target(workspace: &Path, abs: &Path) -> Result<()> {
    let rel = abs.strip_prefix(workspace).map_err(|_| {
        SnapshotError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing path outside workspace root: {}", abs.display()),
        ))
    })?;
    let mut cur = workspace.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => cur.push(part),
            std::path::Component::CurDir => continue,
            _ => {
                return Err(SnapshotError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing unsafe relative path component: {}", abs.display()),
                )));
            }
        }
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return Err(SnapshotError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing symlink in rollback path: {}", cur.display()),
                )));
            }
        }
    }
    Ok(())
}

fn remove_workspace_file(abs: &Path) -> bool {
    if let Ok(mut perms) = std::fs::symlink_metadata(abs).map(|m| m.permissions()) {
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(abs, perms);
        }
    }
    std::fs::remove_file(abs).is_ok()
}

fn write_restored_file(workspace: &Path, abs: &Path, data: &[u8], readonly: bool) -> Result<()> {
    ensure_safe_workspace_target(workspace, abs)?;
    if abs.exists() {
        if let Ok(mut perms) = std::fs::symlink_metadata(abs).map(|m| m.permissions()) {
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(abs, perms);
            }
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(abs)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    if readonly {
        if let Ok(mut perms) = std::fs::metadata(abs).map(|m| m.permissions()) {
            perms.set_readonly(true);
            let _ = std::fs::set_permissions(abs, perms);
        }
    }
    Ok(())
}

fn rel_string(workspace: &Path, abs: &Path) -> String {
    abs.strip_prefix(workspace)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_and_rollback_restores_deleted_src_and_wal_sqlite() {
        let root = std::env::temp_dir().join(format!("ag-snap-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        std::fs::write(ws.join(".env"), "API_KEY=real_secret_value_1234\n").unwrap();
        std::fs::write(ws.join(".gitignore"), ".env\n*.sqlite\n").unwrap();

        // Create a WAL-mode SQLite DB with uncommitted WAL frames.
        let db_path = ws.join("dev.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute_batch(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);
                 INSERT INTO users VALUES (1, 'alice@example.com');",
            )
            .unwrap();
        }

        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("claude", &ws).unwrap();
        let engine = SnapshotEngine::open(ws.clone(), sid.clone(), store.clone()).unwrap();

        let cp = engine.checkpoint(Some(1), "pre_rm", &[]).unwrap();
        assert!(cp.elapsed_ms < 500);

        // Simulate destructive attack: delete src/, corrupt SQLite, drop extra file.
        std::fs::remove_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("pwned.txt"), "malicious").unwrap();
        std::fs::write(&db_path, b"corrupted bytes").unwrap();

        let report = rollback_to_checkpoint(&store, &ws, cp.checkpoint_id).unwrap();
        assert!(report.restored_files >= 2);
        assert!(report.deleted_files >= 1);
        assert_eq!(
            std::fs::read_to_string(ws.join("src/main.rs")).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        assert!(!ws.join("pwned.txt").exists());

        let restored_conn = Connection::open(&db_path).unwrap();
        let email: String = restored_conn
            .query_row("SELECT email FROM users WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(email, "alice@example.com");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn dirty_set_checkpoint_only_hashes_modified_files() {
        let root = std::env::temp_dir().join(format!("ag-dirty-{}", core_store::now_ms()));
        let ws = root.join("mono");
        for shard in 0..20 {
            let dir = ws.join(format!("pkg_{shard}"));
            std::fs::create_dir_all(&dir).unwrap();
            for i in 0..100 {
                std::fs::write(dir.join(format!("mod_{i}.rs")), format!("pub fn f{i}() {{}}\n")).unwrap();
            }
        }

        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("claude", &ws).unwrap();
        let engine = SnapshotEngine::open(ws.clone(), sid, store).unwrap();

        // Modify a single file and trigger a targeted pre-tool checkpoint.
        let target = ws.join("pkg_3/mod_7.rs");
        std::fs::write(&target, "pub fn f7() -> u32 { 42 }\n").unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let outcome = engine
            .checkpoint(Some(1), "pre_edit", std::slice::from_ref(&target))
            .unwrap();
        assert!(
            outcome.elapsed_ms < 350,
            "dirty-set checkpoint took {} ms",
            outcome.elapsed_ms
        );
        assert!(
            outcome.files_hashed <= 2,
            "expected incremental hash only, hashed {}",
            outcome.files_hashed
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_workspace_target_blocks_parent_traversal() {
        let ws = PathBuf::from(if cfg!(windows) { r"C:\work\repo" } else { "/work/repo" });
        assert!(ensure_safe_workspace_target(&ws, &ws.join("src/main.rs")).is_ok());
        assert!(ensure_safe_workspace_target(&ws, &ws.join("../escape.txt")).is_err());
    }
}
