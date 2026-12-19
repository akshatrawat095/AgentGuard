use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use core_store::Store;
use dashmap::DashSet;
use ignore::WalkBuilder;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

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
    #[error("cannot rewind {path}: {reason}")]
    DatabaseRestore { path: PathBuf, reason: String },
    #[error("checkpoint {id} belongs to {expected}, refusing to rewind {actual}")]
    WorkspaceMismatch { id: i64, expected: PathBuf, actual: PathBuf },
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
    pub preserved_databases: usize,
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
        // Overlap small blob writes without dropping fsync. Keep large files and
        // SQLite backups serial so worker count cannot multiply backup memory.
        let workers = if paths.len() < 256 { 1 } else { 8 };
        let mut manifest = HashMap::with_capacity(paths.len());
        let mut serial = Vec::new();
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for chunk in paths.chunks(paths.len().div_ceil(workers).max(1)) {
                let blobs = &self.blobs_dir;
                handles.push(scope.spawn(move || -> Result<_> {
                    let mut captured = Vec::with_capacity(chunk.len());
                    let mut deferred = Vec::new();
                    for abs in chunk {
                        if is_sqlite_sidecar(abs) {
                            continue;
                        }
                        if is_sqlite_db(abs) || std::fs::metadata(abs).is_ok_and(|m| m.len() > 1_048_576) {
                            deferred.push(abs);
                        } else if let Some((meta, _)) = capture_file(abs, blobs, true)? {
                            captured.push((abs.clone(), meta));
                        }
                    }
                    Ok((captured, deferred))
                }));
            }
            for handle in handles {
                let (captured, deferred) = handle.join()
                    .map_err(|_| std::io::Error::other("baseline worker stopped"))??;
                manifest.extend(captured);
                serial.extend(deferred);
            }
            Ok(())
        })?;
        for abs in serial {
            if let Some((meta, _)) = capture_file(abs, &self.blobs_dir, true)? {
                manifest.insert(abs.clone(), meta);
            }
        }
        *self.manifest.lock().expect("manifest lock poisoned") = manifest;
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
                if let Some((meta, hashed)) = capture_file(&abs, &self.blobs_dir, false)? {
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
                self.manifest.lock().expect("manifest lock poisoned").remove(&db_path);
                any_changed = true;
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
                    self.manifest.lock().expect("manifest lock poisoned").remove(&db_path);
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
            self.spawn_async_db_retry(checkpoint_id, async_retries, db_states.clone(), serializable_manifest);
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
        mut manifest_snap: WorkspaceManifest,
    ) {
        let store = self.store.clone();
        let blobs_dir = self.blobs_dir.clone();
        let dirty_paths = self.dirty_paths.clone();

        tokio::spawn(async move {
            let mut unresolved = pending;
            for _attempt in 0..3 {
                tokio::time::sleep(Duration::from_millis(600)).await;
                let mut next_unresolved = Vec::new();
                for (db_path, rel, size) in unresolved {
                    let res = tokio::task::spawn_blocking({
                        let db_path = db_path.clone();
                        let blobs_dir = blobs_dir.clone();
                        move || {
                            if std::fs::metadata(&db_path).map_err(|e| e.to_string())?.len() > DEFAULT_DB_CAP_BYTES {
                                return Err("database exceeds size cap".to_owned());
                            }
                            sqlite_online_backup(&db_path, &blobs_dir, None)
                        }
                    })
                    .await;

                    match res {
                        Ok(Ok(meta)) => {
                            // A later checkpoint may already have changed the live manifest.
                            manifest_snap.files.insert(rel.clone(), meta);
                            dirty_paths.insert(db_path);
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

mod preview;
pub use preview::{RewindPreview, checkpoint_text, preview_checkpoint};

fn load_target(
    store: &Store,
    workspace: &Path,
    checkpoint_id: i64,
) -> Result<(PathBuf, String, WorkspaceManifest)> {
    let workspace = std::fs::canonicalize(workspace)?;
    let target_cp = store.get_checkpoint(checkpoint_id)?;
    let expected = store.session_workspace(&target_cp.session_id)?;
    if std::fs::canonicalize(&expected).as_ref().ok() != Some(&workspace) {
        return Err(SnapshotError::WorkspaceMismatch {
            id: checkpoint_id,
            expected,
            actual: core_store::strip_windows_verbatim(workspace),
        });
    }
    let workspace = core_store::strip_windows_verbatim(workspace);
    let mut target_manifest: WorkspaceManifest = serde_json::from_str(&target_cp.manifest_json)?;
    // Older checkpoints can contain stale database entries and raw WAL files.
    let states: Vec<DbStateEntry> = serde_json::from_str(&target_cp.db_states_json)?;
    for state in states {
        if !matches!(state.status, DbBackupStatus::Captured | DbBackupStatus::AsyncCaptured) {
            target_manifest.files.remove(&state.rel_path);
        }
    }
    target_manifest.files.retain(|rel, _| !is_sqlite_sidecar(Path::new(rel)));

    Ok((workspace, target_cp.session_id, target_manifest))
}

/// Restores workspace to a specific checkpoint ID, creating a Pre-Rollback safety
/// checkpoint first so accidental rewinds are themselves undoable.
pub fn rollback_to_checkpoint(
    store: &Store,
    workspace: &Path,
    checkpoint_id: i64,
) -> Result<RollbackReport> {
    let started = Instant::now();
    let (workspace, session_id, mut target_manifest) = load_target(store, workspace, checkpoint_id)?;
    // Record pre-rollback snapshot before modifying any workspace files.
    let blobs_dir = core_store::blobs_dir();
    std::fs::create_dir_all(&blobs_dir)?;
    let live_paths = walk_workspace(&workspace)?;
    let mut pre_manifest = WorkspaceManifest::default();
    let mut preserved_databases = 0;
    for abs in &live_paths {
        if is_sqlite_sidecar(abs) {
            continue;
        }
        let rel = rel_string(&workspace, abs);
        if is_sqlite_db(abs) {
            // Absence cannot distinguish a skipped baseline from a newly created DB.
            if !target_manifest.files.contains_key(&rel)
                || std::fs::metadata(abs)?.len() > DEFAULT_DB_CAP_BYTES
            {
                target_manifest.files.remove(&rel);
                preserved_databases += 1;
                continue;
            }
            let reason = match sqlite_online_backup(abs, &blobs_dir, None) {
                Ok(meta) => {
                    pre_manifest.files.insert(rel, meta);
                    continue;
                }
                Err(reason) => reason,
            };
            // Preserve a replaced/corrupt non-SQLite file verbatim before repairing it.
            let mut header = [0; 16];
            let mut file = File::open(abs)?;
            if file.read(&mut header)? == header.len() && &header == b"SQLite format 3\0" {
                return Err(SnapshotError::DatabaseRestore {
                    path: abs.clone(),
                    reason: format!("cannot save the current database before rewind ({reason})"),
                });
            }
        }
        if let Some((meta, _)) = capture_file(abs, &blobs_dir, false)? {
            pre_manifest.files.insert(rel, meta);
        }
    }
    let pre_id = store.insert_checkpoint(
        &session_id,
        // Keep retries by turn ID pointing at the original checkpoint.
        None,
        &format!("pre_rollback_to_{checkpoint_id}"),
        &serde_json::to_string(&pre_manifest)?,
        "[]",
    )?;

    let mut deleted = 0usize;
    let mut restored = 0usize;

    // Restore databases before touching ordinary files. A busy writer must not
    // cause an otherwise successful-looking rewind of the source tree.
    for (rel, meta) in &target_manifest.files {
        if !is_sqlite_db(Path::new(rel)) && !meta.is_sqlite {
            continue;
        }
        let abs = workspace.join(rel);
        ensure_safe_workspace_target(&workspace, &abs)?;
        let bytes = read_blob(&blobs_dir, &meta.blake3)?;
        let live_sqlite = pre_manifest.files.get(rel).is_some_and(|m| m.is_sqlite);
        if live_sqlite && meta.is_sqlite {
            restore_live_database(&abs, &blobs_dir, &bytes)?;
        } else {
            // A missing database or a file overwritten with non-SQLite bytes
            // cannot be opened as a backup destination. Never discard a journal.
            require_no_pending_journal(&abs)?;
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent)?;
            }
            write_restored_file(&workspace, &abs, &bytes, meta.readonly)?;
        }
        restored += 1;
    }

    // Delete ordinary files created after the target checkpoint.
    for abs in live_paths {
        if is_sqlite_sidecar(&abs) || is_sqlite_db(&abs) {
            continue;
        }
        let rel = rel_string(&workspace, &abs);
        if pre_manifest.files.contains_key(&rel) && !target_manifest.files.contains_key(&rel) {
            if ensure_safe_workspace_target(&workspace, &abs).is_ok() {
                if remove_workspace_file(&abs) {
                    deleted += 1;
                }
            }
        }
    }

    // Restore missing or modified ordinary files from the blob store.
    for (rel, meta) in &target_manifest.files {
        if meta.is_sqlite || is_sqlite_db(Path::new(rel)) {
            continue;
        }
        // The safety checkpoint already hashed the contents on disk. Leave
        // matching files alone, including any edits made since that scan.
        if pre_manifest.files.get(rel).is_some_and(|before| {
            !before.is_sqlite && before.len == meta.len && before.blake3 == meta.blake3
        }) {
            continue;
        }
        let abs = workspace.join(rel);
        ensure_safe_workspace_target(&workspace, &abs)?;
        if current_file_matches(&abs, meta) {
            continue;
        }

        let bytes = read_blob(&blobs_dir, &meta.blake3)?;
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_restored_file(&workspace, &abs, &bytes, meta.readonly)?;
        restored += 1;
    }

    Ok(RollbackReport {
        pre_rollback_checkpoint_id: pre_id,
        restored_files: restored,
        deleted_files: deleted,
        preserved_databases,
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

fn require_no_pending_journal(db_path: &Path) -> Result<()> {
    // Read-only SQLite connections can leave an empty WAL and its shared
    // index behind. The index alone contains no database pages.
    for suffix in ["-wal", "-journal"] {
        let mut path = db_path.as_os_str().to_owned();
        path.push(suffix);
        if Path::new(&path).try_exists()? && std::fs::metadata(&path)?.len() > 0 {
            return Err(SnapshotError::DatabaseRestore {
                path: db_path.to_owned(),
                reason: format!("refusing file replacement while {suffix} contains data"),
            });
        }
    }
    Ok(())
}

/// Commit through SQLite so open connections see the restored pages through
/// the same WAL. Dropping an unfinished backup rolls back its transaction.
fn restore_live_database(db: &Path, blobs_dir: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = blobs_dir.join(format!("restore-{}.sqlite", Uuid::new_v4()));
    let mut file = File::create_new(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        drop(file);
        // Allow SQLite to clean up its temporary WAL and shared index on close.
        let source = Connection::open_with_flags(&tmp, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let mut dest = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        dest.busy_timeout(Duration::from_millis(250))?;
        let backup = rusqlite::backup::Backup::new(&source, &mut dest)?;
        match backup.step(-1)? {
            rusqlite::backup::StepResult::Done => Ok(()),
            _ => Err(SnapshotError::DatabaseRestore {
                path: db.to_owned(),
                reason: "database busy or locked, finish the active transaction and retry".into(),
            }),
        }
    })();
    let _ = std::fs::remove_file(tmp);
    result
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
    let Ok(mut file) = File::open(abs) else {
        return false;
    };
    let mut hash = blake3::Hasher::new();
    matches!(std::io::copy(&mut file, &mut hash), Ok(n) if n == expected.len)
        && hash.finalize().to_hex().as_str() == expected.blake3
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

    let tmp_path = std::env::temp_dir().join(format!("ag-sqlbak-{}.sqlite", Uuid::new_v4()));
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
                Ok(rusqlite::backup::StepResult::More) => continue,
                Ok(_) => {
                    drop(backup);
                    drop(dst);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err("SQLite backup busy or locked".into());
                }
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
    // Multiple sessions can capture identical content at once. Only the
    // completed blob is shared, never the staging file.
    let tmp = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let mut f = File::create_new(&tmp)?;
    let result = (|| -> Result<bool> {
        f.write_all(&compressed)?;
        f.sync_all()?;
        drop(f);
        match std::fs::rename(&tmp, &path) {
            Ok(()) => Ok(true),
            Err(_) if path.is_file() => Ok(false),
            Err(e) => Err(e.into()),
        }
    })();
    if !matches!(result, Ok(true)) {
        let _ = std::fs::remove_file(tmp);
    }
    result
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

    #[test]
    fn concurrent_snapshots_can_store_the_same_blob() {
        let dir = std::env::temp_dir().join(format!("ag-blob-{}", core_store::now_ms()));
        let data = vec![42; 256 * 1024];
        let hash = blake3::hash(&data).to_hex().to_string();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    write_blob_if_missing(&dir, &hash, &data).unwrap();
                    assert_eq!(read_blob(&dir, &hash).unwrap(), data);
                });
            }
        });
        let parent = blob_path(&dir, &hash).parent().unwrap().to_owned();
        assert_eq!(std::fs::read_dir(parent).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn busy_writer_blocks_rewind_before_source_changes_and_allows_retry() {
        let root = std::env::temp_dir().join(format!("ag-busy-wal-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let code = ws.join("billing.ts");
        std::fs::write(&code, "before").unwrap();
        let writer = Connection::open(ws.join("app.sqlite")).unwrap();
        writer.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE invoices(id INTEGER PRIMARY KEY);",
        ).unwrap();
        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("test", &ws).unwrap();
        let turn = store.start_turn(&sid, 1, "test").unwrap();
        let engine = SnapshotEngine::open(ws.clone(), sid, store.clone()).unwrap();
        engine.checkpoint(Some(turn), "base", &[]).unwrap();
        drop(engine);

        std::fs::write(&code, "after").unwrap();
        writer.execute_batch("BEGIN IMMEDIATE; INSERT INTO invoices VALUES(1);").unwrap();
        let err = rollback_to_turn(&store, &ws, turn).unwrap_err();
        assert!(matches!(err, SnapshotError::DatabaseRestore { .. }));
        assert_eq!(std::fs::read_to_string(&code).unwrap(), "after");
        writer.execute_batch("COMMIT").unwrap();
        rollback_to_turn(&store, &ws, turn).unwrap();
        assert_eq!(std::fs::read_to_string(&code).unwrap(), "before");
        let count: i64 = writer.query_row("SELECT count(*) FROM invoices", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
        drop((writer, store));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rewind_restores_wal_rows_for_open_and_new_connections() {
        let root = std::env::temp_dir().join(format!("ag-live-wal-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let db = ws.join("app.sqlite");
        let writer = Connection::open(&db).unwrap();
        writer.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE invoices(id INTEGER PRIMARY KEY);
             INSERT INTO invoices VALUES (1),(2);",
        ).unwrap();
        let count = |conn: &Connection| -> i64 {
            conn.query_row("SELECT count(*) FROM invoices", [], |r| r.get(0)).unwrap()
        };
        let reader = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(count(&reader), 2);
        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("test", &ws).unwrap();
        let engine = SnapshotEngine::open(ws.clone(), sid, store.clone()).unwrap();
        let cp = engine.checkpoint(None, "base", &[]).unwrap();
        drop(engine);
        writer.execute("DELETE FROM invoices WHERE id=2", []).unwrap();
        assert_eq!(count(&reader), 1);

        let report = rollback_to_checkpoint(&store, &ws, cp.checkpoint_id).unwrap();
        assert_eq!(report.restored_files, 1);
        assert_eq!(count(&reader), 2);
        assert_eq!(count(&writer), 2);
        assert_eq!(count(&Connection::open(&db).unwrap()), 2);
        rollback_to_checkpoint(&store, &ws, report.pre_rollback_checkpoint_id).unwrap();
        assert_eq!(count(&reader), 1);
        drop((reader, writer, store));
        assert_eq!(count(&Connection::open(&db).unwrap()), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rewind_rejects_another_workspace_before_creating_a_safety_checkpoint() {
        let root = std::env::temp_dir().join(format!("ag-mismatch-{}", core_store::now_ms()));
        let a = root.join("a");
        let b = root.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::fs::write(b.join("keep.txt"), "original").unwrap();
        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("test", &a).unwrap();
        let turn = store.start_turn(&sid, 1, "test").unwrap();
        let cp = store.insert_checkpoint(&sid, Some(turn), "base", r#"{"files":{}}"#, "[]").unwrap();
        assert!(matches!(
            preview_checkpoint(&store, &b, cp),
            Err(SnapshotError::WorkspaceMismatch { .. })
        ));
        for result in [
            rollback_to_checkpoint(&store, &b, cp),
            rollback_to_turn(&store, &b, turn),
        ] {
            assert!(matches!(result, Err(SnapshotError::WorkspaceMismatch { .. })));
        }
        assert_eq!(store.list_checkpoints(Some(&sid), 10).unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(b.join("keep.txt")).unwrap(), "original");
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rewind_preserves_oversized_database_and_sidecars_while_restoring_code() {
        let root = std::env::temp_dir().join(format!("ag-db-cap-{}", core_store::now_ms()));
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let db = ws.join("large.sqlite");
        let wal = ws.join("large.sqlite-wal");
        let code = ws.join("main.rs");
        File::create(&db).unwrap().set_len(DEFAULT_DB_CAP_BYTES + 1).unwrap();
        std::fs::write(&wal, "initial").unwrap();
        std::fs::write(&code, "before").unwrap();
        let store = Store::open(&root.join("flight.db")).unwrap();
        let sid = store.start_session("test", &ws).unwrap();
        let engine = SnapshotEngine::open(ws.clone(), sid, store.clone()).unwrap();
        let cp = engine.checkpoint(None, "base", &[]).unwrap();
        drop(engine);
        std::fs::write(&wal, "current").unwrap();
        std::fs::write(&code, "after").unwrap();
        let preview = preview_checkpoint(&store, &ws, cp.checkpoint_id).unwrap();
        assert_eq!(preview.preserve_databases, ["large.sqlite"]);
        assert_eq!(preview.replace, ["main.rs"]);
        assert!(preview.remove.is_empty());
        assert_eq!(std::fs::read_to_string(&code).unwrap(), "after");
        let report = rollback_to_checkpoint(&store, &ws, cp.checkpoint_id).unwrap();
        assert_eq!(report.preserved_databases, 1);
        assert_eq!(report.deleted_files, 0);
        assert_eq!(std::fs::metadata(&db).unwrap().len(), DEFAULT_DB_CAP_BYTES + 1);
        assert_eq!(std::fs::read_to_string(&wal).unwrap(), "current");
        assert_eq!(std::fs::read_to_string(&code).unwrap(), "before");
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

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
        let before = store.list_checkpoints(Some(&sid), 10).unwrap().len();
        let preview = preview_checkpoint(&store, &ws, cp.checkpoint_id).unwrap();
        assert_eq!(preview.remove, ["pwned.txt"]);
        assert_eq!(preview.recreate, ["src/main.rs"]);
        assert_eq!(preview.restore_databases.len(), 1);
        assert_eq!(store.list_checkpoints(Some(&sid), 10).unwrap().len(), before);
        assert!(ws.join("pwned.txt").exists());
        assert!(!ws.join("src/main.rs").exists());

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
