use super::*;

/// Only return a single explicitly selected text file from the given workspace.
pub fn checkpoint_text(store: &Store, workspace: &Path, id: i64, rel: &str) -> Result<String> {
    use std::io::{Error, ErrorKind};

    let (root, _, target) = load_target(store, workspace, id)?;
    ensure_safe_workspace_target(&root, &root.join(rel))?;
    let meta = target
        .files
        .get(rel)
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "file absent from checkpoint"))?;
    let path = Path::new(rel);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if meta.is_sqlite
        || is_sqlite_db(path)
        || meta.len > 1024 * 1024
        || name.to_ascii_lowercase().starts_with(".env")
    {
        return Err(Error::new(ErrorKind::InvalidInput, "diff unavailable for this file").into());
    }
    let bytes = PackReader::default().read(&core_store::blobs_dir(), meta)?;
    if bytes.contains(&0) || blake3::hash(&bytes).to_hex().as_str() != meta.blake3 {
        return Err(Error::new(ErrorKind::InvalidData, "binary or damaged checkpoint").into());
    }
    String::from_utf8(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "expected UTF-8 text").into())
}

#[derive(Debug, Default, Serialize)]
pub struct RewindPreview {
    pub checkpoint_id: i64,
    pub replace: Vec<String>,
    pub recreate: Vec<String>,
    pub remove: Vec<String>,
    pub restore_databases: Vec<String>,
    pub preserve_databases: Vec<String>,
}

/// Describe planned writes without opening live databases or taking a checkpoint.
/// The plan describes disk state at scan time, not the author of each edit.
pub fn preview_checkpoint(
    store: &Store,
    workspace: &Path,
    checkpoint_id: i64,
) -> Result<RewindPreview> {
    let (workspace, _, mut target) = load_target(store, workspace, checkpoint_id)?;
    let mut plan = RewindPreview {
        checkpoint_id,
        ..Default::default()
    };
    for path in walk_workspace(&workspace)? {
        if is_sqlite_sidecar(&path) {
            continue;
        }
        let rel = rel_string(&workspace, &path);
        if is_sqlite_db(&path) {
            if !target.files.contains_key(&rel)
                || std::fs::metadata(&path)?.len() > DEFAULT_DB_CAP_BYTES
            {
                target.files.remove(&rel);
                plan.preserve_databases.push(rel);
            }
        } else if !target.files.contains_key(&rel) {
            ensure_safe_workspace_target(&workspace, &path)?;
            plan.remove.push(rel);
        }
    }
    plan.remove.sort();
    plan.preserve_databases.sort();
    let blobs = core_store::blobs_dir();
    let entries: Vec<_> = target.files.into_iter().collect();
    let concurrency = packs::scan_workers(entries.len());
    if concurrency == 1 {
        compare_entries(&workspace, &blobs, &entries, &mut plan)?;
    } else {
        // Each chunk is in path order. Join in the same order so repeated
        // previews are deterministic even when the workers finish out of order.
        std::thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for chunk in entries.chunks(entries.len().div_ceil(concurrency)) {
                let (root, store) = (&workspace, &blobs);
                workers.push(scope.spawn(move || -> Result<_> {
                    let mut part = RewindPreview::default();
                    compare_entries(root, store, chunk, &mut part)?;
                    Ok(part)
                }));
            }
            for worker in workers {
                let part = worker
                    .join()
                    .map_err(|_| std::io::Error::other("preview worker stopped"))??;
                plan.replace.extend(part.replace);
                plan.recreate.extend(part.recreate);
                plan.restore_databases.extend(part.restore_databases);
            }
            Ok(())
        })?;
    }
    Ok(plan)
}

fn compare_entries(
    workspace: &Path,
    blobs: &Path,
    entries: &[(String, FileMeta)],
    plan: &mut RewindPreview,
) -> Result<()> {
    for (rel, meta) in entries {
        let path = workspace.join(rel);
        let exists = ensure_safe_workspace_target(workspace, &path)?;
        let group = if meta.is_sqlite || is_sqlite_db(&path) {
            &mut plan.restore_databases
        } else if !exists {
            &mut plan.recreate
        } else if current_file_matches(&path, meta) {
            continue;
        } else {
            &mut plan.replace
        };
        let hash = meta.storage_hash();
        if !blob_path(blobs, hash).is_file() {
            return Err(SnapshotError::MissingBlob(hash.to_owned()));
        }
        group.push(rel.clone());
    }
    Ok(())
}
