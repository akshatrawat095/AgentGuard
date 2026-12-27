use super::*;
use serde::ser::SerializeStruct;
use std::io::IsTerminal;
use std::sync::atomic::AtomicUsize;

const STRIPE: usize = 16;
const GROUP: usize = 256;
const WORKER_LIMIT: usize = if cfg!(windows) { 16 } else { 8 };
const SMALL: usize = 4096;

pub(super) fn scan_workers(count: usize) -> usize {
    // Bound memory and outstanding file handles across both full scans. The
    // higher Windows limit overlaps cold NTFS opens on large workspaces.
    count.div_ceil(GROUP).clamp(1, WORKER_LIMIT)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PackLocation {
    hash: String,
    offset: u32,
}

impl PackLocation {
    pub(super) fn valid_for(&self, len: u64) -> bool {
        self.hash.len() == 64
            && self.hash.bytes().all(|b| b.is_ascii_hexdigit())
            && len <= SMALL as u64
            && self.offset as u64 + len <= (GROUP * SMALL) as u64
    }
}

// Legacy readers require "len". Omit it for packed files so an old CLI fails
// before attempting any edits. Loose files keep the original wire format.
impl Serialize for FileMeta {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut out =
            serializer.serialize_struct("FileMeta", if self.pack.is_some() { 6 } else { 5 })?;
        out.serialize_field("blake3", &self.blake3)?;
        if let Some(pack) = &self.pack {
            out.serialize_field("packed_len", &self.len)?;
            out.serialize_field("pack", pack)?;
        } else {
            out.serialize_field("len", &self.len)?;
        }
        out.serialize_field("mtime_ms", &self.mtime_ms)?;
        out.serialize_field("readonly", &self.readonly)?;
        out.serialize_field("is_sqlite", &self.is_sqlite)?;
        out.end()
    }
}

impl FileMeta {
    pub(super) fn storage_hash(&self) -> &str {
        self.pack.as_ref().map_or(&self.blake3, |p| &p.hash)
    }
}

#[derive(Default)]
pub(super) struct PackReader {
    hash: String,
    bytes: Vec<u8>,
}

impl PackReader {
    pub(super) fn read(&mut self, dir: &Path, meta: &FileMeta) -> Result<Vec<u8>> {
        let Some(pack) = &meta.pack else {
            return read_blob(dir, &meta.blake3);
        };
        let damaged =
            || std::io::Error::new(std::io::ErrorKind::InvalidData, "damaged snapshot pack");
        if self.hash != pack.hash || self.hash.is_empty() {
            let file = File::open(blob_path(dir, &pack.hash))?;
            let mut bytes = Vec::new();
            zstd::stream::read::Decoder::new(file)?
                .take((GROUP * SMALL + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > GROUP * SMALL || blake3::hash(&bytes).to_hex().as_str() != pack.hash {
                return Err(damaged().into());
            }
            self.bytes = bytes;
            self.hash.clone_from(&pack.hash);
        }
        let offset = pack.offset as usize;
        let bytes = self
            .bytes
            .get(offset..)
            .and_then(|tail| tail.get(..meta.len as usize))
            .ok_or_else(damaged)?;
        if bytes.len() as u64 != meta.len || blake3::hash(bytes).to_hex().as_str() != meta.blake3 {
            return Err(damaged().into());
        }
        Ok(bytes.to_vec())
    }
}

// Sorted, fixed-size groups give repeatable blob keys independent of scheduling.
// Only publish the manifest once every pack has been flushed and renamed.
pub(super) fn capture_tree(paths: &[PathBuf], dir: &Path) -> Result<HashMap<PathBuf, FileMeta>> {
    let mut files = HashMap::with_capacity(paths.len());

    // Schedule reads independently of pack boundaries. The last stripe to
    // finish writes the pack in input order, outside the lock.
    struct Stripe<'a> {
        start: usize,
        files: Vec<(&'a Path, FileMeta, Vec<u8>)>,
    }
    const _: () = assert!(GROUP.is_multiple_of(STRIPE));
    let next = AtomicUsize::new(0);
    let groups: Vec<Mutex<Vec<Stripe>>> = (0..paths.len().div_ceil(GROUP))
        .map(|_| Mutex::default())
        .collect();
    // Excess parallelism slows cached reads. Overlap cold NTFS opens on
    // medium workspaces without starting all 16 threads for a single pack.
    let workers = if cfg!(windows) && paths.len() >= GROUP {
        paths.len().div_ceil(GROUP / 2).clamp(4, WORKER_LIMIT)
    } else {
        scan_workers(paths.len())
    };
    let progress = std::io::stderr()
        .is_terminal()
        .then(|| Mutex::new((0usize, Instant::now())));
    let mut large = Vec::new();
    std::thread::scope(|scope| -> Result<()> {
        let mut tasks = Vec::new();
        for _ in 0..workers {
            let (next, groups, progress) = (&next, &groups, &progress);
            tasks.push(scope.spawn(move || -> Result<_> {
                let mut captured = Vec::new();
                let mut deferred = Vec::new();
                loop {
                    let start = next.fetch_add(STRIPE, Ordering::Relaxed);
                    if start >= paths.len() {
                        break;
                    }
                    let mut stripe = Stripe {
                        start,
                        files: Vec::new(),
                    };
                    for path in &paths[start..(start + STRIPE).min(paths.len())] {
                        if is_sqlite_sidecar(path) || is_sqlite_db(path) {
                            continue;
                        }
                        let mut file = match File::open(path) {
                            Ok(file) => file,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(e.into()),
                        };
                        let md = file.metadata()?;
                        if md.len() > 1_048_576 {
                            deferred.push(path);
                            continue;
                        }
                        let (meta, bytes) = read_ordinary(&mut file, &md)?;
                        if paths.len() >= GROUP && bytes.len() <= SMALL && !is_force_included(path)
                        {
                            stripe.files.push((path, meta, bytes));
                        } else {
                            write_blob_if_missing(dir, &meta.blake3, &bytes)?;
                            captured.push((path.clone(), meta));
                        }
                    }
                    let index = start / GROUP;
                    let expected = (paths.len() - index * GROUP).min(GROUP).div_ceil(STRIPE);
                    let mut pieces = {
                        let mut group = groups[index].lock().unwrap();
                        group.push(stripe);
                        if group.len() < expected {
                            continue;
                        }
                        std::mem::take(&mut *group)
                    };
                    pieces.sort_unstable_by_key(|piece| piece.start);
                    let mut data = Vec::new();
                    let first = captured.len();
                    for (path, mut meta, bytes) in pieces.into_iter().flat_map(|piece| piece.files)
                    {
                        meta.pack = Some(PackLocation {
                            hash: String::new(),
                            offset: data.len() as u32,
                        });
                        data.extend_from_slice(&bytes);
                        captured.push((path.to_owned(), meta));
                    }
                    if first < captured.len() {
                        let hash = blake3::hash(&data).to_hex().to_string();
                        write_blob_if_missing(dir, &hash, &data)?;
                        for (_, meta) in &mut captured[first..] {
                            meta.pack.as_mut().unwrap().hash.clone_from(&hash);
                        }
                    }
                    if let Some(progress) = progress {
                        let mut state = progress.lock().unwrap();
                        state.0 += (paths.len() - index * GROUP).min(GROUP);
                        if state.1.elapsed() >= Duration::from_secs(5) {
                            let _ = writeln!(
                                std::io::stderr(),
                                "[agentguard] Snapshot scan: {} of {} paths checked",
                                state.0,
                                paths.len()
                            );
                            state.1 = Instant::now();
                        }
                    }
                }
                Ok((captured, deferred))
            }));
        }
        for task in tasks {
            let (captured, deferred) = task
                .join()
                .map_err(|_| std::io::Error::other("snapshot worker stopped"))??;
            files.extend(captured);
            large.extend(deferred);
        }
        Ok(())
    })?;
    for path in large {
        if let Some((meta, _)) = capture_file(path, dir, false)? {
            files.insert(path.clone(), meta);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_blobs_roundtrip_and_reject_damage() {
        let root = std::env::temp_dir().join(format!("ag-pack-{}", Uuid::new_v4()));
        let ws = root.join("source");
        let blobs = root.join("backup");
        std::fs::create_dir_all(&ws).unwrap();
        let mut paths = Vec::new();
        for i in 0..GROUP {
            let p = ws.join(i.to_string());
            std::fs::write(&p, if i == 0 { vec![] } else { vec![i as u8; 11] }).unwrap();
            paths.push(p);
        }
        // An entire skipped stripe and a partial final stripe must still flush.
        for i in 0..STRIPE {
            paths.push(ws.join(format!("missing-{i}")));
        }
        let tail = ws.join("tail");
        std::fs::write(&tail, "last").unwrap();
        paths.push(tail.clone());
        let env = ws.join(".env.test");
        std::fs::write(&env, "test").unwrap();
        paths.push(env.clone());
        let large = ws.join("large");
        std::fs::write(&large, vec![42; SMALL + 1]).unwrap();
        paths.push(large.clone());
        let captured = capture_tree(&paths, &blobs).unwrap();
        let expected: Vec<_> = (1..GROUP).flat_map(|i| [i as u8; 11]).collect();
        assert_eq!(
            captured[&paths[0]].storage_hash(),
            blake3::hash(&expected).to_hex().as_str()
        );
        assert_eq!(
            captured[&tail].storage_hash(),
            blake3::hash(b"last").to_hex().as_str()
        );
        assert_eq!(captured.len(), GROUP + 3);
        paths.drain(GROUP..GROUP + STRIPE);
        assert_eq!(
            captured[&paths[0]].storage_hash(),
            captured[&paths[255]].storage_hash()
        );
        assert!(captured[&env].pack.is_none() && captured[&large].pack.is_none());
        let mut reader = PackReader::default();
        for path in &paths {
            let meta = &captured[path];
            let json = serde_json::to_value(meta).unwrap();
            assert_eq!(json.get("len").is_some(), meta.pack.is_none());
            assert_eq!(serde_json::from_value::<FileMeta>(json).unwrap(), *meta);
            assert_eq!(
                reader.read(&blobs, meta).unwrap(),
                std::fs::read(path).unwrap()
            );
        }
        let mut wrong = captured[&paths[2]].clone();
        wrong.pack.as_mut().unwrap().offset = 0;
        assert!(reader.read(&blobs, &wrong).is_err());
        let pack = blob_path(&blobs, wrong.storage_hash());
        std::fs::write(&pack, zstd::stream::encode_all(&b"bad"[..], 1).unwrap()).unwrap();
        assert!(
            PackReader::default()
                .read(&blobs, &captured[&paths[1]])
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_file_metadata_is_preserved() {
        let json = serde_json::json!({"blake3":"abc", "len":7, "mtime_ms":5,
                                      "readonly":false, "is_sqlite":false});
        let file: FileMeta = serde_json::from_value(json.clone()).unwrap();
        assert!(file.pack.is_none());
        assert_eq!(serde_json::to_value(file).unwrap(), json);
    }
}
