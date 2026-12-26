use super::*;
use serde::ser::SerializeStruct;

const GROUP: usize = 256;
const SMALL: usize = 4096;

pub(super) fn scan_workers(count: usize) -> usize {
    // Bound memory and outstanding file handles across both full scans. The
    // higher Windows limit overlaps cold NTFS opens on large workspaces.
    let limit = if cfg!(windows) { 16 } else { 8 };
    count.div_ceil(GROUP).clamp(1, limit)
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
    let workers = scan_workers(paths.len());
    let mut large = Vec::new();
    std::thread::scope(|scope| -> Result<()> {
        let mut tasks = Vec::new();
        for i in 0..workers {
            tasks.push(scope.spawn(move || -> Result<_> {
                let mut captured = Vec::new();
                let mut deferred = Vec::new();
                for group in paths.chunks(GROUP).skip(i).step_by(workers) {
                    let mut data = Vec::new();
                    let start = captured.len();
                    for path in group {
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
                        let (mut meta, bytes) = read_ordinary(&mut file, &md)?;
                        if paths.len() >= GROUP && bytes.len() <= SMALL && !is_force_included(path)
                        {
                            meta.pack = Some(PackLocation {
                                hash: String::new(),
                                offset: data.len() as u32,
                            });
                            data.extend_from_slice(&bytes);
                        } else {
                            write_blob_if_missing(dir, &meta.blake3, &bytes)?;
                        }
                        captured.push((path.clone(), meta));
                    }
                    let mut pending = captured[start..]
                        .iter_mut()
                        .filter_map(|(_, m)| m.pack.as_mut())
                        .peekable();
                    if pending.peek().is_some() {
                        let hash = blake3::hash(&data).to_hex().to_string();
                        write_blob_if_missing(dir, &hash, &data)?;
                        for entry in pending {
                            entry.hash.clone_from(&hash);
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
        let env = ws.join(".env.test");
        std::fs::write(&env, "test").unwrap();
        paths.push(env.clone());
        let large = ws.join("large");
        std::fs::write(&large, vec![42; SMALL + 1]).unwrap();
        paths.push(large.clone());
        let captured = capture_tree(&paths, &blobs).unwrap();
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
