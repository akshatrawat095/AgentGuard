use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};

pub const SCOPE_ENV: &str = "AGENTGUARD_HOOK_SCOPE";

#[derive(Default)]
pub struct Policy {
    pub exclusive: bool,
    pub seconds: Option<u64>,
    pub paths: Vec<PathBuf>,
    pub reported_tokens: Option<i64>,
}

impl Policy {
    pub fn with_team(mut self, exclusive: bool) -> Result<Self> {
        self.exclusive |= exclusive;
        if let Some(file) = std::env::var_os("AGENTGUARD_TEAM_POLICY") {
            let file = Path::new(&file);
            if !file.is_absolute() {
                bail!("AGENTGUARD_TEAM_POLICY requires an absolute path");
            }
            self.restrict(
                Self::load(Some(file), None, vec![])
                    .context("cannot load AGENTGUARD_TEAM_POLICY")?,
            )?;
        }
        Ok(self)
    }

    fn restrict(&mut self, team: Self) -> Result<()> {
        self.exclusive |= team.exclusive;
        if let Some(limit) = team.seconds {
            self.seconds = Some(self.seconds.unwrap_or(limit).min(limit));
        }
        if let Some(limit) = team.reported_tokens {
            self.reported_tokens = Some(self.reported_tokens.unwrap_or(limit).min(limit));
        }
        if !team.paths.is_empty() {
            if self.paths.is_empty() {
                self.paths = team.paths;
            } else if self
                .paths
                .iter()
                .any(|p| !team.paths.iter().any(|base| p.starts_with(base)))
            {
                bail!("requested write paths exceed team policy");
            }
        }
        Ok(())
    }

    /// Load a deliberately selected policy. Never discover one from the checkout.
    pub fn load(file: Option<&Path>, seconds: Option<u64>, paths: Vec<PathBuf>) -> Result<Self> {
        let mut policy = Self {
            seconds,
            paths,
            ..Self::default()
        };
        if let Some(file) = file {
            let value: Value = serde_json::from_slice(&std::fs::read(file)?)?;
            let object = value.as_object().context("expected a JSON policy object")?;
            for key in object.keys() {
                if !matches!(
                    key.as_str(),
                    "exclusive"
                        | "max_seconds"
                        | "write_paths"
                        | "max_reported_tokens"
                        | "estimated_cost"
                ) {
                    bail!("unknown policy field {key}");
                }
            }
            if object.is_empty() {
                bail!("empty policy");
            }
            if let Some(flag) = object.get("exclusive") {
                policy.exclusive = flag.as_bool().context("exclusive must be boolean")?;
            }
            if let Some(limit) = object.get("max_seconds") {
                policy.seconds = Some(limit.as_u64().context("max_seconds must be an integer")?);
            }
            if let Some(limit) = object.get("max_reported_tokens") {
                policy.reported_tokens = Some(
                    limit
                        .as_i64()
                        .filter(|n| *n > 0)
                        .context("max_reported_tokens must be a positive integer")?,
                );
            }
            if let Some(cost) = object.get("estimated_cost") {
                let ceiling = cost_ceiling(cost)?;
                policy.reported_tokens =
                    Some(policy.reported_tokens.unwrap_or(ceiling).min(ceiling));
            }
            if let Some(paths) = object.get("write_paths") {
                policy.paths = serde_json::from_value(paths.clone())?;
                if policy.paths.is_empty() {
                    bail!("write_paths must contain at least one workspace path");
                }
            }
        }
        if policy.seconds.is_some_and(|n| !(1..=86400).contains(&n)) {
            bail!("time limit must be between 1 and 86400 seconds");
        }
        Ok(policy)
    }

    pub fn scope(&self, root: &Path) -> Result<Option<String>> {
        if self.paths.is_empty() {
            return Ok(None);
        }
        for path in &self.paths {
            check_relative(root, path)?;
        }
        Ok(Some(json!({"root": root, "paths": self.paths}).to_string()))
    }
}

/// Administrators control access to this directory through filesystem permissions.
/// A stored revision can be passed back as the source to roll out a prior policy.
pub fn manage(file: &Path, root: &Path, destination: Option<&Path>) -> Result<()> {
    use std::fs::{self, File};
    use std::io::Write;
    if !root.is_dir() {
        bail!("expected workspace directory");
    }
    let Some(dir) = destination else {
        Policy::load(Some(file), None, vec![])?.scope(root)?;
        println!("Policy validated");
        return Ok(());
    };
    fs::create_dir_all(dir)?;
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("admin.lock"))?;
    lock.try_lock()
        .context("cannot acquire team policy administration lock")?;
    let active = dir.join("active.json");
    let revisions = dir.join("revisions");
    fs::create_dir_all(&revisions)?;
    let archive = |bytes: &[u8]| -> Result<PathBuf> {
        let revision = revisions.join(format!("{}.json", blake3::hash(bytes)));
        match File::create_new(&revision) {
            Ok(mut out) => {
                out.write_all(bytes)?;
                out.sync_all()?;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::read(&revision)? == bytes => {}
            Err(e) => return Err(e.into()),
        }
        Ok(revision)
    };
    let bytes = fs::read(file)?;
    let staging = dir.join(format!(
        ".pending-{}-{}",
        std::process::id(),
        blake3::hash(&bytes)
    ));
    let mut output = File::create_new(&staging)?;
    let result = (|| -> Result<()> {
        output.write_all(&bytes)?;
        output.sync_all()?;
        drop(output);
        Policy::load(Some(&staging), None, vec![])?.scope(root)?;
        if active.try_exists()? {
            archive(&fs::read(&active)?)?;
        }
        let revision = archive(&bytes)?;
        fs::rename(&staging, &active)?;
        println!("Activated {} from {}", active.display(), revision.display());
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

// Keep the file in place. Removing a locked file can let another process
// create a separate lock on the same path. The OS releases it on exit.
pub fn lease(data: &Path, workspace: &Path, exclusive: bool) -> Result<std::fs::File> {
    let dir = data.join("leases");
    std::fs::create_dir_all(&dir)?;
    let canonical = workspace.canonicalize()?;
    let key = blake3::hash(canonical.as_os_str().as_encoded_bytes());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(key.to_hex().as_str()))?;
    let result = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match result {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            bail!("another AgentGuard session conflicts with exclusive workspace access")
        }
        Err(std::fs::TryLockError::Error(err)) => Err(err.into()),
    }
}

// Use integer microdollars and a user-selected blended rate. Never infer
// prices from hostnames or interpret this as provider billing.
fn cost_ceiling(cost: &Value) -> Result<i64> {
    let rate = cost["usd_micros_per_million_tokens"]
        .as_u64()
        .filter(|n| *n > 0)
        .context("estimated_cost needs a positive usd_micros_per_million_tokens")?;
    let budget = cost["max_usd_micros"]
        .as_u64()
        .filter(|n| *n > 0)
        .context("estimated_cost needs a positive max_usd_micros")?;
    let tokens = u128::from(budget) * 1_000_000 / u128::from(rate);
    if tokens == 0 || cost.as_object().is_none_or(|obj| obj.len() != 2) {
        bail!("invalid estimated_cost policy");
    }
    Ok(i64::try_from(tokens)?)
}

fn check_relative(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_owned();
    if relative.as_os_str().is_empty() {
        bail!("empty write path");
    }
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("use workspace-relative paths without traversal");
        };
        let text = name.to_string_lossy();
        if text.contains(':') || (cfg!(windows) && text.ends_with([' ', '.'])) {
            bail!("invalid write path");
        }
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        bail!("scope cannot cross a reparse point");
                    }
                }
                if meta.is_symlink() {
                    bail!("scope cannot cross a symbolic link");
                }
                #[cfg(unix)]
                if meta.is_file() && std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
                    bail!("scope cannot include a multiply linked file");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// This policy only applies to reported tools. Unrecognized tools do not get
/// an implicit grant because their inputs may contain multiple destinations.
pub fn check(scope: &str, cwd: &Path, tool: &str, input: &Value) -> Result<()> {
    let scope: Value = serde_json::from_str(scope)?;
    let root = Path::new(scope["root"].as_str().context("invalid scope root")?);
    let allowed: Vec<PathBuf> = serde_json::from_value(scope["paths"].clone())?;
    match tool.to_ascii_lowercase().as_str() {
        "read" | "glob" | "grep" | "list_dir" | "read_file" => return Ok(()),
        "write" | "edit" | "multiedit" | "write_file" | "replace" | "write_to_file" => (),
        _ => bail!("scoped mode requires a known single-file edit or read tool"),
    }
    let mut candidates = ["file_path", "path", "TargetFile", "target_file"]
        .iter()
        .filter_map(|key| input.get(*key));
    let name = candidates
        .next()
        .and_then(Value::as_str)
        .context("missing edit destination")?;
    if name.is_empty() || candidates.next().is_some() {
        bail!("ambiguous edit destination");
    }
    let full = cwd.join(name);
    let rel = full
        .strip_prefix(root)
        .context("destination outside workspace")?;
    check_relative(root, rel)?;
    if !allowed.iter().any(|base| rel.starts_with(base)) {
        bail!("destination outside approved write paths");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn managed_revisions_reject_invalid_changes_and_allow_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "ag-managed-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("proposal.json");
        let current = dir.join("active.json");
        let first = br#"{"exclusive":true}"#;
        std::fs::write(&source, first).unwrap();
        manage(&source, &dir, Some(&dir)).unwrap();
        std::fs::write(&source, b"{}").unwrap();
        assert!(manage(&source, &dir, Some(&dir)).is_err());
        assert_eq!(std::fs::read(&current).unwrap(), first);
        std::fs::write(&source, br#"{"max_seconds":120}"#).unwrap();
        manage(&source, &dir, Some(&dir)).unwrap();
        let old = dir
            .join("revisions")
            .join(format!("{}.json", blake3::hash(first)));
        manage(&old, &dir, Some(&dir)).unwrap();
        assert_eq!(std::fs::read(current).unwrap(), first);
    }
    #[test]
    fn team_policy_can_only_tighten_local_limits() {
        let team = || Policy {
            seconds: Some(10),
            reported_tokens: Some(200),
            paths: vec!["src".into()],
            exclusive: true,
        };
        let mut policy = Policy::load(None, Some(60), vec!["src/app".into()]).unwrap();
        policy.reported_tokens = Some(100);
        policy.restrict(team()).unwrap();
        assert!(policy.exclusive);
        assert_eq!(policy.seconds, Some(10));
        assert_eq!(policy.reported_tokens, Some(100));
        policy.paths = vec!["src2".into()];
        assert!(policy.restrict(team()).is_err());
    }

    #[test]
    fn exclusive_run_blocks_shared_and_exclusive_until_drop() {
        let root = std::env::temp_dir().join(format!("ag-lease-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let first = lease(&root, &root, false).unwrap();
        assert!(lease(&root, &root, false).is_ok());
        assert!(lease(&root, &root.join("."), true).is_err());
        drop(first);
        let second = lease(&root, &root, true).unwrap();
        assert!(lease(&root, &root, false).is_err());
        assert!(lease(&root, &root, true).is_err());
        drop(second);
        assert!(lease(&root, &root, false).is_ok());
    }
    use super::*;

    #[test]
    fn explicit_cost_rate_converts_to_an_observed_token_limit() {
        assert_eq!(
            cost_ceiling(&json!({
                "max_usd_micros": 100_000,
                "usd_micros_per_million_tokens": 5_000_000
            }))
            .unwrap(),
            20_000
        );
        assert!(cost_ceiling(&json!({"max_usd_micros": 1})).is_err());
    }

    #[test]
    fn boundaries_apply_to_components_and_reject_unknown_actions() {
        let root = std::env::current_dir().unwrap();
        let scope = Policy::load(None, Some(30), vec!["src".into()])
            .unwrap()
            .scope(&root)
            .unwrap()
            .unwrap();
        let edit = |name: &str| check(&scope, &root, "Edit", &json!({"file_path": name}));
        edit("src/main.rs").unwrap();
        for path in ["src2/other.rs", "src/../other.rs", "../other.rs", ""] {
            assert!(edit(path).is_err());
        }
        assert!(check(&scope, &root, "Bash", &json!({})).is_err());
        assert!(
            check(
                &scope,
                &root,
                "Write",
                &json!({"path":"src/a","file_path":"b"})
            )
            .is_err()
        );
        assert!(Policy::load(None, Some(0), vec![]).is_err());
        assert!(
            Policy::load(None, None, vec![".".into()])
                .unwrap()
                .scope(&root)
                .is_err()
        );
    }
}
