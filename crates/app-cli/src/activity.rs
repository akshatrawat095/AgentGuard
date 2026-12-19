use anyhow::Result;
use core_store::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

/// Summarize observations, never attribute an edit to a specific author.
/// Exclude request bodies, paths, hook arguments and vault contents.
pub fn recent(store: &Store, workspace: &Path) -> Result<Vec<Value>> {
    let mut sessions = Vec::new();
    let mut seen = HashSet::new();
    for cp in store.workspace_history(workspace)? {
        if !seen.insert(cp.session_id.clone()) {
            continue;
        }
        let Some(timeline) = store.get_session_timeline(&cp.session_id)? else {
            continue;
        };
        let mut paths = BTreeSet::new();
        for checkpoint in &timeline.checkpoints {
            for change in &checkpoint.diff.changed_paths {
                if let Some((_, path)) = change.split_once(' ') {
                    paths.insert(path);
                }
            }
        }
        let mut decisions = BTreeMap::new();
        for call in &timeline.http_calls {
            *decisions.entry(&call.decision).or_insert(0usize) += 1;
        }
        let (reported_tokens, metered_turns) = store.reported_usage(&cp.session_id)?;
        sessions.push(json!({
            "reported_tokens": reported_tokens,
            "metered_turns": metered_turns,
            "session": timeline.session,
            "checkpoints": timeline.checkpoints.len(),
            "turns": timeline.turns.len(),
            "requests": timeline.http_calls.len(),
            "decisions": decisions,
            "mcp_frames": timeline.mcp_frames.len(),
            "alerts": timeline.security_events.iter()
                .filter(|event| event.session_id.as_ref() == Some(&cp.session_id)).count(),
            "observed_paths": paths,
        }));
        if sessions.len() == 6 {
            break;
        }
    }
    Ok(sessions)
}
