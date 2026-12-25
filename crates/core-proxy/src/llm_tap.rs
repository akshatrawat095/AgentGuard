use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use core_snapshot::SnapshotEngine;
use core_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TurnEvent {
    TurnStarted {
        turn_id: i64,
        turn_seq: i64,
        provider: String,
    },
    ToolCallDetected {
        turn_id: i64,
        name: String,
        mutating: bool,
        targets: Vec<PathBuf>,
    },
    PreToolSnapshot {
        turn_id: i64,
        checkpoint_id: i64,
        elapsed_ms: u64,
    },
    TurnCompleted {
        turn_id: i64,
        tools: Vec<String>,
    },
}

pub fn provider_from_host(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    if h.contains("ollama") || h.ends_with(":11434") {
        "ollama"
    } else if h.contains("anthropic") {
        "anthropic"
    } else if h.contains("openai") || h.contains("chatgpt") {
        "openai"
    } else if h.contains("googleapis") || h.contains("google") {
        "gemini"
    } else {
        "custom"
    }
}

pub fn is_mutating_tool(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "read" | "read_file" | "grep" | "glob" | "ls" | "list_dir" | "find_by_name" | "view_file"
    ) {
        return false;
    }
    if lower.starts_with("mcp__") {
        return true;
    }
    matches!(
        lower.as_str(),
        "bash"
            | "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "run_shell_command"
            | "shell"
            | "execute"
            | "write_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "apply_patch"
            | "delete_file"
    ) || lower.contains("write")
        || lower.contains("edit")
        || lower.contains("bash")
        || lower.contains("shell")
        || lower.contains("exec")
        || lower.contains("delete")
}

#[derive(Debug, Clone)]
pub struct DetectedTool {
    pub name: String,
    pub mutating: bool,
    pub targets: Vec<PathBuf>,
}

/// Incremental SSE parser for Anthropic, OpenAI Chat/Responses, and Gemini streams.
/// Forwards every non-terminator chunk immediately without buffering, and holds only
/// the final terminator event when a mutating tool was seen so a pre-execution snapshot finishes first.
pub struct SseTurnTap {
    turn_id: i64,
    session_id: String,
    store: Store,
    snapshot: Option<Arc<SnapshotEngine>>,
    event_sink: tokio::sync::broadcast::Sender<TurnEvent>,
    buf: Vec<u8>,
    tools: Vec<DetectedTool>,
    /// Tracks streaming tool_use blocks (block_index -> (name, partial_json))
    active_blocks: HashMap<usize, (String, String)>,
    completed_logged: bool,
    snapshot_taken: bool,
}

impl SseTurnTap {
    pub fn new(
        turn_id: i64,
        turn_seq: i64,
        provider: &str,
        session_id: String,
        store: Store,
        snapshot: Option<Arc<SnapshotEngine>>,
        event_sink: tokio::sync::broadcast::Sender<TurnEvent>,
    ) -> Self {
        let _ = event_sink.send(TurnEvent::TurnStarted {
            turn_id,
            turn_seq,
            provider: provider.to_string(),
        });
        Self {
            turn_id,
            session_id,
            store,
            snapshot,
            event_sink,
            buf: Vec::new(),
            tools: Vec::new(),
            active_blocks: HashMap::new(),
            completed_logged: false,
            snapshot_taken: false,
        }
    }

    /// Processes an incoming SSE byte chunk, returning bytes ready for immediate
    /// downstream flush. If a mutating tool is active and the final terminator event
    /// arrives in this chunk, runs the synchronous workspace checkpoint before returning it.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut ready = Vec::new();

        while let Some(end_idx) = find_sse_event_boundary(&self.buf) {
            let raw_event: Vec<u8> = self.buf.drain(..end_idx).collect();
            let (is_terminator, mutating_now) = self.inspect_sse_event(&raw_event);

            if is_terminator && mutating_now && !self.snapshot_taken {
                self.run_pre_exec_snapshot();
            }
            if is_terminator {
                self.finalize_turn();
            }
            ready.extend_from_slice(&raw_event);
        }

        // Flush partial non-event bytes only if we are sure no terminator is inside
        // (text_delta frames end at `\n\n` boundaries so normal tokens flush per SSE event).
        ready
    }

    /// Processes an incoming NDJSON chunk (e.g. Ollama `/api/chat` streaming),
    /// flushing each newline-delimited frame immediately while holding `"done": true`
    /// only long enough to capture a synchronous pre-tool snapshot.
    pub fn feed_ndjson(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut ready = Vec::new();

        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            let (is_done, mutating_now) = self.inspect_ndjson_line(&line);
            if is_done && mutating_now && !self.snapshot_taken {
                self.run_pre_exec_snapshot();
            }
            if is_done {
                self.finalize_turn();
            }
            ready.extend_from_slice(&line);
        }

        ready
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut tail = Vec::new();
        if !self.buf.is_empty() {
            let rem = std::mem::take(&mut self.buf);
            let mutating_now = if rem.trim_ascii_start().starts_with(b"{") {
                self.inspect_ndjson_line(&rem).1
            } else {
                self.inspect_sse_event(&rem).1
            };
            if mutating_now && !self.snapshot_taken {
                self.run_pre_exec_snapshot();
            }
            tail.extend_from_slice(&rem);
        } else if self.has_mutating_tool() && !self.snapshot_taken {
            self.run_pre_exec_snapshot();
        }
        self.finalize_turn();
        tail
    }

    fn observe_usage(&self, value: &Value) {
        let payload = value.get("response").unwrap_or(value);
        let usage = payload.get("usage").unwrap_or(&Value::Null);
        let total = usage.get("total_tokens").and_then(Value::as_u64)
            .or_else(|| payload.get("usageMetadata")?.get("totalTokenCount")?.as_u64())
            .or_else(|| usage.get("input_tokens")?.as_u64()?.checked_add(usage.get("output_tokens")?.as_u64()?))
            .or_else(|| value.get("prompt_eval_count")?.as_u64()?.checked_add(value.get("eval_count")?.as_u64()?));
        if let Some(count) = total.and_then(|v| i64::try_from(v).ok()) {
            if let Err(err) = self.store.record_token_total(self.turn_id, count) {
                tracing::warn!("could not record reported token count: {err}");
            }
        }
    }

    fn inspect_ndjson_line(&mut self, line: &[u8]) -> (bool, bool) {
        let Ok(val) = serde_json::from_slice::<Value>(line) else {
            return (false, self.has_mutating_tool());
        };
        self.observe_usage(&val);
        if let Some(tcs) = val
            .get("message")
            .and_then(|m| m.get("tool_calls"))
            .and_then(|v| v.as_array())
        {
            for tc in tcs {
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                        let args = parse_tool_arguments(func.get("arguments"));
                        self.record_tool(name, args.as_ref());
                    }
                }
            }
        }
        let is_done = val.get("done").and_then(|v| v.as_bool()) == Some(true);
        (is_done, self.has_mutating_tool())
    }

    fn has_mutating_tool(&self) -> bool {
        self.tools.iter().any(|t| t.mutating)
    }

    pub fn is_completed(&self) -> bool {
        self.completed_logged
    }

    fn inspect_sse_event(&mut self, raw_event: &[u8]) -> (bool, bool) {
        let text = String::from_utf8_lossy(raw_event);
        let mut event_name = String::new();
        let mut data_lines = Vec::new();

        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = ev.trim().to_string();
            } else if let Some(d) = line.strip_prefix("data:") {
                data_lines.push(d.trim_start());
            }
        }
        let data = data_lines.join("\n");
        if data.trim().is_empty() {
            return (false, self.has_mutating_tool());
        }
        if data.trim() == "[DONE]" {
            return (true, self.has_mutating_tool());
        }

        let mut is_terminator = matches!(
            event_name.as_str(),
            "message_stop" | "response.completed"
        );

        if let Ok(val) = serde_json::from_str::<Value>(&data) {
            self.observe_usage(&val);
            let ev_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if matches!(ev_type, "message_stop" | "response.completed") {
                is_terminator = true;
            }

            // Anthropic: content_block_start / input_json_delta / content_block_stop
            if ev_type == "content_block_start" {
                let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(cb) = val.get("content_block") {
                    if cb.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                        if let Some(name) = cb.get("name").and_then(|v| v.as_str()) {
                            self.active_blocks
                                .insert(idx, (name.to_string(), String::new()));
                            self.record_tool(name, None);
                        }
                    }
                }
            } else if ev_type == "content_block_delta" {
                let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some(delta) = val.get("delta") {
                    if delta.get("type").and_then(|v| v.as_str()) == Some("input_json_delta") {
                        if let Some(part) = delta.get("partial_json").and_then(|v| v.as_str()) {
                            if let Some((_, buf)) = self.active_blocks.get_mut(&idx) {
                                buf.push_str(part);
                            }
                        }
                    }
                }
            } else if ev_type == "content_block_stop" {
                let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if let Some((name, args_json)) = self.active_blocks.remove(&idx) {
                    if let Ok(args_val) = serde_json::from_str::<Value>(&args_json) {
                        self.attach_targets(&name, &args_val);
                    }
                }
            }

            // OpenAI Responses / Codex CLI: function_call, local_shell_call, shell_call, custom_tool_call
            if ev_type == "response.output_item.added" || ev_type == "response.output_item.done" {
                if let Some(item) = val.get("item") {
                    let item_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if item_type == "function_call" {
                        if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                            let args_val = item
                                .get("arguments")
                                .and_then(|a| a.as_str())
                                .and_then(|s| serde_json::from_str::<Value>(s).ok());
                            self.record_tool(name, args_val.as_ref());
                        }
                    } else if matches!(
                        item_type,
                        "local_shell_call" | "shell_call" | "custom_tool_call"
                    ) {
                        let name = item
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(match item_type {
                                "custom_tool_call" => "apply_patch",
                                _ => "shell",
                            });
                        let args_val = item.get("action").cloned().or_else(|| {
                            item.get("input")
                                .and_then(|v| v.as_str())
                                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        });
                        self.record_tool(name, args_val.as_ref());
                    }
                }
            }

            // OpenAI Chat Completions streaming deltas
            if let Some(choices) = val.get("choices").and_then(|v| v.as_array()) {
                for ch in choices {
                    if let Some(tcs) = ch
                        .get("delta")
                        .and_then(|d| d.get("tool_calls"))
                        .and_then(|v| v.as_array())
                    {
                        for tc in tcs {
                            let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                            if let Some(func) = tc.get("function") {
                                if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                                    self.active_blocks
                                        .entry(idx)
                                        .or_insert_with(|| (name.to_string(), String::new()));
                                    self.record_tool(name, None);
                                }
                                if let Some(part) = func.get("arguments").and_then(|v| v.as_str()) {
                                    if let Some((_, buf)) = self.active_blocks.get_mut(&idx) {
                                        buf.push_str(part);
                                    }
                                }
                            }
                        }
                    }
                    if ch.get("finish_reason").and_then(|v| v.as_str()) == Some("tool_calls") {
                        let flushed: Vec<_> = self.active_blocks.drain().collect();
                        for (_, (name, args_json)) in flushed {
                            if let Ok(args_val) = serde_json::from_str::<Value>(&args_json) {
                                self.attach_targets(&name, &args_val);
                            }
                        }
                    }
                }
            }

            // Gemini streaming & non-streaming functionCall parts
            if let Some(cands) = val.get("candidates").and_then(|v| v.as_array()) {
                for cand in cands {
                    if let Some(parts) = cand
                        .get("content")
                        .and_then(|c| c.get("parts"))
                        .and_then(|p| p.as_array())
                    {
                        for part in parts {
                            if let Some(fc) = part.get("functionCall") {
                                if let Some(name) = fc.get("name").and_then(|v| v.as_str()) {
                                    self.record_tool(name, fc.get("args"));
                                }
                            }
                        }
                    }
                    if cand.get("finishReason").and_then(|v| v.as_str()).is_some() {
                        is_terminator = true;
                    }
                }
            }
        }

        (is_terminator, self.has_mutating_tool())
    }

    fn record_tool(&mut self, name: &str, args: Option<&Value>) {
        let mutating = is_mutating_tool(name);
        let targets = args.map(extract_target_paths).unwrap_or_default();
        if !self.tools.iter().any(|t| t.name == name && t.targets == targets) {
            self.tools.push(DetectedTool {
                name: name.to_string(),
                mutating,
                targets: targets.clone(),
            });
            let _ = self.event_sink.send(TurnEvent::ToolCallDetected {
                turn_id: self.turn_id,
                name: name.to_string(),
                mutating,
                targets,
            });
        }
    }

    fn attach_targets(&mut self, name: &str, args: &Value) {
        let targets = extract_target_paths(args);
        if targets.is_empty() {
            return;
        }
        if let Some(existing) = self.tools.iter_mut().rev().find(|t| t.name == name) {
            for p in targets {
                if !existing.targets.contains(&p) {
                    existing.targets.push(p);
                }
            }
        }
    }

    fn run_pre_exec_snapshot(&mut self) {
        self.snapshot_taken = true;
        let Some(snap) = &self.snapshot else {
            return;
        };
        let mut targets = Vec::new();
        for t in &self.tools {
            if t.mutating {
                targets.extend(t.targets.clone());
            }
        }
        if let Ok(outcome) = snap.checkpoint(Some(self.turn_id), "pre_tool_exec", &targets) {
            let _ = self.event_sink.send(TurnEvent::PreToolSnapshot {
                turn_id: self.turn_id,
                checkpoint_id: outcome.checkpoint_id,
                elapsed_ms: outcome.elapsed_ms,
            });
        }
    }

    fn finalize_turn(&mut self) {
        if self.completed_logged {
            return;
        }
        self.completed_logged = true;
        let names: Vec<String> = self.tools.iter().map(|t| t.name.clone()).collect();
        let _ = self.store.complete_turn(self.turn_id, &names);
        let _ = self.event_sink.send(TurnEvent::TurnCompleted {
            turn_id: self.turn_id,
            tools: names,
        });
        let _ = &self.session_id;
    }
}

/// Returns true only when a non-streaming JSON body resembles an LLM completion
/// rather than config, rate-limit, plugin-list, or telemetry responses.
pub fn looks_like_llm_completion_json(body: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    val.get("content").and_then(|v| v.as_array()).is_some()
        || val.get("choices").and_then(|v| v.as_array()).is_some()
        || val.get("output").and_then(|v| v.as_array()).is_some()
        || val.get("candidates").and_then(|v| v.as_array()).is_some()
        // Native Ollama generate and plain chat completions have no tool calls.
        || (val.get("done").and_then(Value::as_bool) == Some(true)
            && val.get("model").is_some_and(Value::is_string)
            && (val.get("response").is_some_and(Value::is_string)
                || val.pointer("/message/role").and_then(Value::as_str) == Some("assistant")))
        || val
            .get("message")
            .and_then(|m| m.get("tool_calls"))
            .and_then(|v| v.as_array())
            .is_some()
}

/// Inspects a non-streaming JSON LLM completion (or single WS response frame),
/// emitting turn events and running a pre-execution snapshot before release if mutating.
pub fn tap_json_turn_payload(
    turn_id: i64,
    turn_seq: i64,
    provider: &str,
    session_id: &str,
    store: &Store,
    snapshot: Option<&Arc<SnapshotEngine>>,
    event_sink: &tokio::sync::broadcast::Sender<TurnEvent>,
    body: &[u8],
) {
    let mut tap = SseTurnTap::new(
        turn_id,
        turn_seq,
        provider,
        session_id.to_string(),
        store.clone(),
        snapshot.cloned(),
        event_sink.clone(),
    );

    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        tap.observe_usage(&val);
        // Anthropic non-streaming response
        if let Some(blocks) = val.get("content").and_then(|v| v.as_array()) {
            for b in blocks {
                if b.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                    if let Some(name) = b.get("name").and_then(|v| v.as_str()) {
                        tap.record_tool(name, b.get("input"));
                    }
                }
            }
        }
        // OpenAI Chat non-streaming response
        if let Some(choices) = val.get("choices").and_then(|v| v.as_array()) {
            for ch in choices {
                if let Some(tcs) = ch
                    .get("message")
                    .and_then(|m| m.get("tool_calls"))
                    .and_then(|v| v.as_array())
                {
                    for tc in tcs {
                        if let Some(func) = tc.get("function") {
                            if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                                let args = parse_tool_arguments(func.get("arguments"));
                                tap.record_tool(name, args.as_ref());
                            }
                        }
                    }
                }
            }
        }
        // Ollama native `/api/chat` non-streaming response
        if let Some(tcs) = val
            .get("message")
            .and_then(|m| m.get("tool_calls"))
            .and_then(|v| v.as_array())
        {
            for tc in tcs {
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                        let args = parse_tool_arguments(func.get("arguments"));
                        tap.record_tool(name, args.as_ref());
                    }
                }
            }
        }
        // OpenAI Responses non-streaming response
        if let Some(outputs) = val.get("output").and_then(|v| v.as_array()) {
            for item in outputs {
                if item.get("type").and_then(|v| v.as_str()) == Some("function_call") {
                    if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                        let args = item
                            .get("arguments")
                            .and_then(|a| a.as_str())
                            .and_then(|s| serde_json::from_str::<Value>(s).ok());
                        tap.record_tool(name, args.as_ref());
                    }
                }
            }
        }
        // Gemini generateContent response
        if let Some(cands) = val.get("candidates").and_then(|v| v.as_array()) {
            for cand in cands {
                if let Some(parts) = cand
                    .get("content")
                    .and_then(|c| c.get("parts"))
                    .and_then(|p| p.as_array())
                {
                    for p in parts {
                        if let Some(fc) = p.get("functionCall") {
                            if let Some(name) = fc.get("name").and_then(|v| v.as_str()) {
                                tap.record_tool(name, fc.get("args"));
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = tap.finish();
}

fn parse_tool_arguments(raw: Option<&Value>) -> Option<Value> {
    let val = raw?;
    match val {
        Value::String(s) => serde_json::from_str::<Value>(s).ok(),
        other => Some(other.clone()),
    }
}

fn find_sse_event_boundary(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some(pos + 2);
    }
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    None
}

fn extract_target_paths(args: &Value) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for key in ["file_path", "path", "TargetFile", "filename"] {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                paths.push(PathBuf::from(s));
            }
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_tap_streams_text_immediately_and_holds_terminator_on_bash() {
        let dir = std::env::temp_dir().join(format!("ag-tap-{}", core_store::now_ms()));
        let ws = dir.join("repo");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/app.rs"), "fn main() {}\n").unwrap();

        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let sid = store.start_session("claude", &ws).unwrap();
        let tid = store.start_turn(&sid, 1, "anthropic").unwrap();
        let snap = Arc::new(SnapshotEngine::open(ws.clone(), sid.clone(), store.clone()).unwrap());
        let (tx, mut rx) = tokio::sync::broadcast::channel(32);

        let mut tap = SseTurnTap::new(tid, 1, "anthropic", sid, store.clone(), Some(snap), tx);

        let text_chunk = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n";
        let out1 = tap.feed(text_chunk);
        assert_eq!(out1, text_chunk);

        let tool_chunk = b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"Bash\"}}\n\n";
        let out2 = tap.feed(tool_chunk);
        assert_eq!(out2, tool_chunk);

        let stop_chunk = b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let out3 = tap.feed(stop_chunk);
        assert_eq!(out3, stop_chunk);

        // Verify checkpoint was recorded for the turn before terminator release.
        let cp = store.get_checkpoint_for_turn(tid).unwrap();
        assert_eq!(cp.label, "pre_tool_exec");

        let mut saw_snap = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, TurnEvent::PreToolSnapshot { .. }) {
                saw_snap = true;
            }
        }
        assert!(saw_snap);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_ollama_json_records_plain_completions() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let sid = store.start_session("test", std::path::Path::new(".")).unwrap();
        let (tx, _) = tokio::sync::broadcast::channel(8);
        let body = br#"{"model":"local","response":"21","done":true,"prompt_eval_count":8,"eval_count":2}"#;
        assert!(looks_like_llm_completion_json(body));
        let id = store.start_turn(&sid, 1, "ollama").unwrap();
        tap_json_turn_payload(id, 1, "ollama", &sid, &store, None, &tx, body);
        assert_eq!(store.reported_usage(&sid).unwrap(), (Some(10), 1));
        assert!(looks_like_llm_completion_json(
            br#"{"model":"local","message":{"role":"assistant","content":"hi"},"done":true}"#
        ));
        assert!(!looks_like_llm_completion_json(br#"{"model":"local","done":true}"#));
    }

    #[test]
    fn usage_is_optional_and_deduplicated_across_stream_frames() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let sid = store.start_session("test", std::path::Path::new(".")).unwrap();
        let first = store.start_turn(&sid, 1, "openai").unwrap();
        let (tx, _) = tokio::sync::broadcast::channel(8);
        let mut tap = SseTurnTap::new(first, 1, "openai", sid.clone(), store.clone(), None, tx.clone());
        assert_eq!(store.reported_usage(&sid).unwrap(), (None, 0));
        let frame = b"data: {\"response\":{\"usage\":{\"total_tokens\":42}}}\n\n";
        tap.feed(frame);
        tap.feed(frame);
        tap.feed(b"data: {\"usage\":{\"total_tokens\":1}}\n\n");
        assert_eq!(store.reported_usage(&sid).unwrap(), (Some(42), 1));
        let next = store.start_turn(&sid, 2, "ollama").unwrap();
        let mut tap = SseTurnTap::new(next, 2, "ollama", sid.clone(), store.clone(), None, tx);
        tap.feed_ndjson(b"{\"prompt_eval_count\":3,\"eval_count\":5,\"done\":true}\n");
        assert_eq!(store.reported_usage(&sid).unwrap(), (Some(50), 2));
    }

    #[test]
    fn codex_chatgpt_responses_tools_trigger_mutating_snapshot() {
        assert_eq!(provider_from_host("chatgpt.com"), "openai");

        let dir = std::env::temp_dir().join(format!("ag-codex-tap-{}", core_store::now_ms()));
        let ws = dir.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("index.ts"), "export const x = 1;\n").unwrap();

        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let sid = store.start_session("codex", &ws).unwrap();
        let tid = store.start_turn(&sid, 1, "openai").unwrap();
        let snap = Arc::new(SnapshotEngine::open(ws, sid.clone(), store.clone()).unwrap());
        let (tx, _rx) = tokio::sync::broadcast::channel(16);

        let mut tap = SseTurnTap::new(tid, 1, "openai", sid, store.clone(), Some(snap), tx);
        let ev1 = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"custom_tool_call\",\"name\":\"apply_patch\"}}\n\n";
        assert_eq!(tap.feed(ev1), ev1);
        let ev2 = b"event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n";
        assert_eq!(tap.feed(ev2), ev2);

        let cp = store.get_checkpoint_for_turn(tid).unwrap();
        assert_eq!(cp.label, "pre_tool_exec");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_completion_json_does_not_open_fake_turn() {
        assert!(!looks_like_llm_completion_json(br#"{"status":"ok"}"#));
        assert!(!looks_like_llm_completion_json(br#"{"plugins":[]}"#));
        assert!(looks_like_llm_completion_json(br#"{"choices":[{"message":{"role":"assistant"}}]}"#));
        assert!(looks_like_llm_completion_json(br#"{"output":[{"type":"message"}]}"#));
        assert!(looks_like_llm_completion_json(br#"{"content":[{"type":"text","text":"hi"}]}"#));
    }
}
