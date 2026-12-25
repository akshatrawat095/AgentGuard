#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::time::Duration;

use core_ipc::{
    IpcApprovalAction, IpcRequest, IpcResponse, IpcStreamEvent, PendingPromptView,
    default_ipc_endpoint, send_ipc_request, subscribe_events_stream,
};
use core_snapshot::{rollback_to_checkpoint, rollback_to_turn};
use core_store::{RuleAction, SecurityEventRecord, SessionRecord, SessionTimeline, Store};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, PhysicalPosition, PhysicalSize, State};

#[derive(Clone)]
struct UiState {
    mode: String,
    session_id: Option<String>,
    endpoint: String,
    ui_auth_token: String,
    store: Store,
}

#[derive(Serialize)]
struct BootConfig {
    mode: String,
    session_id: Option<String>,
    can_approve: bool,
}

#[derive(Serialize)]
struct StatusPayload {
    active_sessions: usize,
    sessions: Vec<SessionRecord>,
    pending: Vec<PendingPromptView>,
    security_events: Vec<SecurityEventRecord>,
}

#[derive(Serialize)]
struct RollbackPayload {
    pre_rollback_checkpoint_id: i64,
    restored_files: usize,
    deleted_files: usize,
    preserved_databases: usize,
    elapsed_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum JsApprovalAction {
    AllowOnce,
    AllowReadOnlyForHost,
    AllowAllForHost,
    BlockAndMock403,
    KillAndRewind,
}

#[tauri::command]
fn window_start_dragging(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        w.start_dragging().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn window_minimize(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        w.minimize().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn window_toggle_maximize(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        if w.is_maximized().unwrap_or(false) {
            w.unmaximize().map_err(|e| e.to_string())?;
        } else {
            w.maximize().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[tauri::command]
fn window_close(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window("main") {
        w.close().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn get_boot_config(state: State<'_, UiState>) -> BootConfig {
    BootConfig {
        mode: state.mode.clone(),
        session_id: state.session_id.clone(),
        can_approve: !state.ui_auth_token.is_empty(),
    }
}

#[tauri::command]
async fn fetch_status(app: tauri::AppHandle, state: State<'_, UiState>) -> Result<StatusPayload, String> {
    let payload = match send_ipc_request(&state.endpoint, &IpcRequest::Status).await {
        Ok(IpcResponse::Status {
            active_sessions,
            sessions,
            pending,
            security_events,
        }) => StatusPayload {
            active_sessions,
            sessions,
            pending,
            security_events,
        },
        _ => StatusPayload {
            active_sessions: 0,
            sessions: state.store.list_sessions(25).unwrap_or_default(),
            pending: Vec::new(),
            security_events: state.store.list_security_events(25).unwrap_or_default(),
        },
    };
    if state.mode == "toast" {
        if let Some(win) = app.get_webview_window("main") {
            if payload.pending.is_empty() {
                let _ = win.hide();
            } else {
                let _ = win.show();
            }
        }
    }
    Ok(payload)
}

#[tauri::command]
async fn fetch_timeline(
    state: State<'_, UiState>,
    session_id: String,
) -> Result<Option<SessionTimeline>, String> {
    match send_ipc_request(
        &state.endpoint,
        &IpcRequest::GetTimeline {
            session_id: session_id.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Timeline { timeline }) => Ok(timeline),
        _ => state
            .store
            .get_session_timeline(&session_id)
            .map_err(|e| e.to_string()),
    }
}

#[tauri::command]
async fn resolve_approval(
    _app: tauri::AppHandle,
    state: State<'_, UiState>,
    id: String,
    action: JsApprovalAction,
) -> Result<(), String> {
    if state.ui_auth_token.is_empty() {
        return Err("Respond in the approval window or terminal opened by this run.".into());
    }
    let mapped = match action {
        JsApprovalAction::AllowOnce => IpcApprovalAction::AllowOnce,
        JsApprovalAction::AllowReadOnlyForHost => IpcApprovalAction::AllowReadOnlyForHost,
        JsApprovalAction::AllowAllForHost => IpcApprovalAction::AllowAllForHost,
        JsApprovalAction::BlockAndMock403 => IpcApprovalAction::BlockAndMock403,
        JsApprovalAction::KillAndRewind => IpcApprovalAction::KillAndRewind,
    };
    let resp = send_ipc_request(
        &state.endpoint,
        &IpcRequest::ResolveApproval {
            ui_auth_token: state.ui_auth_token.clone(),
            id,
            action: mapped,
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    match resp {
        IpcResponse::Ok { .. } => Ok(()),
        IpcResponse::Error { message, .. } => Err(message),
        _ => Err("Unexpected approval response".into()),
    }
}

#[tauri::command]
async fn add_host_rule(
    state: State<'_, UiState>,
    host: String,
    method: String,
    action: String,
) -> Result<(), String> {
    let rule = match action.as_str() {
        "allow" => RuleAction::Allow,
        "allow_read_only" => RuleAction::AllowReadOnly,
        _ => RuleAction::Block,
    };
    if !state.ui_auth_token.is_empty() {
        if let Ok(IpcResponse::Ok { .. }) = send_ipc_request(
            &state.endpoint,
            &IpcRequest::AddRule {
                ui_auth_token: state.ui_auth_token.clone(),
                host: host.clone(),
                method: method.clone(),
                action: rule.clone(),
            },
        )
        .await
        {
            return Ok(());
        }
    }
    state
        .store
        .set_host_rule(&host, &method, rule)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn trigger_rollback(
    state: State<'_, UiState>,
    checkpoint_id: Option<i64>,
    turn_id: Option<i64>,
    workspace: String,
) -> Result<RollbackPayload, String> {
    let ws = PathBuf::from(&workspace);
    if !state.ui_auth_token.is_empty() {
        if let Ok(IpcResponse::RollbackDone {
            pre_rollback_checkpoint_id,
            restored_files,
            deleted_files,
            preserved_databases,
            elapsed_ms,
        }) = send_ipc_request(
            &state.endpoint,
            &IpcRequest::Rollback {
                ui_auth_token: state.ui_auth_token.clone(),
                checkpoint_id,
                turn_id,
                workspace: ws.clone(),
            },
        )
        .await
        {
            return Ok(RollbackPayload {
                pre_rollback_checkpoint_id,
                restored_files,
                deleted_files,
                preserved_databases,
                elapsed_ms,
            });
        }
    }

    let report = if let Some(cp) = checkpoint_id {
        rollback_to_checkpoint(&state.store, &ws, cp)
    } else if let Some(tid) = turn_id {
        rollback_to_turn(&state.store, &ws, tid)
    } else {
        return Err("checkpoint_id or turn_id required".into());
    }
    .map_err(|e| e.to_string())?;

    Ok(RollbackPayload {
        pre_rollback_checkpoint_id: report.pre_rollback_checkpoint_id,
        restored_files: report.restored_files,
        deleted_files: report.deleted_files,
        preserved_databases: report.preserved_databases,
        elapsed_ms: report.elapsed_ms,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedArgs {
    mode: String,
    endpoint: String,
    session_id: Option<String>,
}

fn parse_launch_args<I: IntoIterator<Item = String>>(args: I) -> ParsedArgs {
    let mut mode = "mission-control".to_string();
    let mut endpoint = default_ipc_endpoint();
    let mut session_id = None;

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        if let Some(m) = arg.strip_prefix("--mode=") {
            mode = m.to_string();
        } else if arg == "--mode" {
            if let Some(m) = iter.next() {
                mode = m;
            }
        } else if let Some(ep) = arg.strip_prefix("--endpoint=") {
            endpoint = ep.to_string();
        } else if arg == "--endpoint" {
            if let Some(ep) = iter.next() {
                endpoint = ep;
            }
        } else if let Some(sid) = arg.strip_prefix("--session=") {
            session_id = Some(sid.to_string());
        } else if arg == "--session" {
            session_id = iter.next();
        }
    }

    ParsedArgs {
        mode,
        endpoint,
        session_id,
    }
}

fn read_stdin_auth_token() -> String {
    if std::io::stdin().is_terminal() {
        return String::new();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let mut lock = std::io::stdin().lock();
        let _ = lock.read_line(&mut line);
        let _ = tx.send(line.trim().to_string());
    });
    rx.recv_timeout(Duration::from_millis(1500)).unwrap_or_default()
}

fn main() {
    let parsed = parse_launch_args(std::env::args());
    let ui_auth_token = read_stdin_auth_token();
    let store = Store::open_default().expect("open Flight Recorder store");

    let state = UiState {
        mode: parsed.mode.clone(),
        session_id: parsed.session_id.clone(),
        endpoint: parsed.endpoint.clone(),
        ui_auth_token: ui_auth_token.clone(),
        store,
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            window_start_dragging,
            window_minimize,
            window_toggle_maximize,
            window_close,
            get_boot_config,
            fetch_status,
            fetch_timeline,
            resolve_approval,
            add_host_rule,
            trigger_rollback
        ])
        .setup(move |app| {
            let Some(win) = app.get_webview_window("main") else {
                return Ok(());
            };

            if parsed.mode == "toast" {
                let _ = win.set_decorations(false);
                let _ = win.set_always_on_top(true);
                let _ = win.set_resizable(false);
                let mon = win.primary_monitor().ok().flatten();
                let scale = mon.as_ref().map(|m| m.scale_factor()).unwrap_or(1.0);
                let width_px = (460.0 * scale).round() as i32;
                let height_px = (212.0 * scale).round() as i32;
                let margin_px = (18.0 * scale).round() as i32;
                let _ = win.set_size(PhysicalSize::new(width_px as u32, height_px as u32));
                if let Some(mon) = mon {
                    let area = mon.work_area();
                    let x = area.position.x + area.size.width as i32 - width_px - margin_px;
                    let y = area.position.y + area.size.height as i32 - height_px - margin_px;
                    let _ = win.set_position(PhysicalPosition::new(x, y));
                }
                let _ = win.hide();
            } else {
                let _ = win.set_decorations(false);
                let _ = win.set_always_on_top(false);
                let mon = win.primary_monitor().ok().flatten();
                let scale = mon.as_ref().map(|m| m.scale_factor()).unwrap_or(1.0);
                let (max_w, max_h) = mon
                    .as_ref()
                    .map(|m| {
                        let a = m.work_area();
                        (a.size.width as i32 - 32, a.size.height as i32 - 32)
                    })
                    .unwrap_or((1240, 820));
                let w_px = ((1160.0 * scale).round() as i32).min(max_w.max(640)) as u32;
                let h_px = ((760.0 * scale).round() as i32).min(max_h.max(480)) as u32;
                let min_w = (820.0 * scale).round() as u32;
                let min_h = (520.0 * scale).round() as u32;
                let _ = win.set_min_size(Some(PhysicalSize::new(min_w.min(w_px), min_h.min(h_px))));
                let _ = win.set_size(PhysicalSize::new(w_px, h_px));
                let _ = win.center();
                let _ = win.show();
            }

            if !ui_auth_token.is_empty() {
                let handle = app.handle().clone();
                let ep = parsed.endpoint.clone();
                let tok = ui_auth_token.clone();
                let is_toast = parsed.mode == "toast";

                tauri::async_runtime::spawn(async move {
                    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();
                    let sub_ep = ep.clone();
                    let sub_tok = tok.clone();
                    tokio::spawn(async move {
                        let _ = subscribe_events_stream(&sub_ep, &sub_tok, ev_tx).await;
                    });

                    while let Some(ev) = ev_rx.recv().await {
                        let is_required = matches!(ev, IpcStreamEvent::ApprovalRequired(_));
                        let is_resolved = matches!(ev, IpcStreamEvent::ApprovalResolved { .. });
                        let _ = handle.emit("ag-stream-event", &ev);
                        if is_toast {
                            if is_required {
                                if let Some(w) = handle.get_webview_window("main") {
                                    let _ = w.show();
                                }
                            } else if is_resolved {
                                let no_pending = match send_ipc_request(&ep, &IpcRequest::Status).await {
                                    Ok(IpcResponse::Status { pending, .. }) => pending.is_empty(),
                                    _ => true,
                                };
                                if no_pending {
                                    if let Some(w) = handle.get_webview_window("main") {
                                        let _ = w.hide();
                                    }
                                }
                            }
                        }
                    }
                });
            }

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error running AgentGuard UI");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toast_and_mission_control_args() {
        let parsed = parse_launch_args([
            "agentguard-ui".into(),
            "--mode=toast".into(),
            "--endpoint".into(),
            r"\\.\pipe\test".into(),
            "--session=abc".into(),
        ]);
        assert_eq!(parsed.mode, "toast");
        assert_eq!(parsed.endpoint, r"\\.\pipe\test");
        assert_eq!(parsed.session_id.as_deref(), Some("abc"));
    }
}
