use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use core_ipc::{
    IpcRequest, IpcResponse, IpcServer, IpcServerState, NoopApprovals, default_ipc_endpoint,
    send_ipc_request,
};
use core_proxy::CaAuthority;
use core_store::Store;
use core_supervisor::{SupervisorTracker, spawn_ui_process};
use tao::event::Event;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

use crate::find_ui_binary;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BeaconState {
    Idle,
    Active,
    Paused,
}

#[derive(Debug, Clone)]
enum TrayUserEvent {
    UpdateBeacon {
        state: BeaconState,
        tooltip: String,
    },
}

pub fn run_tray_loop() -> Result<()> {
    let endpoint = default_ipc_endpoint();
    let rt = tokio::runtime::Runtime::new()?;

    // Own the local IPC daemon if one isn't running already so tray status and UI launch work standalone.
    let daemon_token = rt.block_on(async {
        if send_ipc_request(&endpoint, &IpcRequest::Ping).await.is_ok() {
            None
        } else {
            let store = Store::open_default().ok()?;
            let tracker = SupervisorTracker::new();
            let state = IpcServerState::new(store, tracker, Arc::new(NoopApprovals));
            let tok = state.ui_auth_token.clone();
            let srv = IpcServer::start(state, Some(endpoint.clone())).await.ok()?;
            std::mem::forget(srv);
            Some(tok)
        }
    });

    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<TrayUserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
        event_loop.set_dock_visibility(false);
    }
    let proxy = event_loop.create_proxy();

    let open_item = MenuItem::new("Open Mission Control", true, None);
    let trust_item = MenuItem::new("Trust Local Root CA", true, None);
    let quit_item = MenuItem::new("Quit AgentGuard", true, None);
    let menu = Menu::new();
    menu.append(&open_item)?;
    menu.append(&trust_item)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&quit_item)?;

    let icon_idle = build_split_monogram_icon([191, 169, 148, 255]);
    let icon_active = build_split_monogram_icon([46, 141, 150, 255]);
    let icon_paused = build_split_monogram_icon([176, 37, 49, 255]);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("AgentGuard — Standing By")
        .with_icon(icon_idle.clone())
        .build()?;

    let ep_bg = endpoint.clone();
    std::thread::spawn(move || {
        let mut last_state = BeaconState::Idle;
        let mut last_tip = String::new();
        loop {
            std::thread::sleep(Duration::from_millis(600));
            let next = rt.block_on(async {
                match send_ipc_request(&ep_bg, &IpcRequest::Status).await {
                    Ok(IpcResponse::Status {
                        active_sessions,
                        pending,
                        ..
                    }) => {
                        if !pending.is_empty() {
                            (
                                BeaconState::Paused,
                                format!("AgentGuard — {} action paused", pending.len()),
                            )
                        } else if active_sessions > 0 {
                            (
                                BeaconState::Active,
                                format!("AgentGuard — {active_sessions} active"),
                            )
                        } else {
                            (BeaconState::Idle, "AgentGuard — Standing By".to_string())
                        }
                    }
                    _ => (BeaconState::Idle, "AgentGuard — Standing By".to_string()),
                }
            });

            if next.0 != last_state || next.1 != last_tip {
                last_state = next.0;
                last_tip = next.1.clone();
                let _ = proxy.send_event(TrayUserEvent::UpdateBeacon {
                    state: next.0,
                    tooltip: next.1,
                });
            }
        }
    });

    let open_id = open_item.id().clone();
    let trust_id = trust_item.id().clone();
    let quit_id = quit_item.id().clone();
    let mut cur_state = BeaconState::Idle;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        if let Ok(menu_ev) = MenuEvent::receiver().try_recv() {
            if menu_ev.id == open_id {
                launch_mission_control(&endpoint, daemon_token.as_deref());
            } else if menu_ev.id == trust_id {
                if let Ok(ca) = CaAuthority::load_or_create() {
                    let _ = ca.install_in_os_trust_store();
                }
            } else if menu_ev.id == quit_id {
                *control_flow = ControlFlow::Exit;
            }
        }

        if let Ok(TrayIconEvent::DoubleClick { .. }) = TrayIconEvent::receiver().try_recv() {
            launch_mission_control(&endpoint, daemon_token.as_deref());
        }

        if let Event::UserEvent(TrayUserEvent::UpdateBeacon { state, tooltip }) = event {
            if state != cur_state {
                cur_state = state;
                let ico = match state {
                    BeaconState::Idle => icon_idle.clone(),
                    BeaconState::Active => icon_active.clone(),
                    BeaconState::Paused => icon_paused.clone(),
                };
                let _ = tray.set_icon(Some(ico));
            }
            let _ = tray.set_tooltip(Some(tooltip));
        }
    });
}

fn launch_mission_control(endpoint: &str, token: Option<&str>) {
    let Some(ui_bin) = find_ui_binary() else {
        eprintln!("[agentguard] agentguard-ui binary not found beside agentguard");
        return;
    };
    let args = vec![
        "--mode=mission-control".to_string(),
        "--endpoint".to_string(),
        endpoint.to_string(),
    ];
    let _ = spawn_ui_process(&ui_bin, &args, token.unwrap_or(""));
}

fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let denom = if (yj - yi).abs() < 1e-6 { 1e-6 } else { yj - yi };
        if ((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / denom + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Renders the Split Monogram mark at 32x32 RGBA with the top-right lock indicator
/// reflecting idle, active (Coastal Teal), or paused (Classic Crimson) tray state.
fn build_split_monogram_icon(lock_rgba: [u8; 4]) -> Icon {
    let size = 32usize;
    let cocoa = [56, 38, 30, 255];
    let teal = [31, 106, 113, 255];
    let ivory = [252, 248, 242, 255];
    let a_outer = [
        (21.0, 46.0),
        (32.0, 16.0),
        (39.0, 16.0),
        (49.0, 46.0),
        (42.5, 46.0),
        (40.0, 38.5),
        (30.5, 38.5),
        (28.0, 46.0),
    ];
    let a_hole = [(32.3, 33.0), (38.2, 33.0), (35.3, 23.5)];

    let mut pixels = vec![0u8; size * size * 4];
    for py in 0..size {
        let y = (py as f32 + 0.5) / (size as f32) * 64.0;
        let dy = (y - 32.0).abs();
        for px in 0..size {
            let x = (px as f32 + 0.5) / (size as f32) * 64.0;
            let dx = (x - 32.0).abs();
            let qx = (dx - 18.0).max(0.0);
            let qy = (dy - 18.0).max(0.0);
            if (qx * qx + qy * qy).sqrt() > 14.0 {
                continue;
            }

            let split_x = 34.0 - (12.0 * (y / 64.0));
            let mut color = if x <= split_x { cocoa } else { teal };
            if point_in_poly(x, y, &a_outer) && !point_in_poly(x, y, &a_hole) {
                color = ivory;
            }
            if (44.0..=52.0).contains(&x) && (15.0..=23.0).contains(&y) {
                color = lock_rgba;
            }

            let idx = (py * size + px) * 4;
            pixels[idx..idx + 4].copy_from_slice(&color);
        }
    }
    Icon::from_rgba(pixels, size as u32, size as u32).expect("valid 32x32 RGBA tray icon")
}
