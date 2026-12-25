#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use serde::Serialize;
use tauri::Manager;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use vpnproxy_core::config::{Config, default_config_path, default_socket_path_string};
use vpnproxy_core::ipc::{
    DaemonInfo, IpcMethod, IpcRequest, IpcResponse, IpcResult, LogsPayload, ProfileSnapshot,
};
use vpnproxy_core::policy::Actor;

#[derive(Debug, Serialize)]
struct DashboardState {
    daemon_running: bool,
    socket_path: String,
    daemon: Option<DaemonInfo>,
    profiles: Vec<ProfileSnapshot>,
    error: Option<String>,
}

fn resolve_socket_path() -> PathBuf {
    let cfg_path = default_config_path();
    if let Ok(cfg) = Config::load(&cfg_path) {
        return cfg.expanded_socket_path();
    }
    PathBuf::from(default_socket_path_string())
}

async fn send_ipc(method: IpcMethod) -> Result<IpcResult, String> {
    let socket_path = resolve_socket_path();
    let mut stream = UnixStream::connect(&socket_path).await.map_err(|_| {
        format!(
            "Daemon is not running at '{}'. Start it with `vpnproxy daemon`.",
            socket_path.display()
        )
    })?;

    let req = IpcRequest::new(1, Actor::Gui, method);
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut raw = String::new();
    let read = reader.read_line(&mut raw).await.map_err(|e| e.to_string())?;
    if read == 0 {
        return Err("Daemon closed the IPC connection unexpectedly.".to_string());
    }

    let resp: IpcResponse = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if let Some(err) = resp.error {
        return Err(match err.fix {
            Some(fix) => format!("{} ({fix})", err.message),
            None => err.message,
        });
    }

    resp.result
        .ok_or_else(|| "Daemon returned an empty response.".to_string())
}

#[tauri::command]
async fn fetch_dashboard_state() -> DashboardState {
    let socket_path = resolve_socket_path().display().to_string();
    match send_ipc(IpcMethod::Ping).await {
        Ok(IpcResult::Pong(info)) => match send_ipc(IpcMethod::ListProfiles).await {
            Ok(IpcResult::Profiles(profiles)) => DashboardState {
                daemon_running: true,
                socket_path,
                daemon: Some(info),
                profiles,
                error: None,
            },
            Ok(_) => DashboardState {
                daemon_running: true,
                socket_path,
                daemon: Some(info),
                profiles: Vec::new(),
                error: Some("Unexpected response from daemon while listing profiles.".to_string()),
            },
            Err(err) => DashboardState {
                daemon_running: true,
                socket_path,
                daemon: Some(info),
                profiles: Vec::new(),
                error: Some(err),
            },
        },
        Ok(_) => DashboardState {
            daemon_running: false,
            socket_path,
            daemon: None,
            profiles: Vec::new(),
            error: Some("Unexpected response from daemon ping.".to_string()),
        },
        Err(err) => DashboardState {
            daemon_running: false,
            socket_path,
            daemon: None,
            profiles: Vec::new(),
            error: Some(err),
        },
    }
}

#[tauri::command]
async fn connect_tunnel(profile_id: String) -> Result<ProfileSnapshot, String> {
    match send_ipc(IpcMethod::ConnectProfile { profile_id }).await? {
        IpcResult::Profile(snap) => Ok(snap),
        _ => Err("Unexpected response when connecting tunnel.".to_string()),
    }
}

#[tauri::command]
async fn disconnect_tunnel(profile_id: String) -> Result<ProfileSnapshot, String> {
    match send_ipc(IpcMethod::DisconnectProfile { profile_id }).await? {
        IpcResult::Profile(snap) => Ok(snap),
        _ => Err("Unexpected response when disconnecting tunnel.".to_string()),
    }
}

#[tauri::command]
async fn restart_tunnel(profile_id: String) -> Result<ProfileSnapshot, String> {
    match send_ipc(IpcMethod::RestartProfile { profile_id }).await? {
        IpcResult::Profile(snap) => Ok(snap),
        _ => Err("Unexpected response when restarting tunnel.".to_string()),
    }
}

#[tauri::command]
async fn fetch_profile_logs(profile_id: String, lines: usize) -> Result<LogsPayload, String> {
    match send_ipc(IpcMethod::GetRedactedLogs { profile_id, lines }).await? {
        IpcResult::Logs(payload) => Ok(payload),
        _ => Err("Unexpected response when reading logs.".to_string()),
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Show vpnproxy", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;

            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("vpnproxy — Local VPN Proxy Controller")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray = tray.icon(icon);
            }
            tray.build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            fetch_dashboard_state,
            connect_tunnel,
            disconnect_tunnel,
            restart_tunnel,
            fetch_profile_logs
        ])
        .run(tauri::generate_context!())
        .expect("error running vpnproxy desktop application");
}
