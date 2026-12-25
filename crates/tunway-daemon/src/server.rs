use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{info, warn};

use tunway_core::config::Config;
use tunway_core::ipc::{IpcRequest, IpcResponse};
use tunway_core::state::StateStore;
use tunway_router::pac::start_pac_server;

use crate::supervisor::TunnelSupervisor;

const HEALTHCHECK_TICK: Duration = Duration::from_secs(5);
const TTL_SWEEP_TICK: Duration = Duration::from_secs(30);

/// Runs the unprivileged control-plane daemon until `SIGINT` or `SIGTERM`.
pub async fn run_daemon(config: Config) -> Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            warn!(
                "tunway daemon is running as root (UID 0); run unprivileged so CAP_NET_ADMIN stays confined to isolated containers"
            );
        }
    }

    let db_path = config.expanded_state_db_path();
    let store = StateStore::open(&db_path)
        .with_context(|| format!("could not open state database '{}'", db_path.display()))?;
    let socket_path = config.expanded_socket_path();

    let supervisor = Arc::new(
        TunnelSupervisor::new(config, store).context("could not initialize tunnel supervisor")?,
    );

    if supervisor.config().daemon.auto_cleanup_orphans {
        let reaped = supervisor.reap_orphans().await?;
        if reaped > 0 {
            info!(reaped, "cleaned up orphaned sessions from previous run");
        }
    }

    supervisor.start_auto_start_profiles().await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    // Start optional sing-box router (gracefully skipped if binary is absent).
    let initial_rules = supervisor
        .ephemeral_rules_cache()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if let Err(err) = supervisor.router().start_if_available(&initial_rules).await {
        warn!(error = %err, "could not start sing-box router");
    }

    // Start localhost-only dynamic proxy.pac HTTP server.
    let pac_handle = match start_pac_server(
        supervisor.config().clone(),
        supervisor.ephemeral_rules_cache(),
        shutdown_rx.clone(),
    )
    .await
    {
        Ok(handle) => Some(handle),
        Err(err) => {
            warn!(error = %err, "could not start PAC HTTP server");
            None
        }
    };

    let result = run_ipc_server(supervisor, &socket_path, shutdown_rx).await;
    if let Some(handle) = pac_handle {
        handle.abort();
    }
    result
}

/// Binds the `0600` Unix domain socket IPC server and drives background supervision loops.
pub async fn run_ipc_server(
    supervisor: Arc<TunnelSupervisor>,
    socket_path: &Path,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create socket directory '{}'", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("could not bind Unix socket '{}'", socket_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!(
                "could not enforce 0600 permissions on '{}'",
                socket_path.display()
            )
        })?;
    }

    info!(socket = %socket_path.display(), "tunway daemon listening");

    // Background healthcheck and TTL sweep loop.
    let bg_sup = Arc::clone(&supervisor);
    let mut bg_shutdown = shutdown_rx.clone();
    let bg_task = tokio::spawn(async move {
        let mut hc_tick = tokio::time::interval(HEALTHCHECK_TICK);
        let mut ttl_tick = tokio::time::interval(TTL_SWEEP_TICK);
        hc_tick.tick().await;
        ttl_tick.tick().await;

        loop {
            tokio::select! {
                _ = hc_tick.tick() => {
                    bg_sup.run_healthchecks_once().await;
                }
                _ = ttl_tick.tick() => {
                    if let Err(err) = bg_sup.sweep_expired_rules_once().await {
                        warn!(error = %err, "ephemeral rule TTL sweep failed");
                    }
                }
                _ = bg_shutdown.changed() => {
                    if *bg_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let sup = Arc::clone(&supervisor);
                        tokio::spawn(async move {
                            handle_client_connection(stream, sup).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to accept Unix socket connection");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("shutdown signal received; stopping managed tunnels");
                    break;
                }
            }
        }
    }

    bg_task.abort();
    supervisor.shutdown_all().await;
    let _ = fs::remove_file(socket_path);
    info!("tunway daemon stopped cleanly");
    Ok(())
}

async fn handle_client_connection(stream: UnixStream, supervisor: Arc<TunnelSupervisor>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => supervisor.handle_request(req).await,
            Err(err) => IpcResponse::err(
                0,
                -32700,
                format!("invalid JSON-RPC request: {err}"),
                Some("upgrade client and daemon to matching tunway versions".to_string()),
            ),
        };

        if let Ok(mut encoded) = serde_json::to_string(&response) {
            encoded.push('\n');
            if writer.write_all(encoded.as_bytes()).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use tempfile::TempDir;
    use tunway_core::adapter::{TunnelAdapter, TunnelStatus};
    use tunway_core::ipc::{IpcMethod, IpcResult};
    use tunway_core::mock_adapter::MockAdapter;
    use tunway_core::policy::Actor;

    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    async fn round_trip(socket_path: &Path, req: IpcRequest) -> IpcResponse {
        let mut stream = UnixStream::connect(socket_path).await.unwrap();
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stream.write_all(line.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.unwrap();
        serde_json::from_str(&resp_line).unwrap()
    }

    #[tokio::test]
    async fn unix_socket_enforces_0600_and_handles_full_ipc_lifecycle() {
        let dir = TempDir::new().unwrap();
        let socket_path = dir.path().join("tunway.sock");

        let mut cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        cfg.daemon.socket_path = socket_path.display().to_string();
        let store = StateStore::open_in_memory().unwrap();

        let mut adapters: HashMap<String, Arc<dyn TunnelAdapter>> = HashMap::new();
        for p in &cfg.profiles {
            adapters.insert(
                p.id.clone(),
                Arc::new(MockAdapter::new(p.id.clone(), p.kind)),
            );
        }

        let supervisor = Arc::new(TunnelSupervisor::with_adapters(cfg, store, adapters).unwrap());
        let (tx, rx) = watch::channel(false);
        let srv_socket = socket_path.clone();
        let handle = tokio::spawn(async move {
            run_ipc_server(supervisor, &srv_socket, rx).await.unwrap();
        });

        // Wait briefly for listener bind.
        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(socket_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&socket_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Ping.
        let pong = round_trip(
            &socket_path,
            IpcRequest::new(1, Actor::Cli, IpcMethod::Ping),
        )
        .await;
        assert!(matches!(pong.result, Some(IpcResult::Pong(_))));

        // Connect home-wg.
        let up = round_trip(
            &socket_path,
            IpcRequest::new(
                2,
                Actor::Cli,
                IpcMethod::ConnectProfile {
                    profile_id: "home-wg".to_string(),
                },
            ),
        )
        .await;
        let Some(IpcResult::Profile(snap)) = up.result else {
            panic!("expected profile snapshot");
        };
        assert_eq!(snap.status, TunnelStatus::Healthy);
        assert_eq!(snap.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1083"));

        // Fetch redacted logs.
        let logs = round_trip(
            &socket_path,
            IpcRequest::new(
                3,
                Actor::Cli,
                IpcMethod::GetRedactedLogs {
                    profile_id: "home-wg".to_string(),
                    lines: 20,
                },
            ),
        )
        .await;
        assert!(matches!(logs.result, Some(IpcResult::Logs(_))));

        // Disconnect home-wg.
        let down = round_trip(
            &socket_path,
            IpcRequest::new(
                4,
                Actor::Cli,
                IpcMethod::DisconnectProfile {
                    profile_id: "home-wg".to_string(),
                },
            ),
        )
        .await;
        let Some(IpcResult::Profile(stopped)) = down.result else {
            panic!("expected stopped snapshot");
        };
        assert_eq!(stopped.status, TunnelStatus::Stopped);

        // Shut down cleanly and verify socket cleanup.
        tx.send(true).unwrap();
        handle.await.unwrap();
        assert!(!socket_path.exists());
    }
}
