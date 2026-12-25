use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

use vpnproxy_core::adapter::{
    AdapterError, AdapterHandle, HealthReport, ProxyEndpoint, RestartPolicy, RuntimeId,
    StartContext, TunnelAdapter, TunnelStatus,
};
use vpnproxy_core::config::ProfileType;
use vpnproxy_core::redactor::LogStream;

use crate::process::{EphemeralRuntimeFile, SupervisedChild, spawn_supervised_command};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(6);
const STOP_GRACE: Duration = Duration::from_secs(2);

struct ActiveWireproxy {
    child: SupervisedChild,
    _config_file: EphemeralRuntimeFile,
}

/// Rootless userspace WireGuard adapter backed by `wireproxy`.
pub struct WireproxyAdapter {
    profile_id: String,
    binary: String,
    sessions: Mutex<HashMap<String, ActiveWireproxy>>,
}

impl WireproxyAdapter {
    pub fn new(profile_id: impl Into<String>) -> Self {
        Self::with_binary(profile_id, "wireproxy")
    }

    pub fn with_binary(profile_id: impl Into<String>, binary: impl Into<String>) -> Self {
        Self {
            profile_id: profile_id.into(),
            binary: binary.into(),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

/// Renders a minimal `wireproxy` wrapper referencing the user's WireGuard config
/// without ever reading or duplicating the WireGuard `PrivateKey`.
pub fn render_wireproxy_config(wg_config_path: &Path, bind_addr: SocketAddr) -> String {
    format!(
        "WGConfig = {}\n\n[Socks5]\nBindAddress = {}\n",
        wg_config_path.display(),
        bind_addr
    )
}

#[async_trait]
impl TunnelAdapter for WireproxyAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        ProfileType::Wireguard
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::InPlace
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        let endpoint = ProxyEndpoint::localhost_socks5h(ctx.profile.dedicated_socks_port);
        endpoint.ensure_allowed(&ctx.allowed_bind_cidrs)?;

        let wg_path =
            ctx.profile
                .expanded_config_path()
                .ok_or_else(|| AdapterError::InvalidConfig {
                    profile_id: self.profile_id.clone(),
                    detail:
                        "wireguard profiles require config_path pointing to a WireGuard .conf file"
                            .to_string(),
                })?;

        if !wg_path.is_file() {
            return Err(AdapterError::InvalidConfig {
                profile_id: self.profile_id.clone(),
                detail: format!(
                    "WireGuard config '{}' does not exist or is not a readable file",
                    wg_path.display()
                ),
            });
        }

        let wrapper_cfg = render_wireproxy_config(&wg_path, endpoint.bind_addr);
        let runtime_file = EphemeralRuntimeFile::write(&self.profile_id, wrapper_cfg.as_bytes())
            .map_err(|err| AdapterError::Runtime {
                profile_id: self.profile_id.clone(),
                detail: format!("could not write ephemeral wireproxy config: {err}"),
            })?;

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-c").arg(runtime_file.path());

        let mut supervised =
            spawn_supervised_command(&mut cmd, ctx.logs.clone()).map_err(|err| {
                AdapterError::SpawnFailed {
                    binary: self.binary.clone(),
                    detail: format!(
                        "{err} (install wireproxy or verify it is on PATH with `vpnproxy doctor`)"
                    ),
                }
            })?;

        // Wait until the local SOCKS5 listener accepts TCP connections or the process exits.
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut ready = false;
        while Instant::now() < deadline {
            if !supervised.is_running() {
                return Err(AdapterError::NotReady {
                    profile_id: self.profile_id.clone(),
                    detail: "wireproxy exited before opening the local SOCKS5 port; inspect logs with `vpnproxy logs`"
                        .to_string(),
                });
            }
            if TcpStream::connect(endpoint.bind_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        if !ready {
            supervised.terminate(STOP_GRACE).await;
            return Err(AdapterError::NotReady {
                profile_id: self.profile_id.clone(),
                detail: format!(
                    "timed out waiting for wireproxy to listen on {}",
                    endpoint.bind_addr
                ),
            });
        }

        let session_id = Uuid::new_v4().to_string();
        let runtime_id = RuntimeId::Process {
            pid: supervised.pid,
            start_ticks: supervised.start_ticks,
        };

        ctx.logs.push(
            LogStream::System,
            &format!(
                "wireproxy ready on {} (pid {})",
                endpoint.url(),
                supervised.pid
            ),
        );

        self.sessions.lock().await.insert(
            session_id.clone(),
            ActiveWireproxy {
                child: supervised,
                _config_file: runtime_file,
            },
        );

        Ok(AdapterHandle {
            session_id,
            profile_id: self.profile_id.clone(),
            runtime_id,
            endpoint,
        })
    }

    async fn stop(&self, handle: &AdapterHandle) -> Result<(), AdapterError> {
        let active = self.sessions.lock().await.remove(&handle.session_id);
        if let Some(mut running) = active {
            running.child.terminate(STOP_GRACE).await;
        }
        Ok(())
    }

    async fn status(&self, handle: &AdapterHandle) -> Result<TunnelStatus, AdapterError> {
        let mut sessions = self.sessions.lock().await;
        let Some(active) = sessions.get_mut(&handle.session_id) else {
            return Ok(TunnelStatus::Stopped);
        };
        if !active.child.is_running() {
            return Ok(TunnelStatus::Stopped);
        }
        if TcpStream::connect(handle.endpoint.bind_addr).await.is_ok() {
            Ok(TunnelStatus::Healthy)
        } else {
            Ok(TunnelStatus::Degraded)
        }
    }

    async fn healthcheck(&self, handle: &AdapterHandle) -> Result<HealthReport, AdapterError> {
        let mut sessions = self.sessions.lock().await;
        let Some(active) = sessions.get_mut(&handle.session_id) else {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("wireproxy session is not active".to_string()),
            });
        };

        if !active.child.is_running() {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("wireproxy process exited unexpectedly".to_string()),
            });
        }

        let started = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(handle.endpoint.bind_addr),
        )
        .await
        {
            Ok(Ok(_)) => Ok(HealthReport {
                status: TunnelStatus::Healthy,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                detail: None,
            }),
            Ok(Err(err)) => Ok(HealthReport {
                status: TunnelStatus::Degraded,
                latency_ms: None,
                detail: Some(format!("local SOCKS5 listener unreachable: {err}")),
            }),
            Err(_) => Ok(HealthReport {
                status: TunnelStatus::Degraded,
                latency_ms: None,
                detail: Some("timed out probing local SOCKS5 listener".to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use vpnproxy_core::config::{IsolationMode, ProfileConfig};
    use vpnproxy_core::redactor::{LogRedactor, LogRingBuffer};

    use super::*;

    #[test]
    fn renders_localhost_wireproxy_wrapper_config() {
        let rendered = render_wireproxy_config(
            Path::new("/home/alice/.config/vpnproxy/wg/home.conf"),
            "127.0.0.1:1083".parse().unwrap(),
        );
        assert!(rendered.contains("WGConfig = /home/alice/.config/vpnproxy/wg/home.conf"));
        assert!(rendered.contains("[Socks5]\nBindAddress = 127.0.0.1:1083"));
    }

    #[tokio::test]
    async fn rejects_missing_wireguard_config_file() {
        let adapter = WireproxyAdapter::new("home-wg");
        let redactor = Arc::new(LogRedactor::with_defaults());
        let ctx = StartContext {
            profile: ProfileConfig {
                id: "home-wg".to_string(),
                kind: ProfileType::Wireguard,
                isolation: IsolationMode::Userspace,
                config_path: Some("/nonexistent/path/to/wg.conf".to_string()),
                dedicated_socks_port: 1083,
                auto_start: false,
                auth: None,
                healthcheck: None,
                env: BTreeMap::new(),
            },
            allowed_bind_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            logs: LogRingBuffer::new(16, Arc::clone(&redactor)),
            redactor,
            auth_callback: None,
        };

        let err = adapter.start(&ctx).await.unwrap_err();
        assert!(matches!(err, AdapterError::InvalidConfig { .. }));
    }
}
