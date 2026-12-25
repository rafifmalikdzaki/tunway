use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ipnet::IpNet;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

use tunway_core::adapter::{
    AdapterError, AdapterHandle, HealthReport, ProxyEndpoint, RestartPolicy, RuntimeId,
    StartContext, TunnelAdapter, TunnelStatus,
};
use tunway_core::config::{ProfileConfig, ProfileType, is_ip_in_cidrs};
use tunway_core::redactor::LogStream;

use crate::process::{SupervisedChild, spawn_supervised_command};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_GRACE: Duration = Duration::from_secs(2);

/// Userspace NetBird netstack adapter.
/// Always enforces `RestartPolicy::FullProcessRestart` and strict localhost SOCKS5 binding.
pub struct NetbirdAdapter {
    profile_id: String,
    binary: String,
    sessions: Mutex<HashMap<String, SupervisedChild>>,
}

impl NetbirdAdapter {
    pub fn new(profile_id: impl Into<String>) -> Self {
        Self::with_binary(profile_id, "netbird")
    }

    pub fn with_binary(profile_id: impl Into<String>, binary: impl Into<String>) -> Self {
        Self {
            profile_id: profile_id.into(),
            binary: binary.into(),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

/// Computes the environment variables for a NetBird netstack child process,
/// enforcing `NB_USE_NETSTACK_MODE=true` and validating the SOCKS5 bind IP
/// against `security.allowed_bind_cidrs`.
pub fn build_netbird_env(
    profile: &ProfileConfig,
    allowed_bind_cidrs: &[IpNet],
) -> Result<(BTreeMap<String, String>, ProxyEndpoint), AdapterError> {
    let mut env = profile.env.clone();

    let bind_ip: IpAddr = match env.get("NB_SOCKS5_LISTENER_ADDRESS") {
        Some(raw) => raw
            .parse::<IpAddr>()
            .map_err(|_| AdapterError::InvalidConfig {
                profile_id: profile.id.clone(),
                detail: format!("invalid NB_SOCKS5_LISTENER_ADDRESS '{raw}'"),
            })?,
        None => "127.0.0.1".parse().expect("valid IPv4 localhost"),
    };

    if !is_ip_in_cidrs(bind_ip, allowed_bind_cidrs) {
        return Err(AdapterError::DisallowedBindAddress {
            addr: SocketAddr::new(bind_ip, profile.dedicated_socks_port),
        });
    }

    let endpoint = ProxyEndpoint::socks5h(SocketAddr::new(bind_ip, profile.dedicated_socks_port));
    endpoint.ensure_allowed(allowed_bind_cidrs)?;

    env.insert("NB_USE_NETSTACK_MODE".to_string(), "true".to_string());
    env.insert(
        "NB_SOCKS5_LISTENER_ADDRESS".to_string(),
        bind_ip.to_string(),
    );
    env.insert(
        "NB_SOCKS5_LISTENER_PORT".to_string(),
        profile.dedicated_socks_port.to_string(),
    );

    Ok((env, endpoint))
}

#[async_trait]
impl TunnelAdapter for NetbirdAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        ProfileType::Netbird
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::FullProcessRestart
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        let (env, endpoint) = build_netbird_env(&ctx.profile, &ctx.allowed_bind_cidrs)?;

        let mut cmd = Command::new(&self.binary);
        cmd.arg("up").arg("--foreground-mode");
        if let Some(cfg_path) = ctx.profile.expanded_config_path() {
            cmd.arg("--config").arg(cfg_path);
        }
        for (k, v) in &env {
            cmd.env(k, v);
        }

        let mut supervised =
            spawn_supervised_command(&mut cmd, ctx.logs.clone()).map_err(|err| {
                AdapterError::SpawnFailed {
                    binary: self.binary.clone(),
                    detail: format!(
                        "{err} (install netbird or verify it is on PATH with `tunway doctor`)"
                    ),
                }
            })?;

        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut ready = false;
        while Instant::now() < deadline {
            if !supervised.is_running() {
                return Err(AdapterError::NotReady {
                    profile_id: self.profile_id.clone(),
                    detail: "netbird exited before opening the local SOCKS5 port; inspect logs with `tunway logs`"
                        .to_string(),
                });
            }
            if TcpStream::connect(endpoint.bind_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        if !ready {
            supervised.terminate(STOP_GRACE).await;
            return Err(AdapterError::NotReady {
                profile_id: self.profile_id.clone(),
                detail: format!(
                    "timed out waiting for netbird netstack SOCKS5 listener on {}",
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
                "netbird netstack ready on {} (pid {})",
                endpoint.url(),
                supervised.pid
            ),
        );

        self.sessions
            .lock()
            .await
            .insert(session_id.clone(), supervised);

        Ok(AdapterHandle {
            session_id,
            profile_id: self.profile_id.clone(),
            runtime_id,
            endpoint,
        })
    }

    async fn stop(&self, handle: &AdapterHandle) -> Result<(), AdapterError> {
        let active = self.sessions.lock().await.remove(&handle.session_id);
        if let Some(mut child) = active {
            child.terminate(STOP_GRACE).await;
        }
        Ok(())
    }

    async fn status(&self, handle: &AdapterHandle) -> Result<TunnelStatus, AdapterError> {
        let mut sessions = self.sessions.lock().await;
        let Some(child) = sessions.get_mut(&handle.session_id) else {
            return Ok(TunnelStatus::Stopped);
        };
        if !child.is_running() {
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
        let Some(child) = sessions.get_mut(&handle.session_id) else {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("netbird session is not active".to_string()),
            });
        };
        if !child.is_running() {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("netbird process exited unexpectedly".to_string()),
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
                detail: Some(format!("local NetBird SOCKS5 listener unreachable: {err}")),
            }),
            Err(_) => Ok(HealthReport {
                status: TunnelStatus::Degraded,
                latency_ms: None,
                detail: Some("timed out probing local NetBird SOCKS5 listener".to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use tunway_core::config::IsolationMode;

    use super::*;

    fn sample_netbird_profile() -> ProfileConfig {
        ProfileConfig {
            id: "mesh-nb".to_string(),
            kind: ProfileType::Netbird,
            isolation: IsolationMode::Userspace,
            config_path: None,
            dedicated_socks_port: 1084,
            auto_start: false,
            auth: None,
            healthcheck: None,
            env: BTreeMap::new(),
        }
    }

    #[test]
    fn enforces_full_process_restart_and_localhost_netstack_env() {
        let adapter = NetbirdAdapter::new("mesh-nb");
        assert_eq!(adapter.restart_policy(), RestartPolicy::FullProcessRestart);

        let profile = sample_netbird_profile();
        let allowed = vec!["127.0.0.1/32".parse().unwrap()];
        let (env, endpoint) = build_netbird_env(&profile, &allowed).unwrap();
        assert_eq!(
            env.get("NB_USE_NETSTACK_MODE").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            env.get("NB_SOCKS5_LISTENER_ADDRESS").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            env.get("NB_SOCKS5_LISTENER_PORT").map(String::as_str),
            Some("1084")
        );
        assert_eq!(endpoint.url(), "socks5h://127.0.0.1:1084");
    }

    #[test]
    fn rejects_non_localhost_netbird_listener_bind() {
        let mut profile = sample_netbird_profile();
        profile.env.insert(
            "NB_SOCKS5_LISTENER_ADDRESS".to_string(),
            "0.0.0.0".to_string(),
        );
        let allowed = vec!["127.0.0.1/32".parse().unwrap()];
        let err = build_netbird_env(&profile, &allowed).unwrap_err();
        assert!(matches!(err, AdapterError::DisallowedBindAddress { .. }));
    }
}
