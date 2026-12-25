use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

use tunway_core::adapter::{
    AdapterError, AdapterHandle, HealthReport, ProxyEndpoint, RestartPolicy, RuntimeId,
    StartContext, TunnelAdapter, TunnelStatus,
};
use tunway_core::config::{ContainerRuntime, ProfileType};
use tunway_core::redactor::LogStream;

use crate::container::{
    ContainerRunSpec, VolumeMount, build_container_run_args, detect_container_runtime,
    stop_container,
};
use crate::process::{EphemeralRuntimeFile, SupervisedChild, spawn_supervised_command};
use crate::secrets::resolve_secret_ref;

pub const DEFAULT_OPENVPN_IMAGE: &str = "tunway-openvpn:latest";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_GRACE: Duration = Duration::from_secs(3);

struct ActiveOpenVpn {
    container_name: String,
    child: SupervisedChild,
    _auth_file: Option<EphemeralRuntimeFile>,
}

/// Rootless containerized OpenVPN adapter confining `CAP_NET_ADMIN` and `/dev/net/tun`
/// to an isolated container exposing SOCKS5 strictly on `127.0.0.1:<port>`.
pub struct OpenVpnAdapter {
    profile_id: String,
    runtime_pref: ContainerRuntime,
    image: String,
    sessions: Mutex<HashMap<String, ActiveOpenVpn>>,
}

impl OpenVpnAdapter {
    pub fn new(profile_id: impl Into<String>, runtime_pref: ContainerRuntime) -> Self {
        Self {
            profile_id: profile_id.into(),
            runtime_pref,
            image: DEFAULT_OPENVPN_IMAGE.to_string(),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl TunnelAdapter for OpenVpnAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        ProfileType::Openvpn
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::InPlace
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        let endpoint = ProxyEndpoint::localhost_socks5h(ctx.profile.dedicated_socks_port);
        endpoint.ensure_allowed(&ctx.allowed_bind_cidrs)?;

        let ovpn_path =
            ctx.profile
                .expanded_config_path()
                .ok_or_else(|| AdapterError::InvalidConfig {
                    profile_id: self.profile_id.clone(),
                    detail: "openvpn profiles require config_path pointing to a .ovpn file"
                        .to_string(),
                })?;

        if !ovpn_path.is_file() {
            return Err(AdapterError::InvalidConfig {
                profile_id: self.profile_id.clone(),
                detail: format!(
                    "OpenVPN config '{}' does not exist or is not readable",
                    ovpn_path.display()
                ),
            });
        }

        let runtime = detect_container_runtime(self.runtime_pref)?;
        let mut mounts = vec![VolumeMount {
            host_path: ovpn_path,
            container_path: "/run/tunway/client.ovpn".to_string(),
            read_only: true,
        }];
        let mut command_args = vec![
            "--config".to_string(),
            "/run/tunway/client.ovpn".to_string(),
        ];

        // Optional username/password auth via 0600 ephemeral file (never CLI argv).
        let auth_file = if let Some(auth) = &ctx.profile.auth {
            let password = resolve_secret_ref(&auth.password_ref)
                .await
                .map_err(|err| AdapterError::AuthFailed {
                    profile_id: self.profile_id.clone(),
                    detail: err.to_string(),
                })?;
            ctx.redactor.register_literal_secret(&password);
            let contents = format!("{}\n{}\n", auth.username, password.expose());
            let file = EphemeralRuntimeFile::write(
                &format!("{}-ovpn-auth", self.profile_id),
                contents.as_bytes(),
            )
            .map_err(|err| AdapterError::Runtime {
                profile_id: self.profile_id.clone(),
                detail: format!("could not write ephemeral OpenVPN auth file: {err}"),
            })?;
            mounts.push(VolumeMount {
                host_path: file.path().to_path_buf(),
                container_path: "/run/tunway/auth.txt".to_string(),
                read_only: true,
            });
            command_args.push("--auth-user-pass".to_string());
            command_args.push("/run/tunway/auth.txt".to_string());
            Some(file)
        } else {
            None
        };

        let container_name = format!(
            "tunway-{}-{}",
            self.profile_id,
            &Uuid::new_v4().simple().to_string()[..8]
        );

        let spec = ContainerRunSpec {
            container_name: container_name.clone(),
            profile_id: self.profile_id.clone(),
            image: self.image.clone(),
            host_socks_bind: endpoint.bind_addr,
            mounts,
            command_args,
        };
        let args = build_container_run_args(runtime, &spec);

        let mut cmd = Command::new(runtime.binary());
        cmd.args(&args);

        let mut supervised =
            spawn_supervised_command(&mut cmd, ctx.logs.clone()).map_err(|err| {
                AdapterError::SpawnFailed {
                    binary: runtime.binary().to_string(),
                    detail: err.to_string(),
                }
            })?;

        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut ready = false;
        while Instant::now() < deadline {
            if !supervised.is_running() {
                stop_container(self.runtime_pref, &container_name).await;
                return Err(AdapterError::NotReady {
                    profile_id: self.profile_id.clone(),
                    detail: "OpenVPN container exited before opening the local SOCKS5 port; inspect logs with `tunway logs`"
                        .to_string(),
                });
            }
            if TcpStream::connect(endpoint.bind_addr).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        if !ready {
            stop_container(self.runtime_pref, &container_name).await;
            supervised.terminate(STOP_GRACE).await;
            return Err(AdapterError::NotReady {
                profile_id: self.profile_id.clone(),
                detail: format!(
                    "timed out waiting for OpenVPN container SOCKS5 listener on {}",
                    endpoint.bind_addr
                ),
            });
        }

        let session_id = Uuid::new_v4().to_string();
        ctx.logs.push(
            LogStream::System,
            &format!(
                "openvpn container '{}' ready on {}",
                container_name,
                endpoint.url()
            ),
        );

        self.sessions.lock().await.insert(
            session_id.clone(),
            ActiveOpenVpn {
                container_name: container_name.clone(),
                child: supervised,
                _auth_file: auth_file,
            },
        );

        Ok(AdapterHandle {
            session_id,
            profile_id: self.profile_id.clone(),
            runtime_id: RuntimeId::Container {
                container_id: container_name,
            },
            endpoint,
        })
    }

    async fn stop(&self, handle: &AdapterHandle) -> Result<(), AdapterError> {
        let active = self.sessions.lock().await.remove(&handle.session_id);
        if let Some(mut running) = active {
            stop_container(self.runtime_pref, &running.container_name).await;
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
                detail: Some("openvpn container session is not active".to_string()),
            });
        };
        if !active.child.is_running() {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("openvpn container exited unexpectedly".to_string()),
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
                detail: Some(format!("local OpenVPN SOCKS5 listener unreachable: {err}")),
            }),
            Err(_) => Ok(HealthReport {
                status: TunnelStatus::Degraded,
                latency_ms: None,
                detail: Some("timed out probing local OpenVPN SOCKS5 listener".to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use tunway_core::config::{IsolationMode, ProfileConfig};
    use tunway_core::redactor::{LogRedactor, LogRingBuffer};

    use super::*;

    #[tokio::test]
    async fn rejects_missing_ovpn_config_file() {
        let adapter = OpenVpnAdapter::new("corp-ovpn", ContainerRuntime::Auto);
        let redactor = Arc::new(LogRedactor::with_defaults());
        let ctx = StartContext {
            profile: ProfileConfig {
                id: "corp-ovpn".to_string(),
                kind: ProfileType::Openvpn,
                isolation: IsolationMode::Container,
                config_path: Some("/nonexistent/client.ovpn".to_string()),
                dedicated_socks_port: 1085,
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
