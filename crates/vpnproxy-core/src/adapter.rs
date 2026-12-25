use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{ProfileConfig, ProfileType, is_ip_in_cidrs};
use crate::redactor::{LogRedactor, LogRingBuffer};
use crate::secret::SecretValue;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("bind address '{addr}' is outside security.allowed_bind_cidrs")]
    DisallowedBindAddress { addr: SocketAddr },
    #[error("profile '{profile_id}' is missing required configuration: {detail}")]
    InvalidConfig { profile_id: String, detail: String },
    #[error("failed to launch adapter binary '{binary}': {detail}")]
    SpawnFailed { binary: String, detail: String },
    #[error("authentication failed for profile '{profile_id}': {detail}")]
    AuthFailed { profile_id: String, detail: String },
    #[error("adapter for profile '{profile_id}' did not become ready: {detail}")]
    NotReady { profile_id: String, detail: String },
    #[error("adapter runtime error for '{profile_id}': {detail}")]
    Runtime { profile_id: String, detail: String },
    #[error("adapter for profile '{profile_id}' is not running")]
    NotRunning { profile_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    InPlace,
    /// Mandatory for NetBird netstack mode to avoid dead-stack port binds.
    FullProcessRestart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelStatus {
    Starting,
    Healthy,
    Degraded,
    Stopped,
}

impl TunnelStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Stopped => "stopped",
        }
    }
}

impl std::fmt::Display for TunnelStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TunnelStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "starting" => Ok(Self::Starting),
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "stopped" => Ok(Self::Stopped),
            other => Err(format!("unknown tunnel status '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    /// Always use SOCKS5h so DNS resolves remotely through the tunnel.
    Socks5h,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    pub bind_addr: SocketAddr,
    pub scheme: ProxyScheme,
}

impl ProxyEndpoint {
    pub fn socks5h(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            scheme: ProxyScheme::Socks5h,
        }
    }

    pub fn localhost_socks5h(port: u16) -> Self {
        Self::socks5h(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    }

    pub fn url(&self) -> String {
        let prefix = match self.scheme {
            ProxyScheme::Socks5h => "socks5h",
            ProxyScheme::Http => "http",
        };
        format!("{prefix}://{}", self.bind_addr)
    }

    pub fn ensure_allowed(&self, allowed_cidrs: &[IpNet]) -> Result<(), AdapterError> {
        if is_ip_in_cidrs(self.bind_addr.ip(), allowed_cidrs) {
            Ok(())
        } else {
            Err(AdapterError::DisallowedBindAddress {
                addr: self.bind_addr,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeId {
    Process { pid: u32, start_ticks: Option<u64> },
    Container { container_id: String },
    Mock { id: String },
}

impl RuntimeId {
    pub fn runtime_kind(&self) -> &'static str {
        match self {
            Self::Process { .. } => "process",
            Self::Container { .. } => "container",
            Self::Mock { .. } => "mock",
        }
    }

    pub fn raw_id(&self) -> String {
        match self {
            Self::Process { pid, .. } => pid.to_string(),
            Self::Container { container_id } => container_id.clone(),
            Self::Mock { id } => id.clone(),
        }
    }

    pub fn process_start_ticks(&self) -> Option<u64> {
        match self {
            Self::Process { start_ticks, .. } => *start_ticks,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterHandle {
    pub session_id: String,
    pub profile_id: String,
    pub runtime_id: RuntimeId,
    pub endpoint: ProxyEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: TunnelStatus,
    pub latency_ms: Option<u64>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthChallenge {
    OtpPrompt {
        profile_id: String,
        prompt: String,
    },
    SamlBrowser {
        profile_id: String,
        auth_url: String,
    },
}

#[async_trait]
pub trait AuthCallback: Send + Sync {
    async fn resolve(&self, challenge: AuthChallenge) -> Result<SecretValue, AdapterError>;
}

pub struct StartContext {
    pub profile: ProfileConfig,
    pub allowed_bind_cidrs: Vec<IpNet>,
    pub redactor: Arc<LogRedactor>,
    pub logs: LogRingBuffer,
    pub auth_callback: Option<Arc<dyn AuthCallback>>,
}

#[async_trait]
pub trait TunnelAdapter: Send + Sync {
    fn profile_id(&self) -> &str;
    fn kind(&self) -> ProfileType;

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::InPlace
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError>;
    async fn stop(&self, handle: &AdapterHandle) -> Result<(), AdapterError>;
    async fn status(&self, handle: &AdapterHandle) -> Result<TunnelStatus, AdapterError>;
    async fn healthcheck(&self, handle: &AdapterHandle) -> Result<HealthReport, AdapterError>;

    fn proxy_endpoint(&self, handle: &AdapterHandle) -> ProxyEndpoint {
        handle.endpoint.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_endpoint_emits_socks5h_and_enforces_allowed_cidrs() {
        let ep = ProxyEndpoint::localhost_socks5h(1083);
        assert_eq!(ep.url(), "socks5h://127.0.0.1:1083");
        assert!(!ep.url().starts_with("socks5://"));

        let allowed: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];
        assert!(ep.ensure_allowed(&allowed).is_ok());

        let public_ep = ProxyEndpoint::socks5h("0.0.0.0:1083".parse().unwrap());
        assert!(matches!(
            public_ep.ensure_allowed(&allowed),
            Err(AdapterError::DisallowedBindAddress { .. })
        ));
    }
}
