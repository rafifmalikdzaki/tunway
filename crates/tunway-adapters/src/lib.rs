//! Concrete tunnel adapter implementations and process supervision helpers.

pub mod container;
pub mod netbird;
pub mod process;
pub mod wireproxy;

use std::sync::Arc;

use async_trait::async_trait;
use tunway_core::adapter::{
    AdapterError, AdapterHandle, HealthReport, RestartPolicy, StartContext, TunnelAdapter,
    TunnelStatus,
};
use tunway_core::config::{ProfileConfig, ProfileType};

use crate::netbird::NetbirdAdapter;
use crate::wireproxy::WireproxyAdapter;

/// Builds the concrete adapter implementation for a configured profile.
pub fn build_adapter(profile: &ProfileConfig) -> Arc<dyn TunnelAdapter> {
    match profile.kind {
        ProfileType::Wireguard => Arc::new(WireproxyAdapter::new(profile.id.clone())),
        ProfileType::Netbird => Arc::new(NetbirdAdapter::new(profile.id.clone())),
        other => Arc::new(PendingAdapter {
            profile_id: profile.id.clone(),
            kind: other,
        }),
    }
}

/// Placeholder for Slice 3 adapters (`netbird`, `openvpn`, `openfortivpn`) that
/// enforces protocol restart contracts and fails with a clear message if started early.
struct PendingAdapter {
    profile_id: String,
    kind: ProfileType,
}

#[async_trait]
impl TunnelAdapter for PendingAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        self.kind
    }

    fn restart_policy(&self) -> RestartPolicy {
        match self.kind {
            ProfileType::Netbird => RestartPolicy::FullProcessRestart,
            _ => RestartPolicy::InPlace,
        }
    }

    async fn start(&self, _ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        Err(AdapterError::InvalidConfig {
            profile_id: self.profile_id.clone(),
            detail: format!(
                "adapter '{}' is scheduled for Slice 3; Slice 1 supports WireGuard (wireproxy)",
                self.kind
            ),
        })
    }

    async fn stop(&self, _handle: &AdapterHandle) -> Result<(), AdapterError> {
        Ok(())
    }

    async fn status(&self, _handle: &AdapterHandle) -> Result<TunnelStatus, AdapterError> {
        Ok(TunnelStatus::Stopped)
    }

    async fn healthcheck(&self, _handle: &AdapterHandle) -> Result<HealthReport, AdapterError> {
        Ok(HealthReport {
            status: TunnelStatus::Stopped,
            latency_ms: None,
            detail: Some("adapter not yet implemented in Slice 1".to_string()),
        })
    }
}
