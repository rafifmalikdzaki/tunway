//! Concrete tunnel adapter implementations, secret brokering, container runtime
//! helpers, and Linux process supervision.

pub mod container;
pub mod netbird;
pub mod openfortivpn;
pub mod openvpn;
pub mod process;
pub mod secrets;
pub mod wireproxy;

use std::sync::Arc;

use tunway_core::adapter::TunnelAdapter;
use tunway_core::config::{ContainerRuntime, ProfileConfig, ProfileType};

use crate::netbird::NetbirdAdapter;
use crate::openfortivpn::OpenFortiVpnAdapter;
use crate::openvpn::OpenVpnAdapter;
use crate::wireproxy::WireproxyAdapter;

/// Builds the concrete adapter implementation for a configured profile.
pub fn build_adapter(
    profile: &ProfileConfig,
    container_runtime: ContainerRuntime,
) -> Arc<dyn TunnelAdapter> {
    match profile.kind {
        ProfileType::Wireguard => Arc::new(WireproxyAdapter::new(profile.id.clone())),
        ProfileType::Netbird => Arc::new(NetbirdAdapter::new(profile.id.clone())),
        ProfileType::Openvpn => {
            Arc::new(OpenVpnAdapter::new(profile.id.clone(), container_runtime))
        }
        ProfileType::OpenFortiVpn => Arc::new(OpenFortiVpnAdapter::new(
            profile.id.clone(),
            container_runtime,
        )),
    }
}
