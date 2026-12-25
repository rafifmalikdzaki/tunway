//! Unified routing plane: sing-box JSON compiler, localhost PAC HTTP server,
//! and per-boot Bearer-token hot-reload controller.

pub mod compiler;
pub mod controller;
pub mod pac;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RouterError {
    #[error("invalid listen address '{addr}' for {field}: {detail}")]
    InvalidListenAddr {
        field: &'static str,
        addr: String,
        detail: String,
    },
    #[error("refused to bind {field} on '{addr}': outside security.allowed_bind_cidrs")]
    DisallowedBindAddr { field: &'static str, addr: String },
    #[error("I/O error in router: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Clash API reload failed (HTTP {status}): {detail}")]
    ReloadFailed { status: u16, detail: String },
}
