use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::adapter::{ProxyEndpoint, TunnelStatus};
use crate::config::{IsolationMode, ProfileType};
use crate::policy::Actor;
use crate::redactor::LogEntry;

pub const JSONRPC_VERSION: &str = "2.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub actor: Actor,
    pub method: IpcMethod,
}

impl IpcRequest {
    pub fn new(id: u64, actor: Actor, method: IpcMethod) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            actor,
            method,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name", content = "params", rename_all = "snake_case")]
pub enum IpcMethod {
    Ping,
    ListProfiles,
    ConnectProfile { profile_id: String },
    DisconnectProfile { profile_id: String },
    RestartProfile { profile_id: String },
    GetRedactedLogs { profile_id: String, lines: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<IpcResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl IpcResponse {
    pub fn ok(id: u64, result: IpcResult) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, code: i32, message: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(IpcError {
                code,
                message: message.into(),
                fix,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum IpcResult {
    Pong(DaemonInfo),
    Profiles(Vec<ProfileSnapshot>),
    Profile(ProfileSnapshot),
    Logs(LogsPayload),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub version: String,
    pub pid: u32,
    pub socket_path: String,
    pub started_at: DateTime<Utc>,
    pub profile_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSnapshot {
    pub id: String,
    pub kind: ProfileType,
    pub isolation: IsolationMode,
    pub status: TunnelStatus,
    pub dedicated_socks_port: u16,
    pub proxy_url: Option<String>,
    pub endpoint: Option<ProxyEndpoint>,
    pub latency_ms: Option<u64>,
    pub started_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsPayload {
    pub profile_id: String,
    pub entries: Vec<LogEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_request_and_response_round_trip() {
        let req = IpcRequest::new(
            7,
            Actor::Cli,
            IpcMethod::ConnectProfile {
                profile_id: "home-wg".to_string(),
            },
        );
        let serialized = serde_json::to_string(&req).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(decoded, req);

        let resp = IpcResponse::err(
            7,
            404,
            "profile 'missing' not found",
            Some("run `vpnproxy status` to see configured profiles".to_string()),
        );
        let resp_json = serde_json::to_string(&resp).unwrap();
        let resp_decoded: IpcResponse = serde_json::from_str(&resp_json).unwrap();
        assert_eq!(resp_decoded, resp);
    }
}
