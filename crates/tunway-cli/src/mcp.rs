use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use tunway_core::ipc::{IpcMethod, IpcResult};
use tunway_core::policy::Actor;

use crate::client::IpcClient;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Runs the embedded stdio MCP server, forwarding tool calls to the local `tunway`
/// daemon as `Actor::Mcp(client_name)` so `PolicyEngine` HITL and TTL rules are enforced.
pub async fn run_mcp_stdio(client: &IpcClient, client_name: &str) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_line(client, client_name, trimmed).await {
            let mut encoded = serde_json::to_string(&resp)?;
            encoded.push('\n');
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC line. Returns `None` for notifications (requests without `id`).
async fn handle_mcp_line(
    client: &IpcClient,
    client_name: &str,
    line: &str,
) -> Option<JsonRpcResponse> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(err) => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            ));
        }
    };

    // JSON-RPC notifications have no `id` and expect no reply.
    let id = req.id?;

    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "tunway",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(id, json!({ "tools": tool_catalog() }))),
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let outcome = dispatch_tool_call(client, client_name, tool_name, &args).await;
            Some(JsonRpcResponse::ok(id, outcome))
        }
        other => Some(JsonRpcResponse::err(
            id,
            -32601,
            format!("Method '{other}' is not supported"),
        )),
    }
}

fn tool_catalog() -> Value {
    json!([
        {
            "name": "list_profiles",
            "description": "List configured tunnel profiles with live status, local socks5h:// port, and latency. Never returns raw config files or credentials.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "explain_route",
            "description": "Explain which route and tunnel profile will handle a given domain, URL, or IP address.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Domain, URL, host:port, or IP address" }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_routes",
            "description": "List static routes, active temporary routes, and the local proxy.pac URL.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "connect_profile",
            "description": "Connect a pre-configured tunnel profile by ID. Enforces allow_auto_connect and require_approval_for policies.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Pre-configured profile ID from config.toml" }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "disconnect_profile",
            "description": "Disconnect a running tunnel profile by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string", "description": "Pre-configured profile ID from config.toml" }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "add_temp_route",
            "description": "Add a temporary routing override targeting a pre-configured profile. Strictly capped at 1..=60 minutes and subject to HITL approval policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "match_expr": { "type": "string", "description": "Domain (*.corp.internal), host, IP, or CIDR" },
                    "target_profile": { "type": "string", "description": "Pre-configured profile ID" },
                    "ttl_minutes": { "type": "integer", "minimum": 1, "maximum": 60, "default": 15 }
                },
                "required": ["match_expr", "target_profile"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_redacted_logs",
            "description": "Fetch recent redacted log lines for a tunnel profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile_id": { "type": "string" },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "required": ["profile_id"],
                "additionalProperties": false
            }
        }
    ])
}

async fn dispatch_tool_call(
    client: &IpcClient,
    client_name: &str,
    tool_name: &str,
    args: &Value,
) -> Value {
    let actor = Actor::Mcp(client_name.to_string());

    let ipc_method = match tool_name {
        "list_profiles" => IpcMethod::ListProfiles,
        "list_routes" => IpcMethod::ListRoutes,
        "explain_route" => {
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'target'");
            };
            IpcMethod::ExplainRoute {
                target: target.to_string(),
            }
        }
        "connect_profile" => {
            let Some(profile_id) = args.get("profile_id").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'profile_id'");
            };
            IpcMethod::ConnectProfile {
                profile_id: profile_id.to_string(),
            }
        }
        "disconnect_profile" => {
            let Some(profile_id) = args.get("profile_id").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'profile_id'");
            };
            IpcMethod::DisconnectProfile {
                profile_id: profile_id.to_string(),
            }
        }
        "add_temp_route" => {
            let Some(match_expr) = args.get("match_expr").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'match_expr'");
            };
            let Some(target_profile) = args.get("target_profile").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'target_profile'");
            };
            let ttl_raw = args
                .get("ttl_minutes")
                .and_then(Value::as_u64)
                .unwrap_or(15);
            let ttl_minutes = u16::try_from(ttl_raw).unwrap_or(u16::MAX);
            IpcMethod::AddEphemeralRule {
                match_expr: match_expr.to_string(),
                target_profile: target_profile.to_string(),
                ttl_minutes,
            }
        }
        "get_redacted_logs" => {
            let Some(profile_id) = args.get("profile_id").and_then(Value::as_str) else {
                return tool_error("Missing required string argument 'profile_id'");
            };
            let lines = args
                .get("lines")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            IpcMethod::GetRedactedLogs {
                profile_id: profile_id.to_string(),
                lines,
            }
        }
        other => return tool_error(&format!("Unknown MCP tool '{other}'")),
    };

    match client.send_as(actor, ipc_method).await {
        Ok(result) => tool_ok(&result),
        Err(err) => tool_error(&err.to_string()),
    }
}

fn tool_ok(result: &IpcResult) -> Value {
    let text = serde_json::to_string_pretty(result).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::sync::watch;
    use tunway_core::adapter::TunnelAdapter;
    use tunway_core::config::Config;
    use tunway_core::mock_adapter::MockAdapter;
    use tunway_core::state::StateStore;
    use tunway_daemon::server::run_ipc_server;
    use tunway_daemon::supervisor::TunnelSupervisor;

    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[tokio::test]
    async fn mcp_enforces_hitl_and_ttl_and_never_leaks_config_paths() {
        let dir = TempDir::new().unwrap();
        let socket_path = dir.path().join("tunway-mcp.sock");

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

        let sup = Arc::new(TunnelSupervisor::with_adapters(cfg, store, adapters).unwrap());
        let (tx, rx) = watch::channel(false);
        let srv_sock = socket_path.clone();
        let handle = tokio::spawn(async move {
            run_ipc_server(sup, &srv_sock, rx).await.unwrap();
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let client = IpcClient::new(socket_path);

        // Initialize + tools/list.
        let init = handle_mcp_line(
            &client,
            "test-agent",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await
        .unwrap();
        assert_eq!(init.result.unwrap()["serverInfo"]["name"], "tunway");

        // list_profiles must not contain config_path or secrets.
        let list = handle_mcp_line(
            &client,
            "test-agent",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_profiles","arguments":{}}}"#,
        )
        .await
        .unwrap();
        let list_text = list.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(list_text.contains("home-wg"));
        assert!(!list_text.contains("config_path"));
        assert!(!list_text.contains("keyring://"));

        // Allow-listed home-wg connects cleanly.
        let ok_conn = handle_mcp_line(
            &client,
            "test-agent",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"connect_profile","arguments":{"profile_id":"home-wg"}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(ok_conn.result.unwrap()["isError"], false);

        // Sensitive work-forti is blocked for HITL approval.
        let hitl = handle_mcp_line(
            &client,
            "test-agent",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"connect_profile","arguments":{"profile_id":"work-forti"}}}"#,
        )
        .await
        .unwrap();
        let hitl_res = hitl.result.unwrap();
        assert_eq!(hitl_res["isError"], true);
        assert!(
            hitl_res["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("approval required")
        );

        // Temporary route > 60m is rejected.
        let bad_ttl = handle_mcp_line(
            &client,
            "test-agent",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"add_temp_route","arguments":{"match_expr":"*.staging.internal","target_profile":"home-wg","ttl_minutes":90}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(bad_ttl.result.unwrap()["isError"], true);

        tx.send(true).unwrap();
        handle.await.unwrap();
    }
}
