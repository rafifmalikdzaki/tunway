use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tunway_core::config::{Config, default_config_path, default_socket_path_string};
use tunway_core::ipc::{
    DaemonInfo, IpcMethod, IpcRequest, IpcResponse, IpcResult, LogsPayload, ProfileSnapshot,
    RouterStatusSnapshot, RoutesPayload,
};
use tunway_core::policy::Actor;
use tunway_core::route::RouteExplanation;
use tunway_core::state::EphemeralRuleRecord;

pub struct IpcClient {
    socket_path: PathBuf,
}

impl IpcClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn from_config_or_default(config_path: Option<&Path>) -> Self {
        let cfg_path = config_path
            .map(Path::to_path_buf)
            .unwrap_or_else(default_config_path);
        if let Ok(cfg) = Config::load(&cfg_path) {
            return Self::new(cfg.expanded_socket_path());
        }
        Self::new(PathBuf::from(default_socket_path_string()))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn send(&self, method: IpcMethod) -> Result<IpcResult> {
        self.send_as(Actor::Cli, method).await
    }

    pub async fn send_as(&self, actor: Actor, method: IpcMethod) -> Result<IpcResult> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|_| {
            anyhow::anyhow!(
                "Daemon is not running at '{}'.\nFix: start it with `tunway daemon`.",
                self.socket_path.display()
            )
        })?;

        let req = IpcRequest::new(1, actor, method);
        let mut encoded = serde_json::to_string(&req)?;
        encoded.push('\n');
        stream.write_all(encoded.as_bytes()).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut raw_resp = String::new();
        let read = reader.read_line(&mut raw_resp).await?;
        if read == 0 {
            bail!(
                "Daemon closed the connection before replying.\nFix: check daemon output or restart `tunway daemon`."
            );
        }

        let resp: IpcResponse = serde_json::from_str(&raw_resp)?;
        if let Some(err) = resp.error {
            if let Some(fix) = err.fix {
                bail!("{}\nFix: {fix}", err.message);
            }
            bail!("{}", err.message);
        }

        resp.result
            .ok_or_else(|| anyhow::anyhow!("Daemon returned an empty response."))
    }

    pub async fn ping(&self) -> Result<DaemonInfo> {
        match self.send(IpcMethod::Ping).await? {
            IpcResult::Pong(info) => Ok(info),
            _ => bail!("Unexpected daemon response for ping."),
        }
    }

    pub async fn list_profiles(&self) -> Result<Vec<ProfileSnapshot>> {
        match self.send(IpcMethod::ListProfiles).await? {
            IpcResult::Profiles(profiles) => Ok(profiles),
            _ => bail!("Unexpected daemon response for list_profiles."),
        }
    }

    pub async fn connect_profile(&self, profile_id: &str) -> Result<ProfileSnapshot> {
        match self
            .send(IpcMethod::ConnectProfile {
                profile_id: profile_id.to_string(),
            })
            .await?
        {
            IpcResult::Profile(snapshot) => Ok(snapshot),
            _ => bail!("Unexpected daemon response for connect_profile."),
        }
    }

    pub async fn disconnect_profile(&self, profile_id: &str) -> Result<ProfileSnapshot> {
        match self
            .send(IpcMethod::DisconnectProfile {
                profile_id: profile_id.to_string(),
            })
            .await?
        {
            IpcResult::Profile(snapshot) => Ok(snapshot),
            _ => bail!("Unexpected daemon response for disconnect_profile."),
        }
    }

    pub async fn restart_profile(&self, profile_id: &str) -> Result<ProfileSnapshot> {
        match self
            .send(IpcMethod::RestartProfile {
                profile_id: profile_id.to_string(),
            })
            .await?
        {
            IpcResult::Profile(snapshot) => Ok(snapshot),
            _ => bail!("Unexpected daemon response for restart_profile."),
        }
    }

    pub async fn get_logs(&self, profile_id: &str, lines: usize) -> Result<LogsPayload> {
        match self
            .send(IpcMethod::GetRedactedLogs {
                profile_id: profile_id.to_string(),
                lines,
            })
            .await?
        {
            IpcResult::Logs(payload) => Ok(payload),
            _ => bail!("Unexpected daemon response for get_redacted_logs."),
        }
    }

    pub async fn explain_route(&self, target: &str) -> Result<RouteExplanation> {
        match self
            .send(IpcMethod::ExplainRoute {
                target: target.to_string(),
            })
            .await?
        {
            IpcResult::RouteExplanation(explanation) => Ok(explanation),
            _ => bail!("Unexpected daemon response for explain_route."),
        }
    }

    pub async fn list_routes(&self) -> Result<RoutesPayload> {
        match self.send(IpcMethod::ListRoutes).await? {
            IpcResult::Routes(payload) => Ok(payload),
            _ => bail!("Unexpected daemon response for list_routes."),
        }
    }

    pub async fn add_ephemeral_rule(
        &self,
        match_expr: &str,
        target_profile: &str,
        ttl_minutes: u16,
    ) -> Result<EphemeralRuleRecord> {
        match self
            .send(IpcMethod::AddEphemeralRule {
                match_expr: match_expr.to_string(),
                target_profile: target_profile.to_string(),
                ttl_minutes,
            })
            .await?
        {
            IpcResult::EphemeralRule(rule) => Ok(rule),
            _ => bail!("Unexpected daemon response for add_ephemeral_rule."),
        }
    }

    pub async fn remove_ephemeral_rule(&self, rule_id: &str) -> Result<String> {
        match self
            .send(IpcMethod::RemoveEphemeralRule {
                rule_id: rule_id.to_string(),
            })
            .await?
        {
            IpcResult::RemovedRule { rule_id } => Ok(rule_id),
            _ => bail!("Unexpected daemon response for remove_ephemeral_rule."),
        }
    }

    #[allow(dead_code)]
    pub async fn router_status(&self) -> Result<RouterStatusSnapshot> {
        match self.send(IpcMethod::RouterStatus).await? {
            IpcResult::RouterStatus(status) => Ok(status),
            _ => bail!("Unexpected daemon response for router_status."),
        }
    }
}
