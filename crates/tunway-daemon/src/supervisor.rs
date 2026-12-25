use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

use tunway_adapters::build_adapter;
use tunway_adapters::container::stop_container;
use tunway_adapters::process::{is_process_alive, terminate_process_group};
use tunway_core::adapter::{
    AdapterError, AdapterHandle, StartContext, TunnelAdapter, TunnelStatus,
};
use tunway_core::config::{Config, ProfileConfig};
use tunway_core::ipc::{
    DaemonInfo, IpcMethod, IpcRequest, IpcResponse, IpcResult, LogsPayload, ProfileSnapshot,
    RouterStatusSnapshot, RoutesPayload,
};
use tunway_core::policy::{Actor, PolicyDecision, PolicyEngine, PolicyError};
use tunway_core::redactor::{LogRedactor, LogRingBuffer, LogStream};
use tunway_core::route::{
    RouteExplanation, explain_route_at, sorted_static_routes, validate_match_expr,
};
use tunway_core::state::{
    ApprovalStatus, AuditEntry, EphemeralRuleRecord, StateError, StateStore, TunnelSessionRecord,
};
use tunway_router::controller::RouterController;

const DEFAULT_LOG_CAPACITY: usize = 500;
const ORPHAN_REAP_GRACE: Duration = Duration::from_secs(1);

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("profile '{0}' is not defined in config.toml")]
    UnknownProfile(String),
    #[error("invalid route pattern: {0}")]
    InvalidRoutePattern(String),
    #[error("temporary route '{0}' was not found")]
    UnknownRule(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("action denied by policy: {0}")]
    PolicyDenied(String),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

impl SupervisorError {
    pub fn code_and_fix(&self) -> (i32, Option<String>) {
        match self {
            Self::UnknownProfile(_) => (
                404,
                Some("run `tunway status` to view configured profiles".to_string()),
            ),
            Self::InvalidRoutePattern(_) => (
                400,
                Some(
                    "use a domain like '*.corp.internal', a host like 'api.corp.example', or a CIDR like '10.10.0.0/16'"
                        .to_string(),
                ),
            ),
            Self::UnknownRule(_) => (
                404,
                Some("run `tunway routes` to view active temporary routes".to_string()),
            ),
            Self::ApprovalRequired(_) => (
                403,
                Some(
                    "approve this action interactively or adjust agent_mcp.allow_auto_connect"
                        .to_string(),
                ),
            ),
            Self::PolicyDenied(_) => (
                403,
                Some("check [agent_mcp] policy settings in config.toml".to_string()),
            ),
            Self::Adapter(AdapterError::InvalidConfig { .. }) => (
                400,
                Some(
                    "check the profile settings in config.toml and run `tunway validate`"
                        .to_string(),
                ),
            ),
            Self::Adapter(AdapterError::SpawnFailed { .. }) => (
                500,
                Some(
                    "run `tunway doctor` to verify required VPN binaries are installed".to_string(),
                ),
            ),
            Self::Adapter(_) => (
                500,
                Some("inspect redacted logs with `tunway logs <profile>`".to_string()),
            ),
            Self::State(_) => (500, None),
            Self::Policy(_) => (
                400,
                Some("choose a valid profile and a TTL between 1 and 60 minutes".to_string()),
            ),
        }
    }
}

struct ActiveSession {
    handle: AdapterHandle,
    status: TunnelStatus,
    started_at: DateTime<Utc>,
    latency_ms: Option<u64>,
}

struct ManagedProfile {
    config: ProfileConfig,
    adapter: Arc<dyn TunnelAdapter>,
    logs: LogRingBuffer,
    active: Option<ActiveSession>,
    last_error: Option<String>,
}

pub struct TunnelSupervisor {
    config: Config,
    store: StateStore,
    policy: PolicyEngine,
    redactor: Arc<LogRedactor>,
    router: Arc<RouterController>,
    ephemeral_cache: Arc<RwLock<Vec<EphemeralRuleRecord>>>,
    started_at: DateTime<Utc>,
    profile_order: Vec<String>,
    profiles: Mutex<HashMap<String, ManagedProfile>>,
}

impl TunnelSupervisor {
    pub fn new(
        config: Config,
        store: StateStore,
    ) -> Result<Self, tunway_core::redactor::RedactorError> {
        let mut adapters = HashMap::new();
        for profile in &config.profiles {
            adapters.insert(
                profile.id.clone(),
                build_adapter(profile, config.security.container_runtime),
            );
        }
        Self::with_adapters(config, store, adapters)
    }

    pub fn with_adapters(
        config: Config,
        store: StateStore,
        mut adapters: HashMap<String, Arc<dyn TunnelAdapter>>,
    ) -> Result<Self, tunway_core::redactor::RedactorError> {
        let redactor = Arc::new(LogRedactor::from_patterns(
            &config.agent_mcp.redact_patterns,
        )?);
        let policy = PolicyEngine::from_config(&config);
        let mut profile_order = Vec::with_capacity(config.profiles.len());
        let mut profiles = HashMap::with_capacity(config.profiles.len());

        for profile in &config.profiles {
            let adapter = adapters
                .remove(&profile.id)
                .unwrap_or_else(|| build_adapter(profile, config.security.container_runtime));
            let logs = LogRingBuffer::new(DEFAULT_LOG_CAPACITY, Arc::clone(&redactor));
            profile_order.push(profile.id.clone());
            profiles.insert(
                profile.id.clone(),
                ManagedProfile {
                    config: profile.clone(),
                    adapter,
                    logs,
                    active: None,
                    last_error: None,
                },
            );
        }

        let initial_ephemeral = store
            .list_active_ephemeral_rules(Utc::now())
            .unwrap_or_default();
        let router = Arc::new(RouterController::new(config.clone(), Arc::clone(&redactor)));
        let ephemeral_cache = Arc::new(RwLock::new(initial_ephemeral));

        Ok(Self {
            config,
            store,
            policy,
            redactor,
            router,
            ephemeral_cache,
            started_at: Utc::now(),
            profile_order,
            profiles: Mutex::new(profiles),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn store(&self) -> &StateStore {
        &self.store
    }

    pub fn router(&self) -> &Arc<RouterController> {
        &self.router
    }

    pub fn ephemeral_rules_cache(&self) -> Arc<RwLock<Vec<EphemeralRuleRecord>>> {
        Arc::clone(&self.ephemeral_cache)
    }

    pub fn pac_url(&self) -> String {
        format!("http://{}/proxy.pac", self.config.router.pac_http_listen)
    }

    pub fn daemon_info(&self) -> DaemonInfo {
        DaemonInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            socket_path: self.config.expanded_socket_path().display().to_string(),
            started_at: self.started_at,
            profile_count: self.profile_order.len(),
        }
    }

    /// Reaps any lingering managed sessions recorded as active in SQLite from a previous run.
    pub async fn reap_orphans(&self) -> Result<usize, StateError> {
        let stale_sessions = self.store.list_active_sessions()?;
        let mut reaped = 0usize;

        for session in stale_sessions {
            let mut outcome = "marked stopped".to_string();
            if session.runtime_kind == "process"
                && let Ok(pid) = session.pid_or_container_id.parse::<u32>()
                && is_process_alive(pid, session.process_start_ticks)
            {
                warn!(
                    profile_id = %session.profile_id,
                    pid,
                    "reaping orphaned tunnel process from previous daemon session"
                );
                terminate_process_group(pid, ORPHAN_REAP_GRACE).await;
                outcome = format!("terminated pid {pid}");
            } else if session.runtime_kind == "container" {
                warn!(
                    profile_id = %session.profile_id,
                    container = %session.pid_or_container_id,
                    "reaping orphaned tunnel container from previous daemon session"
                );
                stop_container(
                    self.config.security.container_runtime,
                    &session.pid_or_container_id,
                )
                .await;
                outcome = format!("removed container {}", session.pid_or_container_id);
            }

            self.store.mark_session_stopped(&session.session_id)?;
            self.store.append_audit(&AuditEntry {
                timestamp: Utc::now(),
                actor: Actor::Daemon.as_audit_string(),
                action: "reap_orphan".to_string(),
                target: session.profile_id,
                approval_status: ApprovalStatus::Auto,
                result: outcome,
            })?;
            reaped += 1;
        }

        Ok(reaped)
    }

    pub async fn start_auto_start_profiles(&self) {
        let auto_ids: Vec<String> = self
            .config
            .profiles
            .iter()
            .filter(|p| p.auto_start)
            .map(|p| p.id.clone())
            .collect();

        for id in auto_ids {
            if let Err(err) = self.connect_profile(&Actor::Daemon, &id).await {
                warn!(profile_id = %id, error = %err, "auto-start profile failed");
            }
        }
    }

    pub async fn list_profiles(&self) -> Vec<ProfileSnapshot> {
        let profiles = self.profiles.lock().await;
        self.profile_order
            .iter()
            .filter_map(|id| profiles.get(id).map(snapshot_from_managed))
            .collect()
    }

    pub async fn connect_profile(
        &self,
        actor: &Actor,
        profile_id: &str,
    ) -> Result<ProfileSnapshot, SupervisorError> {
        let decision = self
            .policy
            .check_connect(actor, profile_id)
            .map_err(|_| SupervisorError::UnknownProfile(profile_id.to_string()))?;

        match decision {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { reason } => {
                let _ = self.store.append_audit(&AuditEntry {
                    timestamp: Utc::now(),
                    actor: actor.as_audit_string(),
                    action: "connect".to_string(),
                    target: profile_id.to_string(),
                    approval_status: ApprovalStatus::Denied,
                    result: format!("approval_required: {reason}"),
                });
                return Err(SupervisorError::ApprovalRequired(reason));
            }
            PolicyDecision::Deny { reason } => {
                let _ = self.store.append_audit(&AuditEntry {
                    timestamp: Utc::now(),
                    actor: actor.as_audit_string(),
                    action: "connect".to_string(),
                    target: profile_id.to_string(),
                    approval_status: ApprovalStatus::Denied,
                    result: format!("denied: {reason}"),
                });
                return Err(SupervisorError::PolicyDenied(reason));
            }
        }

        let (adapter, ctx) = {
            let profiles = self.profiles.lock().await;
            let managed = profiles
                .get(profile_id)
                .ok_or_else(|| SupervisorError::UnknownProfile(profile_id.to_string()))?;

            if let Some(active) = &managed.active
                && active.status == TunnelStatus::Healthy
            {
                return Ok(snapshot_from_managed(managed));
            }

            let ctx = StartContext {
                profile: managed.config.clone(),
                allowed_bind_cidrs: self.config.allowed_bind_cidrs(),
                redactor: Arc::clone(&self.redactor),
                logs: managed.logs.clone(),
                auth_callback: None,
            };
            (Arc::clone(&managed.adapter), ctx)
        };

        match adapter.start(&ctx).await {
            Ok(handle) => {
                let now = Utc::now();
                let record = TunnelSessionRecord {
                    session_id: handle.session_id.clone(),
                    profile_id: profile_id.to_string(),
                    runtime_kind: handle.runtime_id.runtime_kind().to_string(),
                    pid_or_container_id: handle.runtime_id.raw_id(),
                    process_start_ticks: handle.runtime_id.process_start_ticks(),
                    status: TunnelStatus::Healthy,
                    bound_port: handle.endpoint.bind_addr.port(),
                    started_at: now,
                    last_healthcheck_at: Some(now),
                    latency_ms: None,
                    bytes_tx: 0,
                    bytes_rx: 0,
                };
                self.store.upsert_session(&record)?;
                self.store.append_audit(&AuditEntry {
                    timestamp: now,
                    actor: actor.as_audit_string(),
                    action: "connect".to_string(),
                    target: profile_id.to_string(),
                    approval_status: ApprovalStatus::Auto,
                    result: format!("healthy on {}", handle.endpoint.url()),
                })?;

                let mut profiles = self.profiles.lock().await;
                let managed = profiles
                    .get_mut(profile_id)
                    .ok_or_else(|| SupervisorError::UnknownProfile(profile_id.to_string()))?;
                managed.active = Some(ActiveSession {
                    handle,
                    status: TunnelStatus::Healthy,
                    started_at: now,
                    latency_ms: None,
                });
                managed.last_error = None;
                info!(profile_id, "tunnel connected");
                Ok(snapshot_from_managed(managed))
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = self.store.append_audit(&AuditEntry {
                    timestamp: Utc::now(),
                    actor: actor.as_audit_string(),
                    action: "connect".to_string(),
                    target: profile_id.to_string(),
                    approval_status: ApprovalStatus::Auto,
                    result: format!("error: {msg}"),
                });
                let mut profiles = self.profiles.lock().await;
                if let Some(managed) = profiles.get_mut(profile_id) {
                    managed.last_error = Some(msg);
                    managed
                        .logs
                        .push(LogStream::System, &format!("connect failed: {err}"));
                }
                Err(SupervisorError::Adapter(err))
            }
        }
    }

    pub async fn disconnect_profile(
        &self,
        actor: &Actor,
        profile_id: &str,
    ) -> Result<ProfileSnapshot, SupervisorError> {
        let decision = self
            .policy
            .check_disconnect(actor, profile_id)
            .map_err(|_| SupervisorError::UnknownProfile(profile_id.to_string()))?;

        match decision {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { reason } => {
                return Err(SupervisorError::ApprovalRequired(reason));
            }
            PolicyDecision::Deny { reason } => {
                return Err(SupervisorError::PolicyDenied(reason));
            }
        }

        let to_stop = {
            let mut profiles = self.profiles.lock().await;
            let managed = profiles
                .get_mut(profile_id)
                .ok_or_else(|| SupervisorError::UnknownProfile(profile_id.to_string()))?;
            managed
                .active
                .take()
                .map(|session| (Arc::clone(&managed.adapter), session.handle))
        };

        if let Some((adapter, handle)) = to_stop {
            adapter.stop(&handle).await?;
            self.store.mark_session_stopped(&handle.session_id)?;
            self.store.append_audit(&AuditEntry {
                timestamp: Utc::now(),
                actor: actor.as_audit_string(),
                action: "disconnect".to_string(),
                target: profile_id.to_string(),
                approval_status: ApprovalStatus::Auto,
                result: "stopped".to_string(),
            })?;
            info!(profile_id, "tunnel disconnected");
        }

        let profiles = self.profiles.lock().await;
        let managed = profiles
            .get(profile_id)
            .ok_or_else(|| SupervisorError::UnknownProfile(profile_id.to_string()))?;
        Ok(snapshot_from_managed(managed))
    }

    /// Always performs a clean stop followed by a fresh start (honoring `FullProcessRestart`).
    pub async fn restart_profile(
        &self,
        actor: &Actor,
        profile_id: &str,
    ) -> Result<ProfileSnapshot, SupervisorError> {
        self.disconnect_profile(actor, profile_id).await?;
        self.connect_profile(actor, profile_id).await
    }

    pub async fn get_redacted_logs(
        &self,
        profile_id: &str,
        lines: usize,
    ) -> Result<LogsPayload, SupervisorError> {
        let profiles = self.profiles.lock().await;
        let managed = profiles
            .get(profile_id)
            .ok_or_else(|| SupervisorError::UnknownProfile(profile_id.to_string()))?;
        Ok(LogsPayload {
            profile_id: profile_id.to_string(),
            entries: managed.logs.tail(lines.clamp(1, DEFAULT_LOG_CAPACITY)),
        })
    }

    /// Runs healthchecks across all active profiles and restarts degraded ones when `auto_restart` is enabled.
    pub async fn run_healthchecks_once(&self) {
        let active_list: Vec<(String, Arc<dyn TunnelAdapter>, AdapterHandle, bool)> = {
            let profiles = self.profiles.lock().await;
            profiles
                .values()
                .filter_map(|managed| {
                    let active = managed.active.as_ref()?;
                    let auto_restart = managed
                        .config
                        .healthcheck
                        .as_ref()
                        .map(|hc| hc.auto_restart)
                        .unwrap_or(true);
                    Some((
                        managed.config.id.clone(),
                        Arc::clone(&managed.adapter),
                        active.handle.clone(),
                        auto_restart,
                    ))
                })
                .collect()
        };

        for (profile_id, adapter, handle, auto_restart) in active_list {
            match adapter.healthcheck(&handle).await {
                Ok(report) => {
                    let _ = self.store.update_session_health(
                        &handle.session_id,
                        report.status,
                        report.latency_ms,
                    );

                    {
                        let mut profiles = self.profiles.lock().await;
                        if let Some(managed) = profiles.get_mut(&profile_id)
                            && let Some(active) = &mut managed.active
                            && active.handle.session_id == handle.session_id
                        {
                            active.status = report.status;
                            active.latency_ms = report.latency_ms;
                            if report.status != TunnelStatus::Healthy {
                                managed.last_error = report.detail.clone();
                            } else {
                                managed.last_error = None;
                            }
                        }
                    }

                    if report.status != TunnelStatus::Healthy && auto_restart {
                        warn!(
                            profile_id = %profile_id,
                            restart_policy = ?adapter.restart_policy(),
                            status = %report.status,
                            "restarting unhealthy tunnel"
                        );
                        let _ = self.restart_profile(&Actor::Daemon, &profile_id).await;
                    }
                }
                Err(err) => {
                    warn!(profile_id = %profile_id, error = %err, "healthcheck failed");
                }
            }
        }
    }

    pub fn explain_route(&self, target: &str) -> Result<RouteExplanation, SupervisorError> {
        let now = Utc::now();
        let active_rules = self.store.list_active_ephemeral_rules(now)?;
        Ok(explain_route_at(&self.config, &active_rules, target, now))
    }

    pub fn list_routes(&self) -> Result<RoutesPayload, SupervisorError> {
        let now = Utc::now();
        let ephemeral_rules = self.store.list_active_ephemeral_rules(now)?;
        let static_routes = sorted_static_routes(&self.config)
            .into_iter()
            .cloned()
            .collect();
        Ok(RoutesPayload {
            default_outbound: self.config.router.default_outbound.clone(),
            pac_url: self.pac_url(),
            static_routes,
            ephemeral_rules,
        })
    }

    pub async fn add_ephemeral_rule(
        &self,
        actor: &Actor,
        match_expr: &str,
        target_profile: &str,
        ttl_minutes: u16,
    ) -> Result<EphemeralRuleRecord, SupervisorError> {
        let normalized_expr =
            validate_match_expr(match_expr).map_err(SupervisorError::InvalidRoutePattern)?;
        let (ttl, decision) =
            self.policy
                .check_add_temp_route(actor, target_profile, ttl_minutes)?;

        match decision {
            PolicyDecision::Allow => {}
            PolicyDecision::RequireApproval { reason } => {
                let _ = self.store.append_audit(&AuditEntry {
                    timestamp: Utc::now(),
                    actor: actor.as_audit_string(),
                    action: "add_rule".to_string(),
                    target: format!("{normalized_expr}->{target_profile}"),
                    approval_status: ApprovalStatus::Denied,
                    result: format!("approval_required: {reason}"),
                });
                return Err(SupervisorError::ApprovalRequired(reason));
            }
            PolicyDecision::Deny { reason } => {
                let _ = self.store.append_audit(&AuditEntry {
                    timestamp: Utc::now(),
                    actor: actor.as_audit_string(),
                    action: "add_rule".to_string(),
                    target: format!("{normalized_expr}->{target_profile}"),
                    approval_status: ApprovalStatus::Denied,
                    result: format!("denied: {reason}"),
                });
                return Err(SupervisorError::PolicyDenied(reason));
            }
        }

        let now = Utc::now();
        let record = EphemeralRuleRecord {
            rule_id: format!("rule-{}", &Uuid::new_v4().simple().to_string()[..8]),
            match_expr: normalized_expr,
            target_profile: target_profile.to_string(),
            created_by: actor.as_audit_string(),
            created_at: now,
            expires_at: now + chrono::Duration::minutes(i64::from(ttl.minutes())),
        };

        self.store.insert_ephemeral_rule(&record)?;
        self.store.append_audit(&AuditEntry {
            timestamp: now,
            actor: actor.as_audit_string(),
            action: "add_rule".to_string(),
            target: format!("{}->{}", record.match_expr, record.target_profile),
            approval_status: ApprovalStatus::Auto,
            result: format!("created {} ({}m TTL)", record.rule_id, ttl.minutes()),
        })?;

        self.sync_router_rules().await;
        Ok(record)
    }

    pub async fn remove_ephemeral_rule(
        &self,
        actor: &Actor,
        rule_id: &str,
    ) -> Result<String, SupervisorError> {
        let deleted = self.store.delete_ephemeral_rule(rule_id)?;
        if !deleted {
            return Err(SupervisorError::UnknownRule(rule_id.to_string()));
        }
        self.store.append_audit(&AuditEntry {
            timestamp: Utc::now(),
            actor: actor.as_audit_string(),
            action: "remove_rule".to_string(),
            target: rule_id.to_string(),
            approval_status: ApprovalStatus::Auto,
            result: "deleted".to_string(),
        })?;
        self.sync_router_rules().await;
        Ok(rule_id.to_string())
    }

    pub async fn router_status(&self) -> Result<RouterStatusSnapshot, SupervisorError> {
        let active_rules = self.store.list_active_ephemeral_rules(Utc::now())?;
        Ok(RouterStatusSnapshot {
            engine: self.config.router.engine.clone(),
            mixed_listen: self.config.router.mixed_listen.clone(),
            pac_url: self.pac_url(),
            control_api: self.config.router.control_api.clone(),
            sing_box_running: self.router.is_running().await,
            active_ephemeral_rules: active_rules.len(),
        })
    }

    async fn sync_router_rules(&self) {
        let active = self
            .store
            .list_active_ephemeral_rules(Utc::now())
            .unwrap_or_default();
        if let Ok(mut cache) = self.ephemeral_cache.write() {
            *cache = active.clone();
        }
        if let Err(err) = self.router.reload(&active).await {
            warn!(error = %err, "failed to hot-reload router after rule update");
        }
    }

    pub async fn sweep_expired_rules_once(&self) -> Result<usize, StateError> {
        let purged = self.store.purge_expired_ephemeral_rules(Utc::now())?;
        if purged > 0 {
            self.sync_router_rules().await;
        }
        Ok(purged)
    }

    pub async fn shutdown_all(&self) {
        self.router.stop().await;
        for id in &self.profile_order {
            let _ = self.disconnect_profile(&Actor::Daemon, id).await;
        }
    }

    pub async fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req.method {
            IpcMethod::Ping => IpcResponse::ok(req.id, IpcResult::Pong(self.daemon_info())),
            IpcMethod::ListProfiles => {
                let profiles = self.list_profiles().await;
                IpcResponse::ok(req.id, IpcResult::Profiles(profiles))
            }
            IpcMethod::ConnectProfile { profile_id } => {
                match self.connect_profile(&req.actor, &profile_id).await {
                    Ok(snapshot) => IpcResponse::ok(req.id, IpcResult::Profile(snapshot)),
                    Err(err) => {
                        let (code, fix) = err.code_and_fix();
                        IpcResponse::err(req.id, code, err.to_string(), fix)
                    }
                }
            }
            IpcMethod::DisconnectProfile { profile_id } => {
                match self.disconnect_profile(&req.actor, &profile_id).await {
                    Ok(snapshot) => IpcResponse::ok(req.id, IpcResult::Profile(snapshot)),
                    Err(err) => {
                        let (code, fix) = err.code_and_fix();
                        IpcResponse::err(req.id, code, err.to_string(), fix)
                    }
                }
            }
            IpcMethod::RestartProfile { profile_id } => {
                match self.restart_profile(&req.actor, &profile_id).await {
                    Ok(snapshot) => IpcResponse::ok(req.id, IpcResult::Profile(snapshot)),
                    Err(err) => {
                        let (code, fix) = err.code_and_fix();
                        IpcResponse::err(req.id, code, err.to_string(), fix)
                    }
                }
            }
            IpcMethod::GetRedactedLogs { profile_id, lines } => {
                match self.get_redacted_logs(&profile_id, lines).await {
                    Ok(payload) => IpcResponse::ok(req.id, IpcResult::Logs(payload)),
                    Err(err) => {
                        let (code, fix) = err.code_and_fix();
                        IpcResponse::err(req.id, code, err.to_string(), fix)
                    }
                }
            }
            IpcMethod::ExplainRoute { target } => match self.explain_route(&target) {
                Ok(explanation) => {
                    IpcResponse::ok(req.id, IpcResult::RouteExplanation(explanation))
                }
                Err(err) => {
                    let (code, fix) = err.code_and_fix();
                    IpcResponse::err(req.id, code, err.to_string(), fix)
                }
            },
            IpcMethod::ListRoutes => match self.list_routes() {
                Ok(routes) => IpcResponse::ok(req.id, IpcResult::Routes(routes)),
                Err(err) => {
                    let (code, fix) = err.code_and_fix();
                    IpcResponse::err(req.id, code, err.to_string(), fix)
                }
            },
            IpcMethod::AddEphemeralRule {
                match_expr,
                target_profile,
                ttl_minutes,
            } => match self
                .add_ephemeral_rule(&req.actor, &match_expr, &target_profile, ttl_minutes)
                .await
            {
                Ok(rule) => IpcResponse::ok(req.id, IpcResult::EphemeralRule(rule)),
                Err(err) => {
                    let (code, fix) = err.code_and_fix();
                    IpcResponse::err(req.id, code, err.to_string(), fix)
                }
            },
            IpcMethod::RemoveEphemeralRule { rule_id } => {
                match self.remove_ephemeral_rule(&req.actor, &rule_id).await {
                    Ok(rule_id) => IpcResponse::ok(req.id, IpcResult::RemovedRule { rule_id }),
                    Err(err) => {
                        let (code, fix) = err.code_and_fix();
                        IpcResponse::err(req.id, code, err.to_string(), fix)
                    }
                }
            }
            IpcMethod::RouterStatus => match self.router_status().await {
                Ok(status) => IpcResponse::ok(req.id, IpcResult::RouterStatus(status)),
                Err(err) => {
                    let (code, fix) = err.code_and_fix();
                    IpcResponse::err(req.id, code, err.to_string(), fix)
                }
            },
        }
    }
}

fn snapshot_from_managed(managed: &ManagedProfile) -> ProfileSnapshot {
    match &managed.active {
        Some(active) => ProfileSnapshot {
            id: managed.config.id.clone(),
            kind: managed.config.kind,
            isolation: managed.config.isolation,
            status: active.status,
            dedicated_socks_port: managed.config.dedicated_socks_port,
            proxy_url: Some(active.handle.endpoint.url()),
            endpoint: Some(active.handle.endpoint.clone()),
            latency_ms: active.latency_ms,
            started_at: Some(active.started_at),
            last_error: managed.last_error.clone(),
        },
        None => ProfileSnapshot {
            id: managed.config.id.clone(),
            kind: managed.config.kind,
            isolation: managed.config.isolation,
            status: TunnelStatus::Stopped,
            dedicated_socks_port: managed.config.dedicated_socks_port,
            proxy_url: None,
            endpoint: None,
            latency_ms: None,
            started_at: None,
            last_error: managed.last_error.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunway_core::config::ProfileType;
    use tunway_core::mock_adapter::{MockAdapter, MockEvent};

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    fn build_mock_supervisor() -> (Arc<TunnelSupervisor>, HashMap<String, Arc<MockAdapter>>) {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        let store = StateStore::open_in_memory().unwrap();
        let mut mocks = HashMap::new();
        let mut adapters: HashMap<String, Arc<dyn TunnelAdapter>> = HashMap::new();

        for profile in &cfg.profiles {
            let mock = Arc::new(MockAdapter::new(profile.id.clone(), profile.kind));
            mocks.insert(profile.id.clone(), Arc::clone(&mock));
            adapters.insert(profile.id.clone(), mock);
        }

        let sup = Arc::new(TunnelSupervisor::with_adapters(cfg, store, adapters).unwrap());
        (sup, mocks)
    }

    #[tokio::test]
    async fn reaps_stale_sessions_on_startup_and_records_audit() {
        let (sup, _) = build_mock_supervisor();
        sup.store()
            .upsert_session(&TunnelSessionRecord {
                session_id: "orphan-1".to_string(),
                profile_id: "home-wg".to_string(),
                runtime_kind: "mock".to_string(),
                pid_or_container_id: "mock-stale".to_string(),
                process_start_ticks: None,
                status: TunnelStatus::Healthy,
                bound_port: 1083,
                started_at: Utc::now(),
                last_healthcheck_at: None,
                latency_ms: None,
                bytes_tx: 0,
                bytes_rx: 0,
            })
            .unwrap();

        let reaped = sup.reap_orphans().await.unwrap();
        assert_eq!(reaped, 1);
        assert!(sup.store().list_active_sessions().unwrap().is_empty());

        let audit = sup.store().recent_audit(5).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "reap_orphan");
    }

    #[tokio::test]
    async fn auto_restarts_degraded_netbird_profile_with_full_restart() {
        let (sup, mocks) = build_mock_supervisor();
        let nb_mock = mocks.get("mesh-nb").unwrap();
        assert_eq!(nb_mock.kind(), ProfileType::Netbird);
        nb_mock.set_degrade_after_checks(1);

        let snap = sup.connect_profile(&Actor::Cli, "mesh-nb").await.unwrap();
        assert_eq!(snap.status, TunnelStatus::Healthy);
        assert_eq!(snap.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1084"));

        // First healthcheck stays healthy; second degrades and triggers full stop + fresh start.
        sup.run_healthchecks_once().await;
        sup.run_healthchecks_once().await;

        let events = nb_mock.events();
        let start_sessions: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                MockEvent::Started { session_id } => Some(session_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(start_sessions.len(), 2);
        assert_ne!(start_sessions[0], start_sessions[1]);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, MockEvent::Stopped { .. }))
        );
    }

    #[tokio::test]
    async fn enforces_mcp_hitl_policy_while_allowing_allowlisted_profiles() {
        let (sup, _) = build_mock_supervisor();
        let mcp = Actor::Mcp("agent-test".to_string());

        // home-wg is allow-listed in config.example.toml.
        let wg = sup.connect_profile(&mcp, "home-wg").await.unwrap();
        assert_eq!(wg.status, TunnelStatus::Healthy);

        // work-forti requires approval.
        let err = sup.connect_profile(&mcp, "work-forti").await.unwrap_err();
        assert!(matches!(err, SupervisorError::ApprovalRequired(_)));

        let audit = sup.store().recent_audit(10).unwrap();
        assert!(audit.iter().any(|a| {
            a.actor == "mcp:agent-test"
                && a.target == "work-forti"
                && a.approval_status == ApprovalStatus::Denied
        }));
    }

    #[tokio::test]
    async fn manages_ephemeral_rules_and_explains_routes_with_policy_and_ttl() {
        let (sup, _) = build_mock_supervisor();
        let mcp = Actor::Mcp("agent-test".to_string());

        // Static route matches work-forti.
        let before = sup.explain_route("api.corp.internal").unwrap();
        assert_eq!(before.target_profile, "work-forti");

        // MCP add_rule requires approval per config.example.toml.
        let mcp_err = sup
            .add_ephemeral_rule(&mcp, "*.corp.internal", "home-wg", 15)
            .await
            .unwrap_err();
        assert!(matches!(mcp_err, SupervisorError::ApprovalRequired(_)));

        // TTL > 60 min is rejected even for CLI.
        let ttl_err = sup
            .add_ephemeral_rule(&Actor::Cli, "*.corp.internal", "home-wg", 61)
            .await
            .unwrap_err();
        assert!(matches!(ttl_err, SupervisorError::Policy(_)));

        // CLI adds valid 15-minute override -> explain_route immediately switches to home-wg.
        let rule = sup
            .add_ephemeral_rule(&Actor::Cli, "*.corp.internal", "home-wg", 15)
            .await
            .unwrap();
        let during = sup.explain_route("api.corp.internal").unwrap();
        assert_eq!(during.target_profile, "home-wg");
        assert_eq!(during.rule_ref.as_deref(), Some(rule.rule_id.as_str()));

        let routes = sup.list_routes().unwrap();
        assert_eq!(routes.ephemeral_rules.len(), 1);
        assert_eq!(routes.static_routes.len(), 2);

        // Removing the rule restores the static route.
        sup.remove_ephemeral_rule(&Actor::Cli, &rule.rule_id)
            .await
            .unwrap();
        let after = sup.explain_route("api.corp.internal").unwrap();
        assert_eq!(after.target_profile, "work-forti");
    }
}
