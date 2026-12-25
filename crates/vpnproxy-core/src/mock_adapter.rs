use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use uuid::Uuid;

use crate::adapter::{
    AdapterError, AdapterHandle, HealthReport, ProxyEndpoint, RestartPolicy, RuntimeId,
    StartContext, TunnelAdapter, TunnelStatus,
};
use crate::config::ProfileType;
use crate::redactor::LogStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockEvent {
    Started {
        session_id: String,
    },
    Stopped {
        session_id: String,
    },
    Healthcheck {
        session_id: String,
        status: TunnelStatus,
    },
}

#[derive(Debug)]
struct MockState {
    active_session: Option<String>,
    status: TunnelStatus,
    healthcheck_calls: u64,
    events: Vec<MockEvent>,
}

/// Deterministic in-memory `TunnelAdapter` for offline rootless testing.
pub struct MockAdapter {
    profile_id: String,
    kind: ProfileType,
    restart_policy: RestartPolicy,
    latency_ms: AtomicU64,
    fail_next_start: AtomicBool,
    degrade_after_checks: AtomicU64,
    state: Mutex<MockState>,
}

impl MockAdapter {
    pub fn new(profile_id: impl Into<String>, kind: ProfileType) -> Self {
        let restart_policy = match kind {
            ProfileType::Netbird => RestartPolicy::FullProcessRestart,
            _ => RestartPolicy::InPlace,
        };
        Self {
            profile_id: profile_id.into(),
            kind,
            restart_policy,
            latency_ms: AtomicU64::new(12),
            fail_next_start: AtomicBool::new(false),
            degrade_after_checks: AtomicU64::new(0),
            state: Mutex::new(MockState {
                active_session: None,
                status: TunnelStatus::Stopped,
                healthcheck_calls: 0,
                events: Vec::new(),
            }),
        }
    }

    pub fn with_restart_policy(mut self, policy: RestartPolicy) -> Self {
        self.restart_policy = policy;
        self
    }

    pub fn set_latency_ms(&self, latency: u64) {
        self.latency_ms.store(latency, Ordering::SeqCst);
    }

    pub fn set_fail_next_start(&self, should_fail: bool) {
        self.fail_next_start.store(should_fail, Ordering::SeqCst);
    }

    /// Causes healthchecks after `n` successful checks to report `Degraded` (0 disables).
    pub fn set_degrade_after_checks(&self, n: u64) {
        self.degrade_after_checks.store(n, Ordering::SeqCst);
    }

    pub fn simulate_crash(&self) {
        let mut guard = self.state.lock().expect("mock state lock poisoned");
        guard.status = TunnelStatus::Stopped;
        guard.active_session = None;
    }

    pub fn events(&self) -> Vec<MockEvent> {
        self.state
            .lock()
            .expect("mock state lock poisoned")
            .events
            .clone()
    }
}

#[async_trait]
impl TunnelAdapter for MockAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        self.kind
    }

    fn restart_policy(&self) -> RestartPolicy {
        self.restart_policy
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        let endpoint = ProxyEndpoint::localhost_socks5h(ctx.profile.dedicated_socks_port);
        endpoint.ensure_allowed(&ctx.allowed_bind_cidrs)?;

        if self.fail_next_start.swap(false, Ordering::SeqCst) {
            ctx.logs.push(
                LogStream::Stderr,
                &format!("mock start failed for {}", self.profile_id),
            );
            return Err(AdapterError::NotReady {
                profile_id: self.profile_id.clone(),
                detail: "injected mock start failure".to_string(),
            });
        }

        let session_id = Uuid::new_v4().to_string();
        let runtime_id = RuntimeId::Mock {
            id: format!("mock-{}-{session_id}", self.profile_id),
        };

        {
            let mut guard = self.state.lock().expect("mock state lock poisoned");
            guard.active_session = Some(session_id.clone());
            guard.status = TunnelStatus::Healthy;
            guard.healthcheck_calls = 0;
            guard.events.push(MockEvent::Started {
                session_id: session_id.clone(),
            });
        }

        ctx.logs.push(
            LogStream::System,
            &format!(
                "profile '{}' started on {}",
                self.profile_id,
                endpoint.url()
            ),
        );

        Ok(AdapterHandle {
            session_id,
            profile_id: self.profile_id.clone(),
            runtime_id,
            endpoint,
        })
    }

    async fn stop(&self, handle: &AdapterHandle) -> Result<(), AdapterError> {
        let mut guard = self.state.lock().expect("mock state lock poisoned");
        if guard.active_session.as_deref() == Some(handle.session_id.as_str()) {
            guard.active_session = None;
            guard.status = TunnelStatus::Stopped;
        }
        guard.events.push(MockEvent::Stopped {
            session_id: handle.session_id.clone(),
        });
        Ok(())
    }

    async fn status(&self, handle: &AdapterHandle) -> Result<TunnelStatus, AdapterError> {
        let guard = self.state.lock().expect("mock state lock poisoned");
        if guard.active_session.as_deref() == Some(handle.session_id.as_str()) {
            Ok(guard.status)
        } else {
            Ok(TunnelStatus::Stopped)
        }
    }

    async fn healthcheck(&self, handle: &AdapterHandle) -> Result<HealthReport, AdapterError> {
        let mut guard = self.state.lock().expect("mock state lock poisoned");
        if guard.active_session.as_deref() != Some(handle.session_id.as_str()) {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("mock session is not active".to_string()),
            });
        }

        guard.healthcheck_calls += 1;
        let degrade_after = self.degrade_after_checks.load(Ordering::SeqCst);
        let status = if degrade_after > 0 && guard.healthcheck_calls > degrade_after {
            TunnelStatus::Degraded
        } else {
            TunnelStatus::Healthy
        };
        guard.status = status;
        guard.events.push(MockEvent::Healthcheck {
            session_id: handle.session_id.clone(),
            status,
        });

        Ok(HealthReport {
            status,
            latency_ms: if status == TunnelStatus::Healthy {
                Some(self.latency_ms.load(Ordering::SeqCst))
            } else {
                None
            },
            detail: if status == TunnelStatus::Degraded {
                Some("injected mock health degradation".to_string())
            } else {
                None
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::*;
    use crate::config::{IsolationMode, ProfileConfig};
    use crate::redactor::{LogRedactor, LogRingBuffer};

    fn sample_context(id: &str, kind: ProfileType, port: u16) -> StartContext {
        let redactor = Arc::new(LogRedactor::with_defaults());
        StartContext {
            profile: ProfileConfig {
                id: id.to_string(),
                kind,
                isolation: IsolationMode::Userspace,
                config_path: None,
                dedicated_socks_port: port,
                auto_start: false,
                auth: None,
                healthcheck: None,
                env: BTreeMap::new(),
            },
            allowed_bind_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            logs: LogRingBuffer::new(32, Arc::clone(&redactor)),
            redactor,
            auth_callback: None,
        }
    }

    #[tokio::test]
    async fn mock_adapter_lifecycle_and_fault_injection() {
        let adapter = MockAdapter::new("mesh-nb", ProfileType::Netbird);
        assert_eq!(adapter.restart_policy(), RestartPolicy::FullProcessRestart);

        let ctx = sample_context("mesh-nb", ProfileType::Netbird, 1084);
        adapter.set_fail_next_start(true);
        assert!(adapter.start(&ctx).await.is_err());

        let handle = adapter.start(&ctx).await.expect("second start succeeds");
        assert_eq!(
            adapter.proxy_endpoint(&handle).url(),
            "socks5h://127.0.0.1:1084"
        );
        assert_eq!(
            adapter.status(&handle).await.unwrap(),
            TunnelStatus::Healthy
        );

        adapter.set_degrade_after_checks(1);
        assert_eq!(
            adapter.healthcheck(&handle).await.unwrap().status,
            TunnelStatus::Healthy
        );
        assert_eq!(
            adapter.healthcheck(&handle).await.unwrap().status,
            TunnelStatus::Degraded
        );

        adapter.stop(&handle).await.unwrap();
        assert_eq!(
            adapter.status(&handle).await.unwrap(),
            TunnelStatus::Stopped
        );
        assert_eq!(adapter.events().len(), 4);
    }
}
