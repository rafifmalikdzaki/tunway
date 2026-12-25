use std::collections::HashMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

use tunway_core::adapter::{
    AdapterError, AdapterHandle, AuthChallenge, HealthReport, ProxyEndpoint, RestartPolicy,
    RuntimeId, StartContext, TunnelAdapter, TunnelStatus,
};
use tunway_core::config::{AuthConfig, ContainerRuntime, OtpMode, ProfileType};
use tunway_core::redactor::LogStream;
use tunway_core::secret::SecretValue;

use crate::container::{
    ContainerRunSpec, VolumeMount, build_container_run_args, detect_container_runtime,
    stop_container,
};
use crate::process::{EphemeralRuntimeFile, SupervisedChild, spawn_supervised_command};
use crate::secrets::resolve_secret_ref;

pub const DEFAULT_OPENFORTIVPN_IMAGE: &str = "tunway-openfortivpn:latest";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_GRACE: Duration = Duration::from_secs(3);

struct ActiveForti {
    container_name: String,
    child: SupervisedChild,
    _config_file: EphemeralRuntimeFile,
}

/// Rootless containerized FortiVPN (`openfortivpn`) adapter with interactive OTP/SAML
/// `AuthCallback` support and `0600` ephemeral config passing (zero credentials in argv).
pub struct OpenFortiVpnAdapter {
    profile_id: String,
    runtime_pref: ContainerRuntime,
    image: String,
    sessions: Mutex<HashMap<String, ActiveForti>>,
}

impl OpenFortiVpnAdapter {
    pub fn new(profile_id: impl Into<String>, runtime_pref: ContainerRuntime) -> Self {
        Self {
            profile_id: profile_id.into(),
            runtime_pref,
            image: DEFAULT_OPENFORTIVPN_IMAGE.to_string(),
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

/// Parses `host:port` (defaulting to port `443`) and renders an `openfortivpn`
/// config file suitable for `0600` ephemeral mounting.
pub fn render_openfortivpn_config(
    auth: &AuthConfig,
    password: &SecretValue,
    otp: Option<&SecretValue>,
    saml_cookie: Option<&SecretValue>,
) -> String {
    let (host, port) = split_host_port(&auth.host);
    let mut out = format!("host = {host}\nport = {port}\n");

    if let Some(cookie) = saml_cookie {
        out.push_str(&format!("cookie = {}\n", cookie.expose()));
    } else {
        out.push_str(&format!("username = {}\n", auth.username));
        out.push_str(&format!("password = {}\n", password.expose()));
        if let Some(code) = otp {
            out.push_str(&format!("otp = {}\n", code.expose()));
        }
    }

    out.push_str("set-dns = 0\nset-routes = 1\n");
    out
}

fn split_host_port(raw: &str) -> (&str, u16) {
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, port);
    }
    (raw, 443)
}

#[async_trait]
impl TunnelAdapter for OpenFortiVpnAdapter {
    fn profile_id(&self) -> &str {
        &self.profile_id
    }

    fn kind(&self) -> ProfileType {
        ProfileType::OpenFortiVpn
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::InPlace
    }

    async fn start(&self, ctx: &StartContext) -> Result<AdapterHandle, AdapterError> {
        let endpoint = ProxyEndpoint::localhost_socks5h(ctx.profile.dedicated_socks_port);
        endpoint.ensure_allowed(&ctx.allowed_bind_cidrs)?;

        let auth = ctx
            .profile
            .auth
            .as_ref()
            .ok_or_else(|| AdapterError::InvalidConfig {
                profile_id: self.profile_id.clone(),
                detail: "openfortivpn profiles require a [profiles.auth] block".to_string(),
            })?;

        let password = resolve_secret_ref(&auth.password_ref)
            .await
            .map_err(|err| AdapterError::AuthFailed {
                profile_id: self.profile_id.clone(),
                detail: err.to_string(),
            })?;
        ctx.redactor.register_literal_secret(&password);

        // Resolve interactive OTP / SAML callback before launching container.
        let mut otp_secret: Option<SecretValue> = None;
        let mut saml_cookie: Option<SecretValue> = None;

        match auth.otp_mode {
            OtpMode::None => {}
            OtpMode::Prompt | OtpMode::TotpKeyring => {
                let cb = ctx.auth_callback.as_ref().ok_or_else(|| {
                    AdapterError::AuthFailed {
                        profile_id: self.profile_id.clone(),
                        detail: format!(
                            "profile '{}' requires an interactive OTP code (otp_mode = {:?}) but no auth callback was attached",
                            self.profile_id, auth.otp_mode
                        ),
                    }
                })?;
                let otp = cb
                    .resolve(AuthChallenge::OtpPrompt {
                        profile_id: self.profile_id.clone(),
                        prompt: format!(
                            "Enter 2FA/OTP code for {} ({})",
                            self.profile_id, auth.host
                        ),
                    })
                    .await?;
                ctx.redactor.register_literal_secret(&otp);
                otp_secret = Some(otp);
            }
            OtpMode::SamlBrowser => {
                let cb = ctx.auth_callback.as_ref().ok_or_else(|| {
                    AdapterError::AuthFailed {
                        profile_id: self.profile_id.clone(),
                        detail: format!(
                            "profile '{}' requires SAML browser authentication (otp_mode = saml_browser) but no auth callback was attached",
                            self.profile_id
                        ),
                    }
                })?;
                let cookie = cb
                    .resolve(AuthChallenge::SamlBrowser {
                        profile_id: self.profile_id.clone(),
                        auth_url: format!("https://{}/remote/saml/start", auth.host),
                    })
                    .await?;
                ctx.redactor.register_literal_secret(&cookie);
                saml_cookie = Some(cookie);
            }
        }

        let runtime = detect_container_runtime(self.runtime_pref)?;
        let rendered_cfg =
            render_openfortivpn_config(auth, &password, otp_secret.as_ref(), saml_cookie.as_ref());
        let config_file = EphemeralRuntimeFile::write(
            &format!("{}-forti", self.profile_id),
            rendered_cfg.as_bytes(),
        )
        .map_err(|err| AdapterError::Runtime {
            profile_id: self.profile_id.clone(),
            detail: format!("could not write ephemeral openfortivpn config: {err}"),
        })?;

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
            mounts: vec![VolumeMount {
                host_path: config_file.path().to_path_buf(),
                container_path: "/run/tunway/forti.conf".to_string(),
                read_only: true,
            }],
            command_args: vec!["--config".to_string(), "/run/tunway/forti.conf".to_string()],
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
                    detail: "openfortivpn container exited before opening the local SOCKS5 port; inspect logs with `tunway logs`"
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
                    "timed out waiting for openfortivpn container SOCKS5 listener on {}",
                    endpoint.bind_addr
                ),
            });
        }

        let session_id = Uuid::new_v4().to_string();
        ctx.logs.push(
            LogStream::System,
            &format!(
                "openfortivpn container '{}' ready on {}",
                container_name,
                endpoint.url()
            ),
        );

        self.sessions.lock().await.insert(
            session_id.clone(),
            ActiveForti {
                container_name: container_name.clone(),
                child: supervised,
                _config_file: config_file,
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
                detail: Some("openfortivpn container session is not active".to_string()),
            });
        };
        if !active.child.is_running() {
            return Ok(HealthReport {
                status: TunnelStatus::Stopped,
                latency_ms: None,
                detail: Some("openfortivpn container exited unexpectedly".to_string()),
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
                detail: Some(format!(
                    "local openfortivpn SOCKS5 listener unreachable: {err}"
                )),
            }),
            Err(_) => Ok(HealthReport {
                status: TunnelStatus::Degraded,
                latency_ms: None,
                detail: Some("timed out probing local openfortivpn SOCKS5 listener".to_string()),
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

    #[test]
    fn renders_openfortivpn_config_for_password_otp_and_saml() {
        let auth = AuthConfig {
            host: "vpn.corp.example:8443".to_string(),
            username: "alice@corp.example".to_string(),
            password_ref: "env://FORTI_PASS".to_string(),
            otp_mode: OtpMode::Prompt,
        };
        let pass = SecretValue::new("hunter2");
        let otp = SecretValue::new("654321");

        let rendered = render_openfortivpn_config(&auth, &pass, Some(&otp), None);
        assert!(rendered.contains("host = vpn.corp.example\n"));
        assert!(rendered.contains("port = 8443\n"));
        assert!(rendered.contains("username = alice@corp.example\n"));
        assert!(rendered.contains("password = hunter2\n"));
        assert!(rendered.contains("otp = 654321\n"));

        let cookie = SecretValue::new("SVPNCOOKIE_TEST_VAL");
        let saml = render_openfortivpn_config(&auth, &pass, None, Some(&cookie));
        assert!(saml.contains("cookie = SVPNCOOKIE_TEST_VAL\n"));
        assert!(!saml.contains("password ="));
    }

    #[tokio::test]
    async fn requires_auth_callback_when_otp_mode_is_prompt() {
        let key = "TUNWAY_TEST_FORTI_PASS";
        // SAFETY: isolated test-only env variable name.
        unsafe { std::env::set_var(key, "secret-pass") };

        let adapter = OpenFortiVpnAdapter::new("work-forti", ContainerRuntime::Auto);
        let redactor = Arc::new(LogRedactor::with_defaults());
        let ctx = StartContext {
            profile: ProfileConfig {
                id: "work-forti".to_string(),
                kind: ProfileType::OpenFortiVpn,
                isolation: IsolationMode::Container,
                config_path: None,
                dedicated_socks_port: 1082,
                auto_start: false,
                auth: Some(AuthConfig {
                    host: "vpn.corp.example:443".to_string(),
                    username: "alice".to_string(),
                    password_ref: format!("env://{key}"),
                    otp_mode: OtpMode::Prompt,
                }),
                healthcheck: None,
                env: BTreeMap::new(),
            },
            allowed_bind_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            logs: LogRingBuffer::new(16, Arc::clone(&redactor)),
            redactor,
            auth_callback: None,
        };

        let err = adapter.start(&ctx).await.unwrap_err();
        unsafe { std::env::remove_var(key) };
        assert!(matches!(err, AdapterError::AuthFailed { .. }));
    }
}
