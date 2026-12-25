use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

use tunway_adapters::process::{EphemeralRuntimeFile, SupervisedChild, spawn_supervised_command};
use tunway_core::config::Config;
use tunway_core::redactor::{LogRedactor, LogRingBuffer, LogStream};
use tunway_core::secret::SecretValue;
use tunway_core::state::EphemeralRuleRecord;

use crate::RouterError;
use crate::compiler::{compile_sing_box_config, parse_and_check_addr};

const STOP_GRACE: Duration = Duration::from_secs(2);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(3);

/// Generates a 256-bit CSPRNG per-boot Bearer token wrapped in `SecretValue`.
pub fn generate_csprng_token() -> SecretValue {
    #[cfg(unix)]
    {
        use std::fs::File;
        use std::io::Read;

        if let Ok(mut f) = File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf).is_ok() {
                let mut hex = String::with_capacity(64);
                for byte in buf {
                    hex.push_str(&format!("{byte:02x}"));
                }
                return SecretValue::new(hex);
            }
        }
    }

    // Fallback to OS-backed v4 UUIDs (122 bits each -> 244 bits).
    SecretValue::new(format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
    ReloadedViaClashApi,
    ConfigUpdatedRouterNotRunning,
}

/// Manages the optional `sing-box` child process and its per-boot CSPRNG Bearer-token
/// Clash API hot-reload lifecycle.
pub struct RouterController {
    config: Config,
    control_token: SecretValue,
    logs: LogRingBuffer,
    state: Mutex<RouterRuntimeState>,
}

struct RouterRuntimeState {
    child: Option<SupervisedChild>,
    config_file: Option<EphemeralRuntimeFile>,
}

impl RouterController {
    pub fn new(config: Config, redactor: Arc<LogRedactor>) -> Self {
        let control_token = generate_csprng_token();
        redactor.register_literal_secret(&control_token);
        let logs = LogRingBuffer::new(250, redactor);
        Self {
            config,
            control_token,
            logs,
            state: Mutex::new(RouterRuntimeState {
                child: None,
                config_file: None,
            }),
        }
    }

    /// Compiles the initial `sing-box` config and spawns `sing-box` if installed on `PATH`.
    /// Returns `Ok(false)` cleanly when `sing-box` is not installed so per-profile proxies
    /// and the PAC HTTP server continue working.
    pub async fn start_if_available(
        &self,
        ephemeral_rules: &[EphemeralRuleRecord],
    ) -> Result<bool, RouterError> {
        let compiled = compile_sing_box_config(
            &self.config,
            ephemeral_rules,
            &self.control_token,
            Utc::now(),
        )?;
        let rendered = serde_json::to_string_pretty(&compiled)?;

        let config_file = EphemeralRuntimeFile::write("sing-box-config", rendered.as_bytes())?;

        let mut cmd = Command::new("sing-box");
        cmd.arg("run").arg("-c").arg(config_file.path());

        match spawn_supervised_command(&mut cmd, self.logs.clone()) {
            Ok(child) => {
                info!(
                    pid = child.pid,
                    mixed_listen = %self.config.router.mixed_listen,
                    control_api = %self.config.router.control_api,
                    "sing-box unified router started"
                );
                let mut state = self.state.lock().await;
                state.child = Some(child);
                state.config_file = Some(config_file);
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                info!(
                    "sing-box binary not found on PATH; unified mixed listener disabled (per-profile SOCKS5h and proxy.pac remain active)"
                );
                self.logs.push(
                    LogStream::System,
                    "sing-box not installed; install sing-box to enable unified router on mixed_listen",
                );
                let mut state = self.state.lock().await;
                state.config_file = Some(config_file);
                Ok(false)
            }
            Err(err) => Err(RouterError::Io(err)),
        }
    }

    /// Recompiles `sing-box` config to a `0600` file and hot-reloads via the localhost
    /// Clash API with the per-boot CSPRNG Bearer token when `sing-box` is running.
    pub async fn reload(
        &self,
        ephemeral_rules: &[EphemeralRuleRecord],
    ) -> Result<ReloadOutcome, RouterError> {
        let compiled = compile_sing_box_config(
            &self.config,
            ephemeral_rules,
            &self.control_token,
            Utc::now(),
        )?;
        let rendered = serde_json::to_string_pretty(&compiled)?;

        let new_file = EphemeralRuntimeFile::write("sing-box-config", rendered.as_bytes())?;

        let mut state = self.state.lock().await;
        let running = state
            .child
            .as_mut()
            .map(SupervisedChild::is_running)
            .unwrap_or(false);

        if !running {
            state.child = None;
            state.config_file = Some(new_file);
            return Ok(ReloadOutcome::ConfigUpdatedRouterNotRunning);
        }

        let allowed = self.config.allowed_bind_cidrs();
        let control_addr = parse_and_check_addr(
            "router.control_api",
            &self.config.router.control_api,
            &allowed,
        )?;

        send_clash_reload(control_addr, &self.control_token, new_file.path()).await?;
        state.config_file = Some(new_file);
        info!("reloaded sing-box routing rules via authenticated Clash API");
        Ok(ReloadOutcome::ReloadedViaClashApi)
    }

    pub async fn is_running(&self) -> bool {
        let mut state = self.state.lock().await;
        state
            .child
            .as_mut()
            .map(SupervisedChild::is_running)
            .unwrap_or(false)
    }

    pub async fn stop(&self) {
        let mut state = self.state.lock().await;
        if let Some(mut child) = state.child.take() {
            child.terminate(STOP_GRACE).await;
        }
        state.config_file = None;
    }
}

/// Sends an authenticated `PUT /configs?force=true` request to the localhost Clash API.
pub async fn send_clash_reload(
    control_api: SocketAddr,
    token: &SecretValue,
    config_path: &Path,
) -> Result<(), RouterError> {
    let body = serde_json::to_string(&json!({
        "path": config_path.display().to_string()
    }))?;

    let request = format!(
        "PUT /configs?force=true HTTP/1.1\r\n\
         Host: {control_api}\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        token.expose(),
        body.len()
    );

    let mut stream = tokio::time::timeout(RELOAD_TIMEOUT, TcpStream::connect(control_api))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out connecting to Clash control API",
            )
        })??;

    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut response = String::new();
    let _ = tokio::time::timeout(RELOAD_TIMEOUT, stream.read_to_string(&mut response)).await;

    let status_line = response.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    if (200..300).contains(&status_code) {
        Ok(())
    } else {
        warn!(status_code, "sing-box Clash API rejected reload request");
        Err(RouterError::ReloadFailed {
            status: status_code,
            detail: status_line.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn generates_64_char_unique_csprng_tokens() {
        let a = generate_csprng_token();
        let b = generate_csprng_token();
        assert_eq!(a.expose().len(), 64);
        assert_eq!(b.expose().len(), 64);
        assert_ne!(a.expose(), b.expose());
        assert_eq!(format!("{a:?}"), "[REDACTED]");
    }

    #[tokio::test]
    async fn clash_reload_sends_bearer_token_and_config_path() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = SecretValue::new("test-bearer-token-xyz");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let authorized = req.contains("Authorization: Bearer test-bearer-token-xyz");
            let resp = if authorized {
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("sing-box.json");
        send_clash_reload(addr, &token, &cfg_path).await.unwrap();

        let captured = server.await.unwrap();
        assert!(captured.starts_with("PUT /configs?force=true HTTP/1.1"));
        assert!(captured.contains("Authorization: Bearer test-bearer-token-xyz"));
        assert!(captured.contains(&cfg_path.display().to_string()));
    }
}
