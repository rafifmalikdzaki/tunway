use std::collections::BTreeMap;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::client::IpcClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellFlavor {
    Sh,
    Fish,
}

/// Builds proxy environment variables strictly using `socks5h://` so DNS resolves remotely.
pub fn build_proxy_env(
    proxy_url: &str,
    existing_no_proxy: Option<&str>,
) -> BTreeMap<&'static str, String> {
    assert!(
        proxy_url.starts_with("socks5h://"),
        "proxy URL must use socks5h:// to prevent DNS leaks (got '{proxy_url}')"
    );

    let mut no_proxy_items: Vec<String> = existing_no_proxy
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    for required in ["localhost", "127.0.0.1", "::1"] {
        if !no_proxy_items.iter().any(|item| item == required) {
            no_proxy_items.push(required.to_string());
        }
    }
    let no_proxy = no_proxy_items.join(",");

    let mut vars = BTreeMap::new();
    vars.insert("ALL_PROXY", proxy_url.to_string());
    vars.insert("all_proxy", proxy_url.to_string());
    vars.insert("HTTP_PROXY", proxy_url.to_string());
    vars.insert("http_proxy", proxy_url.to_string());
    vars.insert("HTTPS_PROXY", proxy_url.to_string());
    vars.insert("https_proxy", proxy_url.to_string());
    vars.insert("NO_PROXY", no_proxy.clone());
    vars.insert("no_proxy", no_proxy);
    vars
}

pub fn format_shell_exports(
    proxy_url: &str,
    shell: ShellFlavor,
    existing_no_proxy: Option<&str>,
) -> String {
    let vars = build_proxy_env(proxy_url, existing_no_proxy);
    vars.into_iter()
        .map(|(k, v)| match shell {
            ShellFlavor::Sh => format!("export {k}='{v}'"),
            ShellFlavor::Fish => format!("set -gx {k} '{v}'"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Ensures `profile_id` is connected through the daemon, injects `socks5h://` proxy env vars,
/// runs `command`, and returns the child's exit code.
pub async fn run_exec(client: &IpcClient, profile_id: &str, command: &[String]) -> Result<i32> {
    let (program, args) = command.split_first().ok_or_else(|| {
        anyhow::anyhow!("No command provided.\nFix: pass a command after `--`, e.g. `vpnproxy run {profile_id} -- curl https://internal.corp`.")
    })?;

    let snapshot = client.connect_profile(profile_id).await?;
    let proxy_url = snapshot.proxy_url.ok_or_else(|| {
        anyhow::anyhow!(
            "Profile '{profile_id}' connected without a local proxy URL.\nFix: check `vpnproxy status`."
        )
    })?;

    if !proxy_url.starts_with("socks5h://") {
        bail!("Refusing to run with non-remote-DNS proxy URL '{proxy_url}' (must use socks5h://).");
    }

    let existing_no_proxy = std::env::var("NO_PROXY")
        .ok()
        .or_else(|| std::env::var("no_proxy").ok());
    let env_vars = build_proxy_env(&proxy_url, existing_no_proxy.as_deref());

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in env_vars {
        cmd.env(k, v);
    }

    let status = cmd
        .status()
        .await
        .with_context(|| format!("could not launch '{program}'"))?;

    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::sync::watch;
    use vpnproxy_core::adapter::TunnelAdapter;
    use vpnproxy_core::config::Config;
    use vpnproxy_core::mock_adapter::MockAdapter;
    use vpnproxy_core::state::StateStore;
    use vpnproxy_daemon::server::run_ipc_server;
    use vpnproxy_daemon::supervisor::TunnelSupervisor;

    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[test]
    fn shell_exports_use_socks5h_and_preserve_no_proxy() {
        let sh = format_shell_exports(
            "socks5h://127.0.0.1:1083",
            ShellFlavor::Sh,
            Some("corp.local"),
        );
        assert!(sh.contains("export ALL_PROXY='socks5h://127.0.0.1:1083'"));
        assert!(sh.contains("export HTTPS_PROXY='socks5h://127.0.0.1:1083'"));
        assert!(sh.contains("export NO_PROXY='corp.local,localhost,127.0.0.1,::1'"));
        assert!(!sh.contains("socks5://"));

        let fish = format_shell_exports("socks5h://127.0.0.1:1083", ShellFlavor::Fish, None);
        assert!(fish.contains("set -gx ALL_PROXY 'socks5h://127.0.0.1:1083'"));
    }

    #[tokio::test]
    async fn exec_connects_profile_injects_socks5h_and_propagates_exit_code() {
        let dir = TempDir::new().unwrap();
        let socket_path = dir.path().join("vpnproxy.sock");
        let output_marker = dir.path().join("env.out");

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

        let supervisor = Arc::new(TunnelSupervisor::with_adapters(cfg, store, adapters).unwrap());
        let (tx, rx) = watch::channel(false);
        let srv_socket = socket_path.clone();
        let srv = tokio::spawn(async move {
            run_ipc_server(supervisor, &srv_socket, rx).await.unwrap();
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let client = IpcClient::new(socket_path);
        let script = format!(
            "printf '%s|%s' \"$ALL_PROXY\" \"$HTTPS_PROXY\" > '{}'; exit 7",
            output_marker.display()
        );
        let code = run_exec(
            &client,
            "home-wg",
            &["sh".to_string(), "-c".to_string(), script],
        )
        .await
        .unwrap();

        assert_eq!(code, 7);
        let captured = std::fs::read_to_string(&output_marker).unwrap();
        assert_eq!(
            captured,
            "socks5h://127.0.0.1:1083|socks5h://127.0.0.1:1083"
        );

        tx.send(true).unwrap();
        srv.await.unwrap();
    }
}
