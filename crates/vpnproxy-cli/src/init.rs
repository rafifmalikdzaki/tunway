use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use vpnproxy_core::config::{Config, default_config_path};

pub fn detected_socket_path() -> String {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return format!("{}/vpnproxy.sock", runtime_dir.trim_end_matches('/'));
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        format!("/run/user/{uid}/vpnproxy.sock")
    }
    #[cfg(not(unix))]
    {
        "/run/user/1000/vpnproxy.sock".to_string()
    }
}

pub fn render_starter_config(socket_path: &str) -> String {
    format!(
        r#"schema_version = 1

[daemon]
socket_path = "{socket_path}"
log_level = "info"
state_db = "~/.local/share/vpnproxy/state.sqlite"
auto_cleanup_orphans = true

[router]
engine = "sing-box"
mixed_listen = "127.0.0.1:1080"
pac_http_listen = "127.0.0.1:1089"
control_api = "127.0.0.1:9090"
default_outbound = "direct"

[security]
require_proxy_auth = false
secret_backend = "keyring" # "keyring" | "pass" | "env"
allowed_bind_cidrs = ["127.0.0.1/32", "::1/128"]
container_runtime = "auto" # "auto" (rootless podman first) | "podman" | "docker"

[agent_mcp]
enabled = true
transport = "stdio"
read_only_default = true
allow_auto_connect = ["home-wg", "mesh-nb"]
require_approval_for = ["connect:work-forti", "add_rule", "export_config"]
redact_patterns = ["password", "token", "otp", "private_key", "cookie"]

[[profiles]]
id = "home-wg"
type = "wireguard"
isolation = "userspace"
config_path = "~/.config/vpnproxy/wg/home.conf"
dedicated_socks_port = 1083

[[profiles]]
id = "mesh-nb"
type = "netbird"
isolation = "userspace"
dedicated_socks_port = 1084

[profiles.env]
NB_USE_NETSTACK_MODE = "true"
NB_SOCKS5_LISTENER_ADDRESS = "127.0.0.1"
NB_SOCKS5_LISTENER_PORT = "1084"

[[profiles]]
id = "work-forti"
type = "openfortivpn" # alias: "fortinet"
isolation = "container"
dedicated_socks_port = 1082
auto_start = false

[profiles.auth]
host = "vpn.corp.example:443"
username = "user@corp.example"
password_ref = "keyring://vpnproxy/work-forti"
otp_mode = "prompt" # "none" | "prompt" | "totp_keyring" | "saml_browser"

[profiles.healthcheck]
url = "http://10.10.0.5/health"
interval_sec = 30
timeout_sec = 5
auto_restart = true

[[routes]]
priority = 10
match_domains = ["*.corp.internal"]
match_cidrs = ["10.10.0.0/16"]
target_profile = "work-forti"
dns_strategy = "remote"

[[routes]]
priority = 20
match_cidrs = ["100.64.0.0/10"]
target_profile = "mesh-nb"
"#
    )
}

pub fn run_init(config_path: Option<&Path>, force: bool) -> Result<PathBuf> {
    let target = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_config_path);

    if target.exists() && !force {
        bail!(
            "Config file already exists at '{}'.\nFix: pass `--force` to overwrite or edit it directly.",
            target.display()
        );
    }

    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create directory '{}'", parent.display()))?;
    }

    let socket_path = detected_socket_path();
    let content = render_starter_config(&socket_path);
    // Validate starter template before writing.
    Config::from_toml_str(&content).context("starter config failed self-validation")?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&target)
        .with_context(|| format!("could not write '{}'", target.display()))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    }

    println!(
        "Created starter config at {} (mode 0600).",
        target.display()
    );
    println!("Next steps:");
    println!("  1. Check host tools:  vpnproxy doctor");
    println!(
        "  2. Start the daemon:  vpnproxy daemon --config {}",
        target.display()
    );
    println!("  3. Check tunnels:     vpnproxy status");

    Ok(target)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn init_creates_valid_0600_config_and_refuses_accidental_overwrite() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.toml");

        run_init(Some(&cfg_path), false).unwrap();
        assert!(cfg_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = Config::load(&cfg_path).expect("starter config must validate");
        assert_eq!(loaded.schema_version, 1);
        assert_eq!(loaded.profiles.len(), 3);

        // Second call without --force fails cleanly.
        assert!(run_init(Some(&cfg_path), false).is_err());
        // With --force succeeds.
        run_init(Some(&cfg_path), true).unwrap();
    }
}
