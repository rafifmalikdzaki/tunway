use std::path::Path;
use std::process::Command;

use serde::Serialize;
use vpnproxy_core::config::{Config, default_config_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Missing,
    Optional,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub area: &'static str,
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

pub fn run_doctor(config_path: Option<&Path>, json_output: bool) {
    let cfg_path = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_config_path);

    let mut checks = Vec::new();

    // Runtime dir check
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) if !dir.trim().is_empty() => checks.push(DoctorCheck {
            area: "Core",
            name: "XDG_RUNTIME_DIR",
            status: CheckStatus::Ok,
            detail: dir,
            fix: None,
        }),
        _ => checks.push(DoctorCheck {
            area: "Core",
            name: "XDG_RUNTIME_DIR",
            status: CheckStatus::Optional,
            detail: "not set (will fall back to /run/user/<uid>)".to_string(),
            fix: Some("set XDG_RUNTIME_DIR or daemon.socket_path in config.toml".to_string()),
        }),
    }

    // Config file check
    if cfg_path.is_file() {
        match Config::load(&cfg_path) {
            Ok(cfg) => checks.push(DoctorCheck {
                area: "Core",
                name: "config.toml",
                status: CheckStatus::Ok,
                detail: format!(
                    "{} ({} profiles, {} routes)",
                    cfg_path.display(),
                    cfg.profiles.len(),
                    cfg.routes.len()
                ),
                fix: None,
            }),
            Err(err) => checks.push(DoctorCheck {
                area: "Core",
                name: "config.toml",
                status: CheckStatus::Missing,
                detail: format!("invalid config at {}: {err}", cfg_path.display()),
                fix: Some(format!(
                    "run `vpnproxy validate --config {}` and fix the reported fields",
                    cfg_path.display()
                )),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            area: "Core",
            name: "config.toml",
            status: CheckStatus::Optional,
            detail: format!("not created yet ({})", cfg_path.display()),
            fix: Some("run `vpnproxy init` to create a starter config".to_string()),
        });
    }

    checks.push(check_binary(
        "WireGuard",
        "wireproxy",
        &["--version"],
        false,
        "install wireproxy (rootless WireGuard SOCKS5 adapter)",
    ));
    checks.push(check_binary(
        "NetBird",
        "netbird",
        &["version"],
        true,
        "install netbird for userspace netstack profiles (Slice 3)",
    ));
    checks.push(check_podman());
    checks.push(check_binary(
        "Containers",
        "docker",
        &["--version"],
        true,
        "optional fallback when rootless podman is unavailable",
    ));
    checks.push(check_binary(
        "OpenVPN",
        "openvpn",
        &["--version"],
        true,
        "optional on host; Slice 3 runs OpenVPN inside rootless containers",
    ));
    checks.push(check_binary(
        "Fortinet",
        "openfortivpn",
        &["--version"],
        true,
        "optional on host; Slice 3 runs openfortivpn inside rootless containers",
    ));
    checks.push(check_binary(
        "Router",
        "sing-box",
        &["version"],
        true,
        "install sing-box before Slice 2 unified routing",
    ));
    checks.push(check_binary(
        "Secrets",
        "secret-tool",
        &["--version"],
        true,
        "install libsecret for OS keyring integration",
    ));
    checks.push(check_binary(
        "Secrets",
        "pass",
        &["--version"],
        true,
        "optional password-store backend for pass:// references",
    ));
    checks.push(check_binary(
        "GUI",
        "pnpm",
        &["--version"],
        true,
        "install pnpm to build and run the Tauri desktop app",
    ));
    checks.push(check_pkg_config(
        "GUI",
        "webkit2gtk-4.1",
        "install webkit2gtk-4.1 for Tauri v2 desktop builds",
    ));

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&checks).expect("serialize doctor checks")
        );
        return;
    }

    println!("{:<12} {:<16} {:<9} DETAIL", "AREA", "CHECK", "STATUS");
    for check in &checks {
        let label = match check.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Missing => "missing",
            CheckStatus::Optional => "optional",
        };
        println!(
            "{:<12} {:<16} {:<9} {}",
            check.area, check.name, label, check.detail
        );
        if let Some(fix) = &check.fix {
            println!("{:<12} {:<16} {:<9} fix: {}", "", "", "", fix);
        }
    }
}

fn check_binary(
    area: &'static str,
    bin: &'static str,
    args: &[&str],
    optional: bool,
    fix_hint: &str,
) -> DoctorCheck {
    match Command::new(bin).args(args).output() {
        Ok(out) => {
            let text = if !out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stdout).into_owned()
            } else {
                String::from_utf8_lossy(&out.stderr).into_owned()
            };
            let first_line = text
                .lines()
                .map(str::trim)
                .find(|l| {
                    !l.is_empty()
                        && !l.chars().all(|c| c == '=' || c == '-' || c == '_')
                        && !l.to_ascii_lowercase().starts_with("usage:")
                })
                .unwrap_or("installed")
                .to_string();
            DoctorCheck {
                area,
                name: bin,
                status: CheckStatus::Ok,
                detail: first_line,
                fix: None,
            }
        }
        Err(_) => DoctorCheck {
            area,
            name: bin,
            status: if optional {
                CheckStatus::Optional
            } else {
                CheckStatus::Missing
            },
            detail: "not found on PATH".to_string(),
            fix: Some(fix_hint.to_string()),
        },
    }
}

fn check_podman() -> DoctorCheck {
    match Command::new("podman").arg("--version").output() {
        Ok(out) => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let rootless = Command::new("podman")
                .args(["info", "--format", "{{.Host.Security.Rootless}}"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
            let detail = if rootless {
                format!("{ver} (rootless verified)")
            } else {
                format!("{ver} (rootless unverified)")
            };
            DoctorCheck {
                area: "Containers",
                name: "podman",
                status: CheckStatus::Ok,
                detail,
                fix: None,
            }
        }
        Err(_) => DoctorCheck {
            area: "Containers",
            name: "podman",
            status: CheckStatus::Optional,
            detail: "not found on PATH".to_string(),
            fix: Some(
                "install rootless podman for isolated OpenVPN/Fortinet containers".to_string(),
            ),
        },
    }
}

fn check_pkg_config(area: &'static str, pkg: &'static str, fix_hint: &str) -> DoctorCheck {
    match Command::new("pkg-config")
        .args(["--modversion", pkg])
        .output()
    {
        Ok(out) if out.status.success() => DoctorCheck {
            area,
            name: pkg,
            status: CheckStatus::Ok,
            detail: String::from_utf8_lossy(&out.stdout).trim().to_string(),
            fix: None,
        },
        _ => DoctorCheck {
            area,
            name: pkg,
            status: CheckStatus::Optional,
            detail: "not found via pkg-config".to_string(),
            fix: Some(fix_hint.to_string()),
        },
    }
}
