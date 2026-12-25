mod client;
mod doctor;
mod exec;
mod init;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;
use vpnproxy_core::config::{Config, default_config_path};
use vpnproxy_core::ipc::ProfileSnapshot;

use crate::client::IpcClient;
use crate::doctor::run_doctor;
use crate::exec::{ShellFlavor, format_shell_exports, run_exec};
use crate::init::run_init;

#[derive(Debug, Parser)]
#[command(
    name = "vpnproxy",
    version,
    about = "Run WireGuard, NetBird, OpenVPN, and Fortinet behind local SOCKS5h proxies"
)]
struct Cli {
    /// Path to config.toml (defaults to ~/.config/vpnproxy/config.toml)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Sh,
    Fish,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a starter config.toml with 0600 permissions
    Init {
        /// Overwrite an existing config.toml
        #[arg(long)]
        force: bool,
    },
    /// Check host tools, rootless container runtime, and GUI prerequisites
    Doctor {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate config.toml and report any security or schema issues
    Validate {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Start the unprivileged control-plane daemon
    Daemon,
    /// Show daemon state and all configured tunnels
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Connect a configured tunnel profile
    #[command(alias = "connect")]
    Up {
        /// Profile ID from config.toml
        profile: String,
    },
    /// Disconnect a running tunnel profile
    #[command(alias = "disconnect")]
    Down {
        /// Profile ID from config.toml
        profile: String,
    },
    /// Stop and start a tunnel profile cleanly
    Restart {
        /// Profile ID from config.toml
        profile: String,
    },
    /// Print shell export statements using socks5h:// for a profile
    Env {
        /// Profile ID from config.toml
        profile: String,
        /// Target shell syntax
        #[arg(long, value_enum, default_value_t = ShellArg::Sh)]
        shell: ShellArg,
        /// Print exports without connecting the profile first
        #[arg(long)]
        no_start: bool,
    },
    /// Show redacted recent logs for a profile
    Logs {
        /// Profile ID from config.toml
        profile: String,
        /// Number of recent lines to show
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a command with ALL_PROXY/HTTP_PROXY/HTTPS_PROXY set to a profile's socks5h:// endpoint
    Exec {
        /// Profile ID from config.toml
        #[arg(short, long)]
        profile: String,
        /// Command and arguments to execute (after --)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Shorthand for `exec --profile <PROFILE> -- <COMMAND...>`
    Run {
        /// Profile ID from config.toml
        profile: String,
        /// Command and arguments to execute (after --)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let cfg_path = cli.config.clone().unwrap_or_else(default_config_path);

    match cli.command {
        Commands::Init { force } => {
            run_init(cli.config.as_deref(), force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor { json } => {
            run_doctor(cli.config.as_deref(), json);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Validate { json } => {
            let cfg = load_config_with_hint(&cfg_path)?;
            if json {
                let summary = serde_json::json!({
                    "valid": true,
                    "config_path": cfg_path.display().to_string(),
                    "schema_version": cfg.schema_version,
                    "profiles": cfg.profiles.len(),
                    "routes": cfg.routes.len(),
                    "allowed_bind_cidrs": cfg.security.allowed_bind_cidrs,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Config is valid: {} ({} profiles, {} routes, bind scope {}).",
                    cfg_path.display(),
                    cfg.profiles.len(),
                    cfg.routes.len(),
                    cfg.security.allowed_bind_cidrs.join(", ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Daemon => {
            let cfg = load_config_with_hint(&cfg_path)?;
            init_tracing(&cfg.daemon.log_level);
            vpnproxy_daemon::server::run_daemon(cfg).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status { json } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            match client.ping().await {
                Ok(info) => {
                    let profiles = client.list_profiles().await?;
                    if json {
                        let out = serde_json::json!({
                            "daemon_running": true,
                            "daemon": info,
                            "profiles": profiles,
                        });
                        println!("{}", serde_json::to_string_pretty(&out)?);
                    } else {
                        println!(
                            "Daemon running (pid {}, socket {}, localhost only)",
                            info.pid, info.socket_path
                        );
                        print_profiles_table(&profiles);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(err) => {
                    if json {
                        let out = serde_json::json!({
                            "daemon_running": false,
                            "socket_path": client.socket_path().display().to_string(),
                            "error": err.to_string(),
                        });
                        println!("{}", serde_json::to_string_pretty(&out)?);
                        Ok(ExitCode::from(1))
                    } else {
                        Err(err)
                    }
                }
            }
        }
        Commands::Up { profile } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let snap = client.connect_profile(&profile).await?;
            let url = snap.proxy_url.as_deref().unwrap_or("-");
            println!("Connected {} ({}) -> {}", snap.id, snap.kind, url);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Down { profile } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let snap = client.disconnect_profile(&profile).await?;
            println!("Disconnected {} (status: {})", snap.id, snap.status);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Restart { profile } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let snap = client.restart_profile(&profile).await?;
            let url = snap.proxy_url.as_deref().unwrap_or("-");
            println!("Restarted {} -> {}", snap.id, url);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Env {
            profile,
            shell,
            no_start,
        } => {
            let proxy_url = if no_start {
                let cfg = load_config_with_hint(&cfg_path)?;
                let found = cfg.profile(&profile).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Profile '{profile}' is not in {}.\nFix: run `vpnproxy status` to check profile names.",
                        cfg_path.display()
                    )
                })?;
                format!("socks5h://127.0.0.1:{}", found.dedicated_socks_port)
            } else {
                let client = IpcClient::from_config_or_default(cli.config.as_deref());
                let snap = client.connect_profile(&profile).await?;
                snap.proxy_url.ok_or_else(|| {
                    anyhow::anyhow!("Profile '{profile}' did not return a proxy URL.")
                })?
            };

            let flavor = match shell {
                ShellArg::Sh => ShellFlavor::Sh,
                ShellArg::Fish => ShellFlavor::Fish,
            };
            let existing_no_proxy = std::env::var("NO_PROXY")
                .ok()
                .or_else(|| std::env::var("no_proxy").ok());
            println!(
                "{}",
                format_shell_exports(&proxy_url, flavor, existing_no_proxy.as_deref())
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Logs {
            profile,
            lines,
            json,
        } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let payload = client.get_logs(&profile, lines).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if payload.entries.is_empty() {
                println!("No log lines recorded yet for '{}'.", payload.profile_id);
            } else {
                for entry in payload.entries {
                    println!(
                        "{} [{:?}] {}",
                        entry.timestamp.format("%H:%M:%S"),
                        entry.stream,
                        entry.message
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Exec { profile, command } | Commands::Run { profile, command } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let code = run_exec(&client, &profile, &command).await?;
            Ok(ExitCode::from(code as u8))
        }
    }
}

fn load_config_with_hint(path: &Path) -> Result<Config> {
    if !path.is_file() {
        anyhow::bail!(
            "Config file not found at '{}'.\nFix: create one with `vpnproxy init` or pass `--config <path>`.",
            path.display()
        );
    }
    Ok(Config::load(path)?)
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("vpnproxy={level},info")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

fn print_profiles_table(profiles: &[ProfileSnapshot]) {
    if profiles.is_empty() {
        println!("No profiles configured yet.");
        return;
    }

    println!(
        "\n{:<16} {:<13} {:<10} {:<26} LATENCY",
        "PROFILE", "TYPE", "STATUS", "PROXY"
    );
    for p in profiles {
        let proxy = p
            .proxy_url
            .clone()
            .unwrap_or_else(|| format!("socks5h://127.0.0.1:{} (idle)", p.dedicated_socks_port));
        let latency = p
            .latency_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{:<16} {:<13} {:<10} {:<26} {}",
            p.id, p.kind, p.status, proxy, latency
        );
        if let Some(err) = &p.last_error {
            println!("  last error: {err}");
        }
    }
}
