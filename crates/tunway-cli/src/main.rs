mod client;
mod doctor;
mod exec;
mod init;
mod mcp;
mod nc;
mod tui;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;
use tunway_core::config::{Config, default_config_path};
use tunway_core::ipc::{ProfileSnapshot, RoutesPayload};
use tunway_core::route::{explain_route, sorted_static_routes};
use tunway_router::pac::render_pac_script;

use crate::client::IpcClient;
use crate::doctor::run_doctor;
use crate::exec::{ShellFlavor, format_shell_exports, run_exec};
use crate::init::run_init;
use crate::mcp::run_mcp_stdio;
use crate::nc::run_nc;
use crate::tui::run_tui;

#[derive(Debug, Parser)]
#[command(
    name = "tunway",
    version,
    about = "Run WireGuard, NetBird, OpenVPN, and Fortinet behind local SOCKS5h proxies"
)]
struct Cli {
    /// Path to config.toml (defaults to ~/.config/tunway/config.toml)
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
    /// SSH ProxyCommand helper that tunnels TCP over a profile's socks5h:// endpoint
    Nc {
        /// Profile ID to tunnel through (if omitted, resolves via route rules)
        #[arg(short, long)]
        profile: Option<String>,
        /// Target hostname or IP address (%h in SSH ProxyCommand)
        host: String,
        /// Target TCP port (%p in SSH ProxyCommand)
        port: u16,
    },
    /// Show which route and tunnel profile will handle a domain, URL, or IP
    Explain {
        /// Domain, URL, host:port, or IP address to test
        target: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List static routes, active temporary routes, and the local PAC URL
    Routes {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or remove temporary TTL-capped routing overrides (max 60 minutes)
    Route {
        #[command(subcommand)]
        action: RouteCommands,
    },
    /// Print the generated proxy.pac script or its local HTTP URL
    Pac {
        /// Print only the local proxy.pac URL
        #[arg(long)]
        url: bool,
    },
    /// Run the embedded stdio MCP server for AI coding agents
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Open the interactive terminal dashboard
    Tui,
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve MCP tools over stdio (enforces PolicyEngine HITL and 1..=60m TTL caps)
    Serve {
        /// Client identifier recorded in audit_log
        #[arg(long, default_value = "stdio-client")]
        client: String,
    },
}

#[derive(Debug, Subcommand)]
enum RouteCommands {
    /// Add a temporary route override (1..=60 minutes)
    Add {
        /// Domain (*.corp.internal), host, IP, or CIDR (10.10.0.0/16)
        match_expr: String,
        /// Target profile ID from config.toml
        target_profile: String,
        /// Expiry in minutes (1..=60)
        #[arg(long, default_value_t = 30)]
        ttl: u16,
    },
    /// Remove an active temporary route by rule ID
    #[command(alias = "remove")]
    Rm {
        /// Rule ID from `tunway routes`
        rule_id: String,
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
            tunway_daemon::server::run_daemon(cfg).await?;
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
                        "Profile '{profile}' is not in {}.\nFix: run `tunway status` to check profile names.",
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
        Commands::Nc {
            profile,
            host,
            port,
        } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            run_nc(&client, profile.as_deref(), &host, port).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Explain { target, json } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let explanation = match client.explain_route(&target).await {
                Ok(exp) => exp,
                Err(_) => {
                    let cfg = load_config_with_hint(&cfg_path)?;
                    explain_route(&cfg, &[], &target)
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&explanation)?);
            } else {
                let proxy = explanation.proxy_url.as_deref().unwrap_or("direct");
                println!(
                    "{} -> {} ({}, proxy: {})",
                    explanation.normalized_target,
                    explanation.target_profile,
                    explanation.source,
                    proxy
                );
                println!("  {}", explanation.reason);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Routes { json } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            let payload = match client.list_routes().await {
                Ok(routes) => routes,
                Err(_) => {
                    let cfg = load_config_with_hint(&cfg_path)?;
                    RoutesPayload {
                        default_outbound: cfg.router.default_outbound.clone(),
                        pac_url: format!("http://{}/proxy.pac", cfg.router.pac_http_listen),
                        static_routes: sorted_static_routes(&cfg).into_iter().cloned().collect(),
                        ephemeral_rules: Vec::new(),
                    }
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print_routes_table(&payload);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Route { action } => {
            let client = IpcClient::from_config_or_default(cli.config.as_deref());
            match action {
                RouteCommands::Add {
                    match_expr,
                    target_profile,
                    ttl,
                } => {
                    let rule = client
                        .add_ephemeral_rule(&match_expr, &target_profile, ttl)
                        .await?;
                    println!(
                        "Added temporary route {} ({} -> {}, expires {})",
                        rule.rule_id,
                        rule.match_expr,
                        rule.target_profile,
                        rule.expires_at.format("%H:%M:%S UTC")
                    );
                }
                RouteCommands::Rm { rule_id } => {
                    let removed = client.remove_ephemeral_rule(&rule_id).await?;
                    println!("Removed temporary route {removed}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Pac { url } => {
            let cfg = load_config_with_hint(&cfg_path)?;
            if url {
                println!("http://{}/proxy.pac", cfg.router.pac_http_listen);
            } else {
                let client = IpcClient::from_config_or_default(cli.config.as_deref());
                let ephemeral = client
                    .list_routes()
                    .await
                    .map(|r| r.ephemeral_rules)
                    .unwrap_or_default();
                print!("{}", render_pac_script(&cfg, &ephemeral, Utc::now()));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp { action } => match action {
            McpCommands::Serve { client: client_id } => {
                let ipc = IpcClient::from_config_or_default(cli.config.as_deref());
                run_mcp_stdio(&ipc, &client_id).await?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Tui => {
            let ipc = IpcClient::from_config_or_default(cli.config.as_deref());
            run_tui(&ipc).await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn load_config_with_hint(path: &Path) -> Result<Config> {
    if !path.is_file() {
        anyhow::bail!(
            "Config file not found at '{}'.\nFix: create one with `tunway init` or pass `--config <path>`.",
            path.display()
        );
    }
    Ok(Config::load(path)?)
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("tunway={level},info")));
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

fn print_routes_table(payload: &RoutesPayload) {
    println!(
        "Default outbound: {}  |  PAC URL: {}",
        payload.default_outbound, payload.pac_url
    );

    if !payload.ephemeral_rules.is_empty() {
        println!("\nTemporary routes (max 60 min):");
        println!(
            "{:<15} {:<28} {:<16} EXPIRES",
            "RULE ID", "MATCH", "PROFILE"
        );
        for rule in &payload.ephemeral_rules {
            println!(
                "{:<15} {:<28} {:<16} {}",
                rule.rule_id,
                rule.match_expr,
                rule.target_profile,
                rule.expires_at.format("%H:%M:%S UTC")
            );
        }
    }

    if payload.static_routes.is_empty() {
        println!("\nNo static routes configured.");
        return;
    }

    println!("\nStatic routes:");
    println!("{:<10} {:<16} {:<10} MATCH", "PRIORITY", "PROFILE", "DNS");
    for route in &payload.static_routes {
        let mut patterns = route.match_domains.clone();
        patterns.extend(route.match_cidrs.clone());
        let dns = match route.dns_strategy {
            tunway_core::config::DnsStrategy::Remote => "remote",
            tunway_core::config::DnsStrategy::Local => "local",
        };
        println!(
            "{:<10} {:<16} {:<10} {}",
            route.priority,
            route.target_profile,
            dns,
            patterns.join(", ")
        );
    }
}
