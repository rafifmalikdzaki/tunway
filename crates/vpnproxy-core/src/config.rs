use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not read config file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("config validation failed with {} issue(s):\n{}", .0.len(), format_issues(.0))]
    Validation(Vec<ValidationIssue>),
}

fn format_issues(issues: &[ValidationIssue]) -> String {
    issues
        .iter()
        .map(|issue| {
            format!(
                "  - {}: {} (fix: {})",
                issue.field, issue.message, issue.fix
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub field: String,
    pub message: String,
    pub fix: String,
}

impl ValidationIssue {
    pub fn new(
        field: impl Into<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
            fix: fix.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub schema_version: u32,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub router: RouterConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub agent_mcp: AgentMcpConfig,
    #[serde(default)]
    pub profiles: Vec<ProfileConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_socket_path_string")]
    pub socket_path: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_state_db_string")]
    pub state_db: String,
    #[serde(default = "default_true")]
    pub auto_cleanup_orphans: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path_string(),
            log_level: default_log_level(),
            state_db: default_state_db_string(),
            auto_cleanup_orphans: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default = "default_router_engine")]
    pub engine: String,
    #[serde(default = "default_mixed_listen")]
    pub mixed_listen: String,
    #[serde(default = "default_pac_listen")]
    pub pac_http_listen: String,
    #[serde(default = "default_control_api")]
    pub control_api: String,
    #[serde(default = "default_outbound")]
    pub default_outbound: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            engine: default_router_engine(),
            mixed_listen: default_mixed_listen(),
            pac_http_listen: default_pac_listen(),
            control_api: default_control_api(),
            default_outbound: default_outbound(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SecretBackend {
    #[default]
    Keyring,
    Pass,
    Env,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ContainerRuntime {
    #[default]
    Auto,
    Podman,
    Docker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub require_proxy_auth: bool,
    #[serde(default)]
    pub secret_backend: SecretBackend,
    #[serde(default = "default_allowed_bind_cidrs")]
    pub allowed_bind_cidrs: Vec<String>,
    #[serde(default)]
    pub container_runtime: ContainerRuntime,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_proxy_auth: false,
            secret_backend: SecretBackend::Keyring,
            allowed_bind_cidrs: default_allowed_bind_cidrs(),
            container_runtime: ContainerRuntime::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    #[default]
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMcpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub transport: McpTransport,
    #[serde(default = "default_true")]
    pub read_only_default: bool,
    #[serde(default)]
    pub allow_auto_connect: Vec<String>,
    #[serde(default)]
    pub require_approval_for: Vec<String>,
    #[serde(default = "default_redact_patterns")]
    pub redact_patterns: Vec<String>,
}

impl Default for AgentMcpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            transport: McpTransport::Stdio,
            read_only_default: true,
            allow_auto_connect: Vec::new(),
            require_approval_for: Vec::new(),
            redact_patterns: default_redact_patterns(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileType {
    Wireguard,
    Netbird,
    Openvpn,
    #[serde(rename = "openfortivpn", alias = "fortinet")]
    OpenFortiVpn,
}

impl ProfileType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Wireguard => "wireguard",
            Self::Netbird => "netbird",
            Self::Openvpn => "openvpn",
            Self::OpenFortiVpn => "openfortivpn",
        }
    }
}

impl std::fmt::Display for ProfileType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IsolationMode {
    Userspace,
    Container,
    Netns,
}

impl std::fmt::Display for IsolationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Userspace => "userspace",
            Self::Container => "container",
            Self::Netns => "netns",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OtpMode {
    #[default]
    None,
    Prompt,
    TotpKeyring,
    SamlBrowser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    pub host: String,
    pub username: String,
    pub password_ref: String,
    #[serde(default)]
    pub otp_mode: OtpMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthcheckConfig {
    pub url: String,
    #[serde(default = "default_healthcheck_interval")]
    pub interval_sec: u64,
    #[serde(default = "default_healthcheck_timeout")]
    pub timeout_sec: u64,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: ProfileType,
    pub isolation: IsolationMode,
    #[serde(default)]
    pub config_path: Option<String>,
    pub dedicated_socks_port: u16,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub healthcheck: Option<HealthcheckConfig>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl ProfileConfig {
    pub fn expanded_config_path(&self) -> Option<PathBuf> {
        self.config_path.as_deref().map(expand_tilde)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsStrategy {
    #[default]
    Remote,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteConfig {
    pub priority: u32,
    #[serde(default)]
    pub match_domains: Vec<String>,
    #[serde(default)]
    pub match_cidrs: Vec<String>,
    pub target_profile: String,
    #[serde(default)]
    pub dns_strategy: DnsStrategy,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut issues = Vec::new();

        if self.schema_version != CURRENT_SCHEMA_VERSION {
            issues.push(ValidationIssue::new(
                "schema_version",
                format!(
                    "unsupported schema version {} (expected {})",
                    self.schema_version, CURRENT_SCHEMA_VERSION
                ),
                format!("set schema_version = {CURRENT_SCHEMA_VERSION}"),
            ));
        }

        let allowed_cidrs = self.parse_allowed_cidrs(&mut issues);

        // Validate router listeners against allowed_bind_cidrs and track used ports.
        let mut used_ports: HashMap<u16, String> = HashMap::new();
        for (field, raw_addr) in [
            ("router.mixed_listen", self.router.mixed_listen.as_str()),
            (
                "router.pac_http_listen",
                self.router.pac_http_listen.as_str(),
            ),
            ("router.control_api", self.router.control_api.as_str()),
        ] {
            match raw_addr.parse::<SocketAddr>() {
                Ok(addr) => {
                    if !allowed_cidrs.is_empty() && !is_ip_in_cidrs(addr.ip(), &allowed_cidrs) {
                        issues.push(ValidationIssue::new(
                            field,
                            format!(
                                "listen address '{}' is outside security.allowed_bind_cidrs",
                                addr
                            ),
                            "bind to 127.0.0.1 or ::1, or explicitly allow the CIDR in security.allowed_bind_cidrs",
                        ));
                    }
                    if addr.port() == 0 {
                        issues.push(ValidationIssue::new(
                            field,
                            "port 0 is not allowed for deterministic local listeners",
                            "choose a fixed non-zero port such as 1080",
                        ));
                    } else if let Some(prev) = used_ports.insert(addr.port(), field.to_string()) {
                        issues.push(ValidationIssue::new(
                            field,
                            format!("port {} collides with {}", addr.port(), prev),
                            "assign a unique local port",
                        ));
                    }
                }
                Err(_) => {
                    issues.push(ValidationIssue::new(
                        field,
                        format!("invalid socket address '{}'", raw_addr),
                        "use host:port syntax such as 127.0.0.1:1080",
                    ));
                }
            }
        }

        // Validate profiles.
        let mut profile_ids = HashSet::new();
        for (idx, profile) in self.profiles.iter().enumerate() {
            let prefix = format!("profiles[{idx}]");

            if !is_valid_profile_id(&profile.id) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.id"),
                    format!("invalid profile id '{}'", profile.id),
                    "use lowercase letters, digits, hyphens, or underscores (cannot be 'direct', 'block', or 'reject')",
                ));
            } else if !profile_ids.insert(profile.id.clone()) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.id"),
                    format!("duplicate profile id '{}'", profile.id),
                    "give each profile a unique id",
                ));
            }

            if profile.dedicated_socks_port == 0 {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.dedicated_socks_port"),
                    "port 0 is not allowed",
                    "choose a non-zero local port such as 1082",
                ));
            } else if let Some(prev) = used_ports.insert(
                profile.dedicated_socks_port,
                format!("profile '{}' dedicated_socks_port", profile.id),
            ) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.dedicated_socks_port"),
                    format!(
                        "port {} collides with {}",
                        profile.dedicated_socks_port, prev
                    ),
                    "assign a unique port for this profile",
                ));
            }

            if !is_valid_isolation(profile.kind, profile.isolation) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.isolation"),
                    format!(
                        "isolation '{}' is not supported for profile type '{}'",
                        profile.isolation, profile.kind
                    ),
                    recommended_isolation_fix(profile.kind),
                ));
            }

            if let Some(auth) = &profile.auth {
                if auth.host.trim().is_empty() {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.auth.host"),
                        "auth.host cannot be empty",
                        "set host:port such as vpn.corp.example:443",
                    ));
                }
                if !is_valid_secret_ref(&auth.password_ref) {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.auth.password_ref"),
                        "inline plaintext passwords are not permitted",
                        "use a secret reference: keyring://..., pass://..., or env://...",
                    ));
                }
            }

            if let Some(hc) = &profile.healthcheck {
                if hc.interval_sec == 0 {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.healthcheck.interval_sec"),
                        "interval_sec must be greater than 0",
                        "set interval_sec = 30",
                    ));
                }
                if hc.timeout_sec == 0 || (hc.interval_sec > 0 && hc.timeout_sec >= hc.interval_sec)
                {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.healthcheck.timeout_sec"),
                        "timeout_sec must be between 1 and interval_sec - 1",
                        "set timeout_sec smaller than interval_sec (for example, 5)",
                    ));
                }
            }

            if let Some(addr_str) = profile.env.get("NB_SOCKS5_LISTENER_ADDRESS") {
                match addr_str.parse::<IpAddr>() {
                    Ok(ip) => {
                        if !allowed_cidrs.is_empty() && !is_ip_in_cidrs(ip, &allowed_cidrs) {
                            issues.push(ValidationIssue::new(
                                format!("{prefix}.env.NB_SOCKS5_LISTENER_ADDRESS"),
                                format!(
                                    "NetBird SOCKS5 bind IP '{}' is outside security.allowed_bind_cidrs",
                                    ip
                                ),
                                "set NB_SOCKS5_LISTENER_ADDRESS = \"127.0.0.1\"",
                            ));
                        }
                    }
                    Err(_) => {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.env.NB_SOCKS5_LISTENER_ADDRESS"),
                            format!("invalid IP address '{}'", addr_str),
                            "set NB_SOCKS5_LISTENER_ADDRESS = \"127.0.0.1\"",
                        ));
                    }
                }
            }

            if let Some(port_str) = profile.env.get("NB_SOCKS5_LISTENER_PORT") {
                match port_str.parse::<u16>() {
                    Ok(port) if port == profile.dedicated_socks_port => {}
                    Ok(port) => {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.env.NB_SOCKS5_LISTENER_PORT"),
                            format!(
                                "NB_SOCKS5_LISTENER_PORT ({port}) does not match dedicated_socks_port ({})",
                                profile.dedicated_socks_port
                            ),
                            format!(
                                "set NB_SOCKS5_LISTENER_PORT = \"{}\"",
                                profile.dedicated_socks_port
                            ),
                        ));
                    }
                    Err(_) => {
                        issues.push(ValidationIssue::new(
                            format!("{prefix}.env.NB_SOCKS5_LISTENER_PORT"),
                            format!("invalid port '{}'", port_str),
                            format!(
                                "set NB_SOCKS5_LISTENER_PORT = \"{}\"",
                                profile.dedicated_socks_port
                            ),
                        ));
                    }
                }
            }
        }

        // Validate routes.
        for (idx, route) in self.routes.iter().enumerate() {
            let prefix = format!("routes[{idx}]");

            if route.target_profile != "direct" && !profile_ids.contains(&route.target_profile) {
                issues.push(ValidationIssue::new(
                    format!("{prefix}.target_profile"),
                    format!("unknown target profile '{}'", route.target_profile),
                    "reference a defined [[profiles]] id or \"direct\"",
                ));
            }

            if route.match_domains.is_empty() && route.match_cidrs.is_empty() {
                issues.push(ValidationIssue::new(
                    prefix.clone(),
                    "route has no match_domains or match_cidrs",
                    "add at least one domain pattern or CIDR to this route",
                ));
            }

            for (c_idx, cidr) in route.match_cidrs.iter().enumerate() {
                if cidr.parse::<IpNet>().is_err() {
                    issues.push(ValidationIssue::new(
                        format!("{prefix}.match_cidrs[{c_idx}]"),
                        format!("invalid CIDR '{}'", cidr),
                        "use CIDR notation such as 10.10.0.0/16",
                    ));
                }
            }
        }

        // Validate MCP settings.
        for (idx, profile_id) in self.agent_mcp.allow_auto_connect.iter().enumerate() {
            if !profile_ids.contains(profile_id) {
                issues.push(ValidationIssue::new(
                    format!("agent_mcp.allow_auto_connect[{idx}]"),
                    format!("unknown profile '{}'", profile_id),
                    "remove it or add a matching [[profiles]] entry",
                ));
            }
        }

        for (idx, pattern) in self.agent_mcp.redact_patterns.iter().enumerate() {
            if pattern.trim().is_empty() || Regex::new(pattern).is_err() {
                issues.push(ValidationIssue::new(
                    format!("agent_mcp.redact_patterns[{idx}]"),
                    format!("invalid redaction regex '{}'", pattern),
                    "provide a non-empty valid regular expression",
                ));
            }
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(issues))
        }
    }

    pub fn allowed_bind_cidrs(&self) -> Vec<IpNet> {
        self.security
            .allowed_bind_cidrs
            .iter()
            .filter_map(|raw| raw.parse::<IpNet>().ok())
            .collect()
    }

    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        let cidrs = self.allowed_bind_cidrs();
        is_ip_in_cidrs(ip, &cidrs)
    }

    pub fn profile(&self, id: &str) -> Option<&ProfileConfig> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn expanded_socket_path(&self) -> PathBuf {
        expand_tilde(&self.daemon.socket_path)
    }

    pub fn expanded_state_db_path(&self) -> PathBuf {
        expand_tilde(&self.daemon.state_db)
    }

    fn parse_allowed_cidrs(&self, issues: &mut Vec<ValidationIssue>) -> Vec<IpNet> {
        if self.security.allowed_bind_cidrs.is_empty() {
            issues.push(ValidationIssue::new(
                "security.allowed_bind_cidrs",
                "allowed_bind_cidrs cannot be empty",
                "set allowed_bind_cidrs = [\"127.0.0.1/32\", \"::1/128\"]",
            ));
            return Vec::new();
        }

        let mut parsed = Vec::with_capacity(self.security.allowed_bind_cidrs.len());
        for (idx, raw) in self.security.allowed_bind_cidrs.iter().enumerate() {
            match raw.parse::<IpNet>() {
                Ok(net) => parsed.push(net),
                Err(_) => issues.push(ValidationIssue::new(
                    format!("security.allowed_bind_cidrs[{idx}]"),
                    format!("invalid CIDR '{}'", raw),
                    "use valid CIDR notation such as 127.0.0.1/32",
                )),
            }
        }
        parsed
    }
}

pub fn is_ip_in_cidrs(ip: IpAddr, cidrs: &[IpNet]) -> bool {
    cidrs.iter().any(|cidr| cidr.contains(&ip))
}

pub fn is_valid_secret_ref(value: &str) -> bool {
    let trimmed = value.trim();
    ["keyring://", "pass://", "env://"]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix) && trimmed.len() > prefix.len())
}

fn is_valid_profile_id(id: &str) -> bool {
    if id.is_empty() || matches!(id, "direct" | "block" | "reject") {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn is_valid_isolation(kind: ProfileType, isolation: IsolationMode) -> bool {
    match kind {
        ProfileType::Wireguard => {
            matches!(
                isolation,
                IsolationMode::Userspace | IsolationMode::Container
            )
        }
        ProfileType::Netbird => matches!(isolation, IsolationMode::Userspace),
        ProfileType::Openvpn | ProfileType::OpenFortiVpn => {
            matches!(isolation, IsolationMode::Container | IsolationMode::Netns)
        }
    }
}

fn recommended_isolation_fix(kind: ProfileType) -> &'static str {
    match kind {
        ProfileType::Wireguard => "use isolation = \"userspace\" (wireproxy) or \"container\"",
        ProfileType::Netbird => "use isolation = \"userspace\" (NetBird netstack mode)",
        ProfileType::Openvpn | ProfileType::OpenFortiVpn => {
            "use isolation = \"container\" (rootless Podman/Docker) or \"netns\""
        }
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(path));
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

pub fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| expand_tilde("~/.config"))
        .join("vpnproxy")
        .join("config.toml")
}

pub fn default_socket_path_string() -> String {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return format!("{}/vpnproxy.sock", runtime_dir.trim_end_matches('/'));
    }
    "/run/user/1000/vpnproxy.sock".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_state_db_string() -> String {
    "~/.local/share/vpnproxy/state.sqlite".to_string()
}

fn default_router_engine() -> String {
    "sing-box".to_string()
}

fn default_mixed_listen() -> String {
    "127.0.0.1:1080".to_string()
}

fn default_pac_listen() -> String {
    "127.0.0.1:1089".to_string()
}

fn default_control_api() -> String {
    "127.0.0.1:9090".to_string()
}

fn default_outbound() -> String {
    "direct".to_string()
}

fn default_allowed_bind_cidrs() -> Vec<String> {
    vec!["127.0.0.1/32".to_string(), "::1/128".to_string()]
}

fn default_redact_patterns() -> Vec<String> {
    vec![
        "password".to_string(),
        "token".to_string(),
        "otp".to_string(),
        "private_key".to_string(),
        "cookie".to_string(),
    ]
}

fn default_true() -> bool {
    true
}

fn default_healthcheck_interval() -> u64 {
    30
}

fn default_healthcheck_timeout() -> u64 {
    5
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[test]
    fn example_config_parses_and_validates() {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).expect("example config should be valid");
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.profiles.len(), 3);
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(cfg.security.container_runtime, ContainerRuntime::Auto);
        assert!(cfg.is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(!cfg.is_ip_allowed("0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn fortinet_alias_deserializes_to_openfortivpn() {
        let toml = r#"
schema_version = 1

[[profiles]]
id = "corp-forti"
type = "fortinet"
isolation = "container"
dedicated_socks_port = 1085
"#;
        let cfg = Config::from_toml_str(toml).expect("fortinet alias should be accepted");
        assert_eq!(cfg.profiles[0].kind, ProfileType::OpenFortiVpn);
        assert_eq!(cfg.profiles[0].kind.as_str(), "openfortivpn");
    }

    #[test]
    fn rejects_non_localhost_router_bind() {
        let toml = r#"
schema_version = 1

[router]
mixed_listen = "0.0.0.0:1080"
"#;
        let err = Config::from_toml_str(toml).expect_err("0.0.0.0 must be rejected");
        let ConfigError::Validation(issues) = err else {
            panic!("expected validation error");
        };
        assert!(issues.iter().any(|i| i.field == "router.mixed_listen"));
    }

    #[test]
    fn rejects_plaintext_password_in_auth() {
        let toml = r#"
schema_version = 1

[[profiles]]
id = "work-forti"
type = "openfortivpn"
isolation = "container"
dedicated_socks_port = 1082

[profiles.auth]
host = "vpn.corp.example:443"
username = "alice"
password_ref = "hunter2"
"#;
        let err = Config::from_toml_str(toml).expect_err("plaintext password must be rejected");
        let ConfigError::Validation(issues) = err else {
            panic!("expected validation error");
        };
        assert!(
            issues
                .iter()
                .any(|i| i.field == "profiles[0].auth.password_ref")
        );
    }

    #[test]
    fn rejects_port_collisions_and_unknown_routes() {
        let toml = r#"
schema_version = 1

[[profiles]]
id = "home-wg"
type = "wireguard"
isolation = "userspace"
dedicated_socks_port = 1080

[[routes]]
priority = 10
match_domains = ["*.internal"]
target_profile = "missing-vpn"
"#;
        let err = Config::from_toml_str(toml).expect_err("collisions and unknown routes must fail");
        let ConfigError::Validation(issues) = err else {
            panic!("expected validation error");
        };
        assert!(
            issues
                .iter()
                .any(|i| i.field == "profiles[0].dedicated_socks_port")
        );
        assert!(issues.iter().any(|i| i.field == "routes[0].target_profile"));
    }

    #[test]
    fn rejects_netbird_non_localhost_listener_env() {
        let toml = r#"
schema_version = 1

[[profiles]]
id = "mesh-nb"
type = "netbird"
isolation = "userspace"
dedicated_socks_port = 1084

[profiles.env]
NB_SOCKS5_LISTENER_ADDRESS = "0.0.0.0"
NB_SOCKS5_LISTENER_PORT = "1084"
"#;
        let err = Config::from_toml_str(toml).expect_err("0.0.0.0 NetBird bind must fail");
        let ConfigError::Validation(issues) = err else {
            panic!("expected validation error");
        };
        assert!(
            issues
                .iter()
                .any(|i| i.field == "profiles[0].env.NB_SOCKS5_LISTENER_ADDRESS")
        );
    }

    #[test]
    fn rejects_unsupported_schema_version_and_invalid_isolation() {
        let toml = r#"
schema_version = 2

[[profiles]]
id = "corp-ovpn"
type = "openvpn"
isolation = "userspace"
dedicated_socks_port = 1086
"#;
        let err = Config::from_toml_str(toml).expect_err("invalid schema/isolation must fail");
        let ConfigError::Validation(issues) = err else {
            panic!("expected validation error");
        };
        assert!(issues.iter().any(|i| i.field == "schema_version"));
        assert!(issues.iter().any(|i| i.field == "profiles[0].isolation"));
    }
}
