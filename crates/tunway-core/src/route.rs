use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{Config, DnsStrategy, RouteConfig};
use crate::state::EphemeralRuleRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMatchSource {
    Ephemeral,
    Static,
    Default,
}

impl std::fmt::Display for RouteMatchSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Ephemeral => "ephemeral",
            Self::Static => "static",
            Self::Default => "default",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplanation {
    pub input: String,
    pub normalized_target: String,
    pub target_profile: String,
    pub source: RouteMatchSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_ref: Option<String>,
    pub dns_strategy: DnsStrategy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    pub reason: String,
}

/// Normalizes a user-supplied URL, `host:port`, hostname, or IP into a bare host/IP token.
pub fn normalize_target(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };

    // Strip path, query, and fragment.
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);

    // Strip optional userinfo@ prefix.
    let host_port = authority.rsplit('@').next().unwrap_or(authority);

    // Handle bracketed IPv6 like [::1]:8080 or [2001:db8::1].
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_ascii_lowercase();
        }
        return rest.to_ascii_lowercase();
    }

    // Bare IPv6 address without brackets (contains multiple colons).
    if host_port.matches(':').count() > 1 {
        return host_port.to_ascii_lowercase();
    }

    // Strip optional :port for IPv4 or domain names.
    let host = match host_port.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host_port,
    };

    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Validates a domain, wildcard domain (`*.example.com`), IP, or CIDR match expression.
pub fn validate_match_expr(expr: &str) -> Result<String, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("match expression cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("match expression cannot contain whitespace or control characters".to_string());
    }
    if trimmed.parse::<IpNet>().is_ok() || trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }

    let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
    let domain_part = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if domain_part.is_empty()
        || domain_part.starts_with('.')
        || domain_part.ends_with('.')
        || domain_part.contains("..")
        || !domain_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(format!(
            "invalid domain or CIDR pattern '{trimmed}' (use e.g. '*.corp.internal', 'api.corp.example', or '10.10.0.0/16')"
        ));
    }

    Ok(normalized)
}

/// Checks whether a normalized lowercase hostname matches a domain or `*.suffix` pattern.
pub fn domain_matches(normalized_host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        let dot_suffix = format!(".{suffix}");
        normalized_host.ends_with(&dot_suffix) && normalized_host.len() > dot_suffix.len()
    } else if let Some(suffix) = pat.strip_prefix('.') {
        if suffix.is_empty() {
            return false;
        }
        let dot_suffix = format!(".{suffix}");
        normalized_host.ends_with(&dot_suffix) && normalized_host.len() > dot_suffix.len()
    } else {
        normalized_host == pat
    }
}

/// Checks whether a normalized target (IP or hostname) matches a single match expression.
pub fn target_matches_expr(normalized_target: &str, expr: &str) -> bool {
    let trimmed = expr.trim();
    if let Ok(ip) = normalized_target.parse::<IpAddr>() {
        if let Ok(net) = trimmed.parse::<IpNet>() {
            return net.contains(&ip);
        }
        if let Ok(expr_ip) = trimmed.parse::<IpAddr>() {
            return expr_ip == ip;
        }
        return false;
    }

    // Domain targets only match non-CIDR, non-IP patterns.
    if trimmed.parse::<IpNet>().is_ok() || trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    domain_matches(normalized_target, trimmed)
}

/// Returns static routes sorted by priority ascending (lower number = higher precedence).
pub fn sorted_static_routes(config: &Config) -> Vec<&RouteConfig> {
    let mut routes: Vec<&RouteConfig> = config.routes.iter().collect();
    routes.sort_by_key(|route| route.priority);
    routes
}

/// Evaluates which route and profile will handle `raw_target` at the current time.
pub fn explain_route(
    config: &Config,
    ephemeral_rules: &[EphemeralRuleRecord],
    raw_target: &str,
) -> RouteExplanation {
    explain_route_at(config, ephemeral_rules, raw_target, Utc::now())
}

/// Deterministic version of [`explain_route`] parameterized by `now` for testing.
pub fn explain_route_at(
    config: &Config,
    ephemeral_rules: &[EphemeralRuleRecord],
    raw_target: &str,
    now: DateTime<Utc>,
) -> RouteExplanation {
    let normalized = normalize_target(raw_target);

    // 1. Active ephemeral rules take precedence (newest first so recent overrides win).
    for rule in ephemeral_rules.iter().rev() {
        if rule.expires_at <= now {
            continue;
        }
        if target_matches_expr(&normalized, &rule.match_expr) {
            let proxy_url = profile_proxy_url(config, &rule.target_profile);
            return RouteExplanation {
                input: raw_target.to_string(),
                normalized_target: normalized,
                target_profile: rule.target_profile.clone(),
                source: RouteMatchSource::Ephemeral,
                matched_pattern: Some(rule.match_expr.clone()),
                rule_ref: Some(rule.rule_id.clone()),
                dns_strategy: DnsStrategy::Remote,
                proxy_url,
                reason: format!(
                    "Matched temporary rule '{}' ({}) -> {}",
                    rule.rule_id, rule.match_expr, rule.target_profile
                ),
            };
        }
    }

    // 2. Static routes from config.toml in ascending priority order.
    for route in sorted_static_routes(config) {
        if let Some(pattern) = route_match_pattern(&normalized, route) {
            let proxy_url = profile_proxy_url(config, &route.target_profile);
            return RouteExplanation {
                input: raw_target.to_string(),
                normalized_target: normalized,
                target_profile: route.target_profile.clone(),
                source: RouteMatchSource::Static,
                matched_pattern: Some(pattern.to_string()),
                rule_ref: Some(format!("priority:{}", route.priority)),
                dns_strategy: route.dns_strategy,
                proxy_url,
                reason: format!(
                    "Matched static route priority {} ({}) -> {}",
                    route.priority, pattern, route.target_profile
                ),
            };
        }
    }

    // 3. Fallback to router.default_outbound.
    let default_target = config.router.default_outbound.clone();
    let proxy_url = profile_proxy_url(config, &default_target);
    RouteExplanation {
        input: raw_target.to_string(),
        normalized_target: normalized,
        target_profile: default_target.clone(),
        source: RouteMatchSource::Default,
        matched_pattern: None,
        rule_ref: None,
        dns_strategy: DnsStrategy::Remote,
        proxy_url,
        reason: format!("No route matched; using default outbound '{default_target}'"),
    }
}

fn route_match_pattern<'a>(normalized: &str, route: &'a RouteConfig) -> Option<&'a str> {
    if normalized.parse::<IpAddr>().is_ok() {
        for cidr in &route.match_cidrs {
            if target_matches_expr(normalized, cidr) {
                return Some(cidr.as_str());
            }
        }
        None
    } else {
        for domain in &route.match_domains {
            if domain_matches(normalized, domain) {
                return Some(domain.as_str());
            }
        }
        None
    }
}

fn profile_proxy_url(config: &Config, target_profile: &str) -> Option<String> {
    if target_profile == "direct" || target_profile == "block" || target_profile == "reject" {
        return None;
    }
    config
        .profile(target_profile)
        .map(|p| format!("socks5h://127.0.0.1:{}", p.dedicated_socks_port))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[test]
    fn normalizes_urls_hosts_ports_and_ipv6() {
        assert_eq!(
            normalize_target("https://GitLab.Corp.Example:8443/org/repo?tab=1"),
            "gitlab.corp.example"
        );
        assert_eq!(normalize_target("ssh://user@10.10.2.5:22"), "10.10.2.5");
        assert_eq!(normalize_target("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(normalize_target("api.corp.internal."), "api.corp.internal");
    }

    #[test]
    fn domain_wildcard_prevents_suffix_spoofing() {
        assert!(domain_matches("api.corp.internal", "*.corp.internal"));
        assert!(domain_matches("a.b.corp.internal", "*.corp.internal"));
        assert!(!domain_matches("corp.internal", "*.corp.internal"));
        assert!(!domain_matches("evilcorp.internal", "*.corp.internal"));
        assert!(domain_matches("gitlab.corp.example", "gitlab.corp.example"));
    }

    #[test]
    fn explain_route_respects_ephemeral_priority_and_default() {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        let now = Utc::now();

        let static_domain = explain_route_at(&cfg, &[], "https://db.corp.internal:5432", now);
        assert_eq!(static_domain.target_profile, "work-forti");
        assert_eq!(static_domain.source, RouteMatchSource::Static);
        assert_eq!(
            static_domain.proxy_url.as_deref(),
            Some("socks5h://127.0.0.1:1082")
        );

        let static_cidr = explain_route_at(&cfg, &[], "100.64.12.34:8080", now);
        assert_eq!(static_cidr.target_profile, "mesh-nb");
        assert_eq!(static_cidr.source, RouteMatchSource::Static);
        assert_eq!(
            static_cidr.proxy_url.as_deref(),
            Some("socks5h://127.0.0.1:1084")
        );

        let fallback = explain_route_at(&cfg, &[], "example.org", now);
        assert_eq!(fallback.target_profile, "direct");
        assert_eq!(fallback.source, RouteMatchSource::Default);
        assert_eq!(fallback.proxy_url, None);

        // Ephemeral rule overrides static route when active, ignored when expired.
        let rules = vec![
            EphemeralRuleRecord {
                rule_id: "r-expired".to_string(),
                match_expr: "*.corp.internal".to_string(),
                target_profile: "mesh-nb".to_string(),
                created_by: "cli".to_string(),
                created_at: now - Duration::minutes(30),
                expires_at: now - Duration::minutes(1),
            },
            EphemeralRuleRecord {
                rule_id: "r-active".to_string(),
                match_expr: "*.corp.internal".to_string(),
                target_profile: "home-wg".to_string(),
                created_by: "cli".to_string(),
                created_at: now,
                expires_at: now + Duration::minutes(15),
            },
        ];
        let overridden = explain_route_at(&cfg, &rules, "api.corp.internal", now);
        assert_eq!(overridden.target_profile, "home-wg");
        assert_eq!(overridden.source, RouteMatchSource::Ephemeral);
        assert_eq!(overridden.rule_ref.as_deref(), Some("r-active"));
        assert_eq!(
            overridden.proxy_url.as_deref(),
            Some("socks5h://127.0.0.1:1083")
        );
    }

    #[test]
    fn validates_match_expressions() {
        assert!(validate_match_expr("*.staging.internal").is_ok());
        assert!(validate_match_expr("10.20.0.0/16").is_ok());
        assert!(validate_match_expr("10.20.0.1").is_ok());
        assert!(validate_match_expr("").is_err());
        assert!(validate_match_expr("bad host").is_err());
        assert!(validate_match_expr("..bad").is_err());
    }
}
