use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde_json::{Map, Value, json};

use tunway_core::config::{Config, is_ip_in_cidrs};
use tunway_core::route::sorted_static_routes;
use tunway_core::secret::SecretValue;
use tunway_core::state::EphemeralRuleRecord;

use crate::RouterError;

/// Compiles `Config` + active `EphemeralRuleRecord`s + per-boot CSPRNG Bearer token
/// into a `sing-box` JSON configuration. Enforces `security.allowed_bind_cidrs` on
/// both `router.mixed_listen` and `router.control_api`.
pub fn compile_sing_box_config(
    config: &Config,
    ephemeral_rules: &[EphemeralRuleRecord],
    control_secret: &SecretValue,
    now: DateTime<Utc>,
) -> Result<Value, RouterError> {
    let allowed = config.allowed_bind_cidrs();
    let mixed_addr =
        parse_and_check_addr("router.mixed_listen", &config.router.mixed_listen, &allowed)?;
    let control_addr =
        parse_and_check_addr("router.control_api", &config.router.control_api, &allowed)?;

    let inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": mixed_addr.ip().to_string(),
        "listen_port": mixed_addr.port(),
    })];

    let mut outbounds = vec![
        json!({ "type": "direct", "tag": "direct" }),
        json!({ "type": "block", "tag": "block" }),
    ];

    for profile in &config.profiles {
        outbounds.push(json!({
            "type": "socks",
            "tag": profile.id,
            "server": "127.0.0.1",
            "server_port": profile.dedicated_socks_port,
            "version": "5",
        }));
    }

    let mut rules = Vec::new();

    // Active ephemeral rules take precedence (newest first).
    for rule in ephemeral_rules.iter().rev() {
        if rule.expires_at <= now {
            continue;
        }
        if let Some(compiled) = compile_single_expr_rule(&rule.match_expr, &rule.target_profile) {
            rules.push(compiled);
        }
    }

    // Static routes sorted by ascending priority.
    for route in sorted_static_routes(config) {
        if let Some(compiled) = compile_static_route_rule(
            &route.match_domains,
            &route.match_cidrs,
            &route.target_profile,
        ) {
            rules.push(compiled);
        }
    }

    Ok(json!({
        "log": {
            "level": config.daemon.log_level,
            "timestamp": true
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": config.router.default_outbound
        },
        "experimental": {
            "clash_api": {
                "external_controller": control_addr.to_string(),
                "secret": control_secret.expose()
            }
        }
    }))
}

pub(crate) fn parse_and_check_addr(
    field: &'static str,
    raw: &str,
    allowed: &[IpNet],
) -> Result<SocketAddr, RouterError> {
    let addr: SocketAddr = raw.parse().map_err(|err| RouterError::InvalidListenAddr {
        field,
        addr: raw.to_string(),
        detail: format!("{err}"),
    })?;
    if !is_ip_in_cidrs(addr.ip(), allowed) {
        return Err(RouterError::DisallowedBindAddr {
            field,
            addr: addr.to_string(),
        });
    }
    Ok(addr)
}

fn compile_single_expr_rule(expr: &str, outbound: &str) -> Option<Value> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut rule = Map::new();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        rule.insert("ip_cidr".to_string(), json!([net.to_string()]));
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let cidr = match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        };
        rule.insert("ip_cidr".to_string(), json!([cidr]));
    } else if let Some(suffix) = trimmed
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .strip_prefix("*.")
    {
        rule.insert("domain_suffix".to_string(), json!([format!(".{suffix}")]));
    } else if let Some(suffix) = trimmed
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .strip_prefix('.')
    {
        rule.insert("domain_suffix".to_string(), json!([format!(".{suffix}")]));
    } else {
        rule.insert(
            "domain".to_string(),
            json!([trimmed.trim_end_matches('.').to_ascii_lowercase()]),
        );
    }

    rule.insert("outbound".to_string(), json!(outbound));
    Some(Value::Object(rule))
}

fn compile_static_route_rule(
    match_domains: &[String],
    match_cidrs: &[String],
    outbound: &str,
) -> Option<Value> {
    let mut domains = Vec::new();
    let mut domain_suffixes = Vec::new();

    for raw in match_domains {
        let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        if let Some(suffix) = normalized.strip_prefix("*.") {
            if !suffix.is_empty() {
                domain_suffixes.push(format!(".{suffix}"));
            }
        } else if let Some(suffix) = normalized.strip_prefix('.') {
            if !suffix.is_empty() {
                domain_suffixes.push(format!(".{suffix}"));
            }
        } else {
            domains.push(normalized);
        }
    }

    let cidrs: Vec<String> = match_cidrs
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();

    if domains.is_empty() && domain_suffixes.is_empty() && cidrs.is_empty() {
        return None;
    }

    let mut rule = Map::new();
    if !domains.is_empty() {
        rule.insert("domain".to_string(), json!(domains));
    }
    if !domain_suffixes.is_empty() {
        rule.insert("domain_suffix".to_string(), json!(domain_suffixes));
    }
    if !cidrs.is_empty() {
        rule.insert("ip_cidr".to_string(), json!(cidrs));
    }
    rule.insert("outbound".to_string(), json!(outbound));
    Some(Value::Object(rule))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[test]
    fn compiles_sing_box_json_with_ephemeral_precedence_and_bearer_secret() {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        let now = Utc::now();
        let secret = SecretValue::new("super-secret-boot-token-123456");

        let ephemeral = vec![
            EphemeralRuleRecord {
                rule_id: "r-expired".to_string(),
                match_expr: "*.expired.internal".to_string(),
                target_profile: "mesh-nb".to_string(),
                created_by: "cli".to_string(),
                created_at: now - Duration::minutes(20),
                expires_at: now - Duration::minutes(5),
            },
            EphemeralRuleRecord {
                rule_id: "r-active".to_string(),
                match_expr: "*.staging.internal".to_string(),
                target_profile: "home-wg".to_string(),
                created_by: "cli".to_string(),
                created_at: now,
                expires_at: now + Duration::minutes(30),
            },
        ];

        let doc = compile_sing_box_config(&cfg, &ephemeral, &secret, now).unwrap();

        // Mixed inbound bound strictly to 127.0.0.1:1080.
        assert_eq!(doc["inbounds"][0]["type"], "mixed");
        assert_eq!(doc["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(doc["inbounds"][0]["listen_port"], 1080);

        // Outbounds contain direct, block, and all 3 profiles on 127.0.0.1.
        let outbounds = doc["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 5);
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"] == "work-forti" && o["server_port"] == 1082)
        );
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"] == "home-wg" && o["server_port"] == 1083)
        );
        assert!(
            outbounds
                .iter()
                .any(|o| o["tag"] == "mesh-nb" && o["server_port"] == 1084)
        );

        // Rules: active ephemeral first, then static priority 10, then priority 20.
        let rules = doc["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["outbound"], "home-wg");
        assert_eq!(rules[0]["domain_suffix"][0], ".staging.internal");
        assert_eq!(rules[1]["outbound"], "work-forti");
        assert_eq!(rules[1]["domain"][0], "gitlab.corp.example");
        assert_eq!(rules[1]["domain_suffix"][0], ".corp.internal");
        assert_eq!(rules[1]["ip_cidr"][0], "10.10.0.0/16");
        assert_eq!(rules[2]["outbound"], "mesh-nb");
        assert_eq!(rules[2]["ip_cidr"][0], "100.64.0.0/10");
        assert_eq!(doc["route"]["final"], "direct");

        // Clash API carries the CSPRNG Bearer token.
        assert_eq!(
            doc["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090"
        );
        assert_eq!(
            doc["experimental"]["clash_api"]["secret"],
            "super-secret-boot-token-123456"
        );
    }

    #[test]
    fn refuses_non_localhost_listen_address() {
        let mut cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        cfg.router.mixed_listen = "0.0.0.0:1080".to_string();
        let secret = SecretValue::new("tok");
        let err = compile_sing_box_config(&cfg, &[], &secret, Utc::now()).unwrap_err();
        assert!(matches!(err, RouterError::DisallowedBindAddr { .. }));
    }
}
