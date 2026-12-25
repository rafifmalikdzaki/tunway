use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{AgentMcpConfig, Config};

pub const MIN_EPHEMERAL_TTL_MINUTES: u16 = 1;
pub const MAX_EPHEMERAL_TTL_MINUTES: u16 = 60;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error(
        "ephemeral route TTL must be between {MIN_EPHEMERAL_TTL_MINUTES} and {MAX_EPHEMERAL_TTL_MINUTES} minutes (got {0})"
    )]
    InvalidTtl(u16),
    #[error("unknown profile '{0}' (only profiles defined in config.toml may be targeted)")]
    UnknownProfile(String),
}

/// Strictly bounded TTL (1..=60 minutes) for ephemeral routing overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTtl(u16);

impl EphemeralTtl {
    pub fn new(minutes: u16) -> Result<Self, PolicyError> {
        if (MIN_EPHEMERAL_TTL_MINUTES..=MAX_EPHEMERAL_TTL_MINUTES).contains(&minutes) {
            Ok(Self(minutes))
        } else {
            Err(PolicyError::InvalidTtl(minutes))
        }
    }

    pub fn minutes(&self) -> u16 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "client", rename_all = "lowercase")]
pub enum Actor {
    Cli,
    Tui,
    Gui,
    Daemon,
    Mcp(String),
}

impl Actor {
    pub fn as_audit_string(&self) -> String {
        match self {
            Self::Cli => "cli".to_string(),
            Self::Tui => "tui".to_string(),
            Self::Gui => "gui".to_string(),
            Self::Daemon => "daemon".to_string(),
            Self::Mcp(client) => format!("mcp:{client}"),
        }
    }

    pub fn is_mcp(&self) -> bool {
        matches!(self, Self::Mcp(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireApproval { reason: String },
    Deny { reason: String },
}

/// Evaluates whether an actor may connect/disconnect profiles or add temporary routes.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    mcp: AgentMcpConfig,
    known_profiles: HashSet<String>,
}

impl PolicyEngine {
    pub fn from_config(config: &Config) -> Self {
        let known_profiles = config.profiles.iter().map(|p| p.id.clone()).collect();
        Self {
            mcp: config.agent_mcp.clone(),
            known_profiles,
        }
    }

    pub fn check_connect(
        &self,
        actor: &Actor,
        profile_id: &str,
    ) -> Result<PolicyDecision, PolicyError> {
        self.ensure_known_profile(profile_id)?;

        if !actor.is_mcp() {
            return Ok(PolicyDecision::Allow);
        }

        if !self.mcp.enabled {
            return Ok(PolicyDecision::Deny {
                reason: "agent MCP integration is disabled in config.toml".to_string(),
            });
        }

        let scoped_rule = format!("connect:{profile_id}");
        if self
            .mcp
            .require_approval_for
            .iter()
            .any(|rule| rule == &scoped_rule || rule == "connect")
        {
            return Ok(PolicyDecision::RequireApproval {
                reason: format!("profile '{profile_id}' requires approval before connecting"),
            });
        }

        if self
            .mcp
            .allow_auto_connect
            .iter()
            .any(|id| id == profile_id)
        {
            return Ok(PolicyDecision::Allow);
        }

        if self.mcp.read_only_default {
            Ok(PolicyDecision::RequireApproval {
                reason: format!(
                    "agent_mcp.read_only_default is enabled and '{profile_id}' is not in allow_auto_connect"
                ),
            })
        } else {
            Ok(PolicyDecision::Allow)
        }
    }

    pub fn check_disconnect(
        &self,
        actor: &Actor,
        profile_id: &str,
    ) -> Result<PolicyDecision, PolicyError> {
        self.ensure_known_profile(profile_id)?;

        if !actor.is_mcp() {
            return Ok(PolicyDecision::Allow);
        }

        if !self.mcp.enabled {
            return Ok(PolicyDecision::Deny {
                reason: "agent MCP integration is disabled in config.toml".to_string(),
            });
        }

        let scoped_rule = format!("disconnect:{profile_id}");
        if self
            .mcp
            .require_approval_for
            .iter()
            .any(|rule| rule == &scoped_rule || rule == "disconnect")
        {
            return Ok(PolicyDecision::RequireApproval {
                reason: format!("disconnecting '{profile_id}' requires approval"),
            });
        }

        if self
            .mcp
            .allow_auto_connect
            .iter()
            .any(|id| id == profile_id)
            || !self.mcp.read_only_default
        {
            Ok(PolicyDecision::Allow)
        } else {
            Ok(PolicyDecision::RequireApproval {
                reason: format!(
                    "profile '{profile_id}' is not allow-listed for automatic MCP control"
                ),
            })
        }
    }

    pub fn check_add_temp_route(
        &self,
        actor: &Actor,
        target_profile: &str,
        ttl_minutes: u16,
    ) -> Result<(EphemeralTtl, PolicyDecision), PolicyError> {
        self.ensure_known_profile(target_profile)?;
        let ttl = EphemeralTtl::new(ttl_minutes)?;

        if !actor.is_mcp() {
            return Ok((ttl, PolicyDecision::Allow));
        }

        if !self.mcp.enabled {
            return Ok((
                ttl,
                PolicyDecision::Deny {
                    reason: "agent MCP integration is disabled in config.toml".to_string(),
                },
            ));
        }

        if self
            .mcp
            .require_approval_for
            .iter()
            .any(|rule| rule == "add_rule" || rule == &format!("add_rule:{target_profile}"))
            || self.mcp.read_only_default
        {
            Ok((
                ttl,
                PolicyDecision::RequireApproval {
                    reason: format!(
                        "adding a {}-minute temporary route to '{target_profile}' requires approval",
                        ttl.minutes()
                    ),
                },
            ))
        } else {
            Ok((ttl, PolicyDecision::Allow))
        }
    }

    fn ensure_known_profile(&self, profile_id: &str) -> Result<(), PolicyError> {
        if self.known_profiles.contains(profile_id) {
            Ok(())
        } else {
            Err(PolicyError::UnknownProfile(profile_id.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_CONFIG: &str = include_str!("../../../configs/config.example.toml");

    #[test]
    fn ephemeral_ttl_enforces_1_to_60_minute_bounds() {
        assert!(EphemeralTtl::new(0).is_err());
        assert!(EphemeralTtl::new(61).is_err());
        assert_eq!(EphemeralTtl::new(1).unwrap().minutes(), 1);
        assert_eq!(EphemeralTtl::new(60).unwrap().minutes(), 60);
    }

    #[test]
    fn policy_engine_enforces_allow_list_and_hitl_for_mcp() {
        let cfg = Config::from_toml_str(EXAMPLE_CONFIG).unwrap();
        let engine = PolicyEngine::from_config(&cfg);
        let mcp_actor = Actor::Mcp("coding-agent".to_string());

        // Allow-listed profile connects automatically.
        assert_eq!(
            engine.check_connect(&mcp_actor, "home-wg").unwrap(),
            PolicyDecision::Allow
        );

        // Sensitive profile requires HITL approval.
        assert!(matches!(
            engine.check_connect(&mcp_actor, "work-forti").unwrap(),
            PolicyDecision::RequireApproval { .. }
        ));

        // Unknown / attacker-supplied profile is rejected outright.
        assert_eq!(
            engine.check_connect(&mcp_actor, "attacker-proxy"),
            Err(PolicyError::UnknownProfile("attacker-proxy".to_string()))
        );

        // Ephemeral route requires approval and enforces TTL cap.
        assert!(matches!(
            engine
                .check_add_temp_route(&mcp_actor, "home-wg", 30)
                .unwrap()
                .1,
            PolicyDecision::RequireApproval { .. }
        ));
        assert_eq!(
            engine.check_add_temp_route(&mcp_actor, "home-wg", 120),
            Err(PolicyError::InvalidTtl(120))
        );

        // Direct human CLI actions are allowed for known profiles.
        assert_eq!(
            engine.check_connect(&Actor::Cli, "work-forti").unwrap(),
            PolicyDecision::Allow
        );
    }
}
