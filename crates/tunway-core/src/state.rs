use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::adapter::TunnelStatus;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("failed to create state directory '{path}': {source}")]
    CreateDir {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("corrupt stored value in column '{column}': {detail}")]
    CorruptData {
        column: &'static str,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSessionRecord {
    pub session_id: String,
    pub profile_id: String,
    pub runtime_kind: String,
    pub pid_or_container_id: String,
    pub process_start_ticks: Option<u64>,
    pub status: TunnelStatus,
    pub bound_port: u16,
    pub started_at: DateTime<Utc>,
    pub last_healthcheck_at: Option<DateTime<Utc>>,
    pub latency_ms: Option<u64>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralRuleRecord {
    pub rule_id: String,
    pub match_expr: String,
    pub target_profile: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    Auto,
    Approved,
    Denied,
}

impl ApprovalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }
}

impl std::str::FromStr for ApprovalStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            other => Err(format!("unknown approval status '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub approval_status: ApprovalStatus,
    pub result: String,
}

#[derive(Clone)]
pub struct StateStore {
    conn: Arc<Mutex<Connection>>,
}

impl StateStore {
    pub fn open(path: &Path) -> Result<Self, StateError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| StateError::CreateDir {
                path: parent.display().to_string(),
                source,
            })?;
        }

        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StateError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS tunnel_sessions (
                session_id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL,
                runtime_kind TEXT NOT NULL,
                pid_or_container_id TEXT NOT NULL,
                process_start_ticks INTEGER,
                status TEXT NOT NULL,
                bound_port INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                last_healthcheck_at TEXT,
                latency_ms INTEGER,
                bytes_tx INTEGER NOT NULL DEFAULT 0,
                bytes_rx INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_tunnel_sessions_profile_started
                ON tunnel_sessions (profile_id, started_at DESC);

            CREATE TABLE IF NOT EXISTS ephemeral_rules (
                rule_id TEXT PRIMARY KEY,
                match_expr TEXT NOT NULL,
                target_profile TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_ephemeral_rules_expires_at
                ON ephemeral_rules (expires_at);

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                approval_status TEXT NOT NULL,
                result TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
                ON audit_log (timestamp DESC);
            "#,
        )?;
        Ok(())
    }

    pub fn upsert_session(&self, record: &TunnelSessionRecord) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO tunnel_sessions (
                session_id, profile_id, runtime_kind, pid_or_container_id,
                process_start_ticks, status, bound_port, started_at,
                last_healthcheck_at, latency_ms, bytes_tx, bytes_rx
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(session_id) DO UPDATE SET
                status = excluded.status,
                last_healthcheck_at = excluded.last_healthcheck_at,
                latency_ms = excluded.latency_ms,
                bytes_tx = excluded.bytes_tx,
                bytes_rx = excluded.bytes_rx
            "#,
            params![
                record.session_id,
                record.profile_id,
                record.runtime_kind,
                record.pid_or_container_id,
                record.process_start_ticks.map(|v| v as i64),
                record.status.as_str(),
                i64::from(record.bound_port),
                record.started_at.to_rfc3339(),
                record.last_healthcheck_at.map(|ts| ts.to_rfc3339()),
                record.latency_ms.map(|v| v as i64),
                record.bytes_tx as i64,
                record.bytes_rx as i64,
            ],
        )?;
        Ok(())
    }

    pub fn update_session_health(
        &self,
        session_id: &str,
        status: TunnelStatus,
        latency_ms: Option<u64>,
    ) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            r#"
            UPDATE tunnel_sessions
            SET status = ?1, last_healthcheck_at = ?2, latency_ms = ?3
            WHERE session_id = ?4
            "#,
            params![
                status.as_str(),
                Utc::now().to_rfc3339(),
                latency_ms.map(|v| v as i64),
                session_id,
            ],
        )?;
        Ok(())
    }

    pub fn mark_session_stopped(&self, session_id: &str) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            "UPDATE tunnel_sessions SET status = 'stopped' WHERE session_id = ?1",
            params![session_id],
        )?;
        Ok(())
    }

    pub fn list_active_sessions(&self) -> Result<Vec<TunnelSessionRecord>, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT session_id, profile_id, runtime_kind, pid_or_container_id,
                   process_start_ticks, status, bound_port, started_at,
                   last_healthcheck_at, latency_ms, bytes_tx, bytes_rx
            FROM tunnel_sessions
            WHERE status != 'stopped'
            ORDER BY started_at ASC
            "#,
        )?;
        let rows = stmt.query_map([], map_session_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn latest_session_for_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<TunnelSessionRecord>, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT session_id, profile_id, runtime_kind, pid_or_container_id,
                   process_start_ticks, status, bound_port, started_at,
                   last_healthcheck_at, latency_ms, bytes_tx, bytes_rx
            FROM tunnel_sessions
            WHERE profile_id = ?1
            ORDER BY started_at DESC
            LIMIT 1
            "#,
        )?;
        Ok(stmt
            .query_row(params![profile_id], map_session_row)
            .optional()?)
    }

    pub fn insert_ephemeral_rule(&self, rule: &EphemeralRuleRecord) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO ephemeral_rules (
                rule_id, match_expr, target_profile, created_by, created_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![
                rule.rule_id,
                rule.match_expr,
                rule.target_profile,
                rule.created_by,
                rule.created_at.to_rfc3339(),
                rule.expires_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_active_ephemeral_rules(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<EphemeralRuleRecord>, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT rule_id, match_expr, target_profile, created_by, created_at, expires_at
            FROM ephemeral_rules
            WHERE expires_at > ?1
            ORDER BY created_at ASC
            "#,
        )?;
        let rows = stmt.query_map(params![now.to_rfc3339()], |row| {
            let created_raw: String = row.get(4)?;
            let expires_raw: String = row.get(5)?;
            Ok(EphemeralRuleRecord {
                rule_id: row.get(0)?,
                match_expr: row.get(1)?,
                target_profile: row.get(2)?,
                created_by: row.get(3)?,
                created_at: parse_rfc3339_sql(&created_raw)?,
                expires_at: parse_rfc3339_sql(&expires_raw)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_ephemeral_rule(&self, rule_id: &str) -> Result<bool, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM ephemeral_rules WHERE rule_id = ?1",
            params![rule_id],
        )?;
        Ok(deleted > 0)
    }

    pub fn purge_expired_ephemeral_rules(&self, now: DateTime<Utc>) -> Result<usize, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM ephemeral_rules WHERE expires_at <= ?1",
            params![now.to_rfc3339()],
        )?;
        Ok(deleted)
    }

    pub fn append_audit(&self, entry: &AuditEntry) -> Result<(), StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO audit_log (timestamp, actor, action, target, approval_status, result)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![
                entry.timestamp.to_rfc3339(),
                entry.actor,
                entry.action,
                entry.target,
                entry.approval_status.as_str(),
                entry.result,
            ],
        )?;
        Ok(())
    }

    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StateError> {
        let conn = self.conn.lock().expect("state store mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT timestamp, actor, action, target, approval_status, result
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let ts_raw: String = row.get(0)?;
            let approval_raw: String = row.get(4)?;
            let approval_status = approval_raw.parse::<ApprovalStatus>().map_err(|msg| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
                )
            })?;
            Ok(AuditEntry {
                timestamp: parse_rfc3339_sql(&ts_raw)?,
                actor: row.get(1)?,
                action: row.get(2)?,
                target: row.get(3)?,
                approval_status,
                result: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn map_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TunnelSessionRecord> {
    let status_raw: String = row.get(5)?;
    let status = status_raw.parse::<TunnelStatus>().map_err(|msg| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    })?;
    let started_raw: String = row.get(7)?;
    let last_hc_raw: Option<String> = row.get(8)?;

    Ok(TunnelSessionRecord {
        session_id: row.get(0)?,
        profile_id: row.get(1)?,
        runtime_kind: row.get(2)?,
        pid_or_container_id: row.get(3)?,
        process_start_ticks: row.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        status,
        bound_port: row.get::<_, i64>(6)? as u16,
        started_at: parse_rfc3339_sql(&started_raw)?,
        last_healthcheck_at: match last_hc_raw {
            Some(raw) => Some(parse_rfc3339_sql(&raw)?),
            None => None,
        },
        latency_ms: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
        bytes_tx: row.get::<_, i64>(10)? as u64,
        bytes_rx: row.get::<_, i64>(11)? as u64,
    })
}

fn parse_rfc3339_sql(raw: &str) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn state_store_tracks_sessions_ttl_rules_and_audit_log() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("state.sqlite");
        let store = StateStore::open(&db_path).expect("state store opens");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let now = Utc::now();
        let session = TunnelSessionRecord {
            session_id: "sess-1".to_string(),
            profile_id: "home-wg".to_string(),
            runtime_kind: "process".to_string(),
            pid_or_container_id: "4242".to_string(),
            process_start_ticks: Some(987_654),
            status: TunnelStatus::Healthy,
            bound_port: 1083,
            started_at: now,
            last_healthcheck_at: Some(now),
            latency_ms: Some(15),
            bytes_tx: 1024,
            bytes_rx: 2048,
        };
        store.upsert_session(&session).unwrap();
        assert_eq!(store.list_active_sessions().unwrap().len(), 1);

        store
            .update_session_health("sess-1", TunnelStatus::Degraded, None)
            .unwrap();
        let latest = store
            .latest_session_for_profile("home-wg")
            .unwrap()
            .unwrap();
        assert_eq!(latest.status, TunnelStatus::Degraded);

        store.mark_session_stopped("sess-1").unwrap();
        assert!(store.list_active_sessions().unwrap().is_empty());

        // Ephemeral rules expiration sweep.
        store
            .insert_ephemeral_rule(&EphemeralRuleRecord {
                rule_id: "r-expired".to_string(),
                match_expr: "*.old.internal".to_string(),
                target_profile: "home-wg".to_string(),
                created_by: "agent:codex".to_string(),
                created_at: now - Duration::minutes(40),
                expires_at: now - Duration::minutes(10),
            })
            .unwrap();
        store
            .insert_ephemeral_rule(&EphemeralRuleRecord {
                rule_id: "r-active".to_string(),
                match_expr: "*.staging.internal".to_string(),
                target_profile: "home-wg".to_string(),
                created_by: "agent:codex".to_string(),
                created_at: now,
                expires_at: now + Duration::minutes(30),
            })
            .unwrap();

        assert_eq!(store.list_active_ephemeral_rules(now).unwrap().len(), 1);
        assert_eq!(store.purge_expired_ephemeral_rules(now).unwrap(), 1);
        assert!(store.delete_ephemeral_rule("r-active").unwrap());
        assert!(!store.delete_ephemeral_rule("r-active").unwrap());
        assert!(store.list_active_ephemeral_rules(now).unwrap().is_empty());

        // Audit log.
        store
            .append_audit(&AuditEntry {
                timestamp: now,
                actor: "cli".to_string(),
                action: "connect".to_string(),
                target: "home-wg".to_string(),
                approval_status: ApprovalStatus::Auto,
                result: "ok".to_string(),
            })
            .unwrap();
        let recent = store.recent_audit(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].target, "home-wg");
    }
}
