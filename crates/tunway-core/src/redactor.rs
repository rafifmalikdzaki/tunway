use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::secret::SecretValue;

pub const REDACTED_MARKER: &str = "[REDACTED]";

#[derive(Debug, Error)]
pub enum RedactorError {
    #[error("invalid redaction regex '{pattern}': {source}")]
    InvalidPattern {
        pattern: String,
        #[source]
        source: regex::Error,
    },
}

struct ReplacementRule {
    regex: Regex,
    replacement: &'static str,
}

/// Scrubs credentials, tokens, cookies, and private keys from adapter stdout/stderr
/// before storing in memory, writing to disk, or returning over IPC/MCP.
pub struct LogRedactor {
    builtin_rules: Vec<ReplacementRule>,
    key_value_rules: Vec<Regex>,
    custom_rules: Vec<Regex>,
    literal_secrets: RwLock<Vec<String>>,
}

impl LogRedactor {
    pub fn from_patterns(patterns: &[String]) -> Result<Self, RedactorError> {
        let builtin_rules = vec![
            // PEM private key blocks
            ReplacementRule {
                regex: Regex::new(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("static PEM regex must compile"),
                replacement: REDACTED_MARKER,
            },
            // WireGuard private / preshared keys
            ReplacementRule {
                regex: Regex::new(r"(?i)\b(PrivateKey|PresharedKey)(\s*=\s*)([^\s]+)")
                    .expect("static WireGuard key regex must compile"),
                replacement: "${1}${2}[REDACTED]",
            },
            // Fortinet SAML/session cookie
            ReplacementRule {
                regex: Regex::new(r"(?i)\b(SVPNCOOKIE)(\s*=\s*)([^;\s]+)")
                    .expect("static SVPNCOOKIE regex must compile"),
                replacement: "${1}${2}[REDACTED]",
            },
            // Bearer authorization tokens
            ReplacementRule {
                regex: Regex::new(r"(?i)\b(Bearer)(\s+)([A-Za-z0-9._\-~+/]+=*)")
                    .expect("static Bearer regex must compile"),
                replacement: "${1}${2}[REDACTED]",
            },
            // URL embedded credentials: scheme://user:pass@host
            ReplacementRule {
                regex: Regex::new(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/@\s]+:)([^@\s]+)(@)")
                    .expect("static URL credentials regex must compile"),
                replacement: "${1}[REDACTED]${3}",
            },
        ];

        let mut key_value_rules = Vec::new();
        let mut custom_rules = Vec::new();

        for raw in patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Validate user-supplied regex syntax first.
            let compiled = Regex::new(trimmed).map_err(|source| RedactorError::InvalidPattern {
                pattern: trimmed.to_string(),
                source,
            })?;

            if is_plain_identifier(trimmed) {
                // Match key=value, key: value, --key value, or JSON "key": "value"
                let kv_expr = format!(
                    r#"(?i)(["']?\b{}["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)"#,
                    regex::escape(trimmed)
                );
                let kv_regex =
                    Regex::new(&kv_expr).map_err(|source| RedactorError::InvalidPattern {
                        pattern: trimmed.to_string(),
                        source,
                    })?;
                key_value_rules.push(kv_regex);
            } else {
                custom_rules.push(compiled);
            }
        }

        Ok(Self {
            builtin_rules,
            key_value_rules,
            custom_rules,
            literal_secrets: RwLock::new(Vec::new()),
        })
    }

    pub fn with_defaults() -> Self {
        let defaults = [
            "password",
            "token",
            "otp",
            "private_key",
            "cookie",
            "secret",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect::<Vec<_>>();
        Self::from_patterns(&defaults).expect("default redaction patterns must compile")
    }

    /// Registers a concrete runtime secret so any verbatim occurrence in logs is scrubbed.
    pub fn register_literal_secret(&self, secret: &SecretValue) {
        let value = secret.expose();
        if value.len() < 4 {
            return;
        }
        let mut guard = self
            .literal_secrets
            .write()
            .expect("literal secrets lock poisoned");
        if !guard.iter().any(|existing| existing == value) {
            guard.push(value.to_string());
            // Longest secrets first so prefixes never leave trailing fragments exposed.
            guard.sort_by_key(|item| std::cmp::Reverse(item.len()));
        }
    }

    pub fn redact(&self, input: &str) -> String {
        let mut output = input.to_string();

        // 1. Scrub exact registered runtime secrets first.
        {
            let guard = self
                .literal_secrets
                .read()
                .expect("literal secrets lock poisoned");
            for secret in guard.iter() {
                if output.contains(secret.as_str()) {
                    output = output.replace(secret.as_str(), REDACTED_MARKER);
                }
            }
        }

        // 2. Scrub built-in structural secret formats.
        for rule in &self.builtin_rules {
            output = rule
                .regex
                .replace_all(&output, rule.replacement)
                .into_owned();
        }

        // 3. Scrub key-value pairs for configured field names.
        for kv in &self.key_value_rules {
            output = kv.replace_all(&output, "${1}[REDACTED]").into_owned();
        }

        // 4. Scrub custom regex patterns directly.
        for custom in &self.custom_rules {
            output = custom.replace_all(&output, REDACTED_MARKER).into_owned();
        }

        output
    }
}

fn is_plain_identifier(pattern: &str) -> bool {
    pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub stream: LogStream,
    pub message: String,
}

/// Bounded in-memory log buffer that always redacts lines prior to storage.
#[derive(Clone)]
pub struct LogRingBuffer {
    capacity: usize,
    redactor: Arc<LogRedactor>,
    entries: Arc<Mutex<VecDeque<LogEntry>>>,
}

impl LogRingBuffer {
    pub fn new(capacity: usize, redactor: Arc<LogRedactor>) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            redactor,
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(cap))),
        }
    }

    pub fn push(&self, stream: LogStream, raw_line: &str) {
        let redacted = self.redactor.redact(raw_line);
        let mut guard = self.entries.lock().expect("log ring buffer lock poisoned");
        if guard.len() == self.capacity {
            guard.pop_front();
        }
        guard.push_back(LogEntry {
            timestamp: Utc::now(),
            stream,
            message: redacted,
        });
    }

    pub fn tail(&self, limit: usize) -> Vec<LogEntry> {
        let guard = self.entries.lock().expect("log ring buffer lock poisoned");
        let len = guard.len();
        let skip = len.saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .expect("log ring buffer lock poisoned")
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_configured_key_value_patterns() {
        let redactor = LogRedactor::with_defaults();
        let line = r#"login failed password="MySecret123!" otp=482910 token: abcdef123456 cookie=sess_xyz"#;
        let out = redactor.redact(line);

        assert!(!out.contains("MySecret123!"));
        assert!(!out.contains("482910"));
        assert!(!out.contains("abcdef123456"));
        assert!(!out.contains("sess_xyz"));
        assert!(out.contains("password=[REDACTED]"));
        assert!(out.contains("otp=[REDACTED]"));
        assert!(out.contains("token: [REDACTED]"));
        assert!(out.contains("cookie=[REDACTED]"));
    }

    #[test]
    fn redacts_wireguard_keys_bearer_tokens_and_fortinet_cookies() {
        let redactor = LogRedactor::with_defaults();
        let wg = "PrivateKey = cGFzc3dvcmRfcHJpdmF0ZV9rZXlfMTIzNDU2Nzg5MA==";
        let bearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig";
        let forti = "auth established SVPNCOOKIE=00112233445566778899aabbccddeeff; HttpOnly";
        let set_cookie = "Set-Cookie: SVPNCOOKIE=00112233445566778899aabbccddeeff; HttpOnly";
        let url = "connecting to https://alice:topsecret@vpn.corp.example:443/remote";

        assert_eq!(redactor.redact(wg), "PrivateKey = [REDACTED]");
        assert_eq!(redactor.redact(bearer), "Authorization: Bearer [REDACTED]");
        assert_eq!(
            redactor.redact(forti),
            "auth established SVPNCOOKIE=[REDACTED]; HttpOnly"
        );
        assert_eq!(
            redactor.redact(set_cookie),
            "Set-Cookie: [REDACTED]; HttpOnly"
        );
        assert_eq!(
            redactor.redact(url),
            "connecting to https://alice:[REDACTED]@vpn.corp.example:443/remote"
        );
    }

    #[test]
    fn redacts_pem_private_key_blocks() {
        let redactor = LogRedactor::with_defaults();
        let pem = "start\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----\nend";
        let out = redactor.redact(pem);
        assert!(!out.contains("MIIEvQIBADAN"));
        assert_eq!(out, "start\n[REDACTED]\nend");
    }

    #[test]
    fn redacts_dynamically_registered_literal_secrets() {
        let redactor = LogRedactor::with_defaults();
        let runtime_secret = SecretValue::new("unusual-format-passphrase-9941");
        redactor.register_literal_secret(&runtime_secret);

        let line = "unexpected stderr echo: unusual-format-passphrase-9941 failed";
        let out = redactor.redact(line);
        assert_eq!(out, "unexpected stderr echo: [REDACTED] failed");
    }

    #[test]
    fn redacts_custom_regex_patterns() {
        let patterns = vec!["password".to_string(), r"ghp_[A-Za-z0-9]{10,}".to_string()];
        let redactor = LogRedactor::from_patterns(&patterns).expect("valid custom pattern");
        let out = redactor.redact("using ghp_1234567890abcdef for auth");
        assert_eq!(out, "using [REDACTED] for auth");
    }

    #[test]
    fn log_ring_buffer_redacts_before_storing_and_bounds_capacity() {
        let redactor = Arc::new(LogRedactor::with_defaults());
        let buf = LogRingBuffer::new(2, redactor);
        buf.push(LogStream::Stdout, "line 1 password=first");
        buf.push(LogStream::Stderr, "line 2 token=second");
        buf.push(LogStream::Stdout, "line 3 otp=third");

        assert_eq!(buf.len(), 2);
        let tail = buf.tail(5);
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].message, "line 2 token=[REDACTED]");
        assert_eq!(tail[1].message, "line 3 otp=[REDACTED]");
    }
}
