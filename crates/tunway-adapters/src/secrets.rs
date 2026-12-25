use std::process::Stdio;

use thiserror::Error;
use tokio::process::Command;

use tunway_core::secret::SecretValue;

#[derive(Debug, Error)]
pub enum SecretBrokerError {
    #[error("unsupported secret reference '{0}' (expected keyring://, pass://, or env://)")]
    UnsupportedScheme(String),
    #[error("environment variable '{0}' is not set or empty")]
    MissingEnvVar(String),
    #[error("invalid keyring reference '{0}' (expected keyring://<service>/<account>)")]
    InvalidKeyringRef(String),
    #[error("secret backend '{backend}' failed: {detail}")]
    BackendFailed {
        backend: &'static str,
        detail: String,
    },
}

/// Resolves a `keyring://`, `pass://`, or `env://` reference into a zeroizing `SecretValue`.
/// Never accepts inline plaintext secrets.
pub async fn resolve_secret_ref(secret_ref: &str) -> Result<SecretValue, SecretBrokerError> {
    let trimmed = secret_ref.trim();

    if let Some(var_name) = trimmed.strip_prefix("env://") {
        let var_name = var_name.trim();
        if var_name.is_empty() {
            return Err(SecretBrokerError::UnsupportedScheme(trimmed.to_string()));
        }
        let value = std::env::var(var_name)
            .map_err(|_| SecretBrokerError::MissingEnvVar(var_name.to_string()))?;
        if value.is_empty() {
            return Err(SecretBrokerError::MissingEnvVar(var_name.to_string()));
        }
        return Ok(SecretValue::new(value));
    }

    if let Some(pass_entry) = trimmed.strip_prefix("pass://") {
        let pass_entry = pass_entry.trim();
        if pass_entry.is_empty() {
            return Err(SecretBrokerError::UnsupportedScheme(trimmed.to_string()));
        }
        let output = Command::new("pass")
            .arg("show")
            .arg(pass_entry)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|err| SecretBrokerError::BackendFailed {
                backend: "pass",
                detail: format!("{err} (ensure `pass` is installed and initialized)"),
            })?;

        if !output.status.success() {
            return Err(SecretBrokerError::BackendFailed {
                backend: "pass",
                detail: format!(
                    "pass exited with {} for entry '{pass_entry}'",
                    output.status
                ),
            });
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let first_line = raw.lines().next().unwrap_or("").to_string();
        if first_line.is_empty() {
            return Err(SecretBrokerError::BackendFailed {
                backend: "pass",
                detail: format!("pass entry '{pass_entry}' returned an empty secret"),
            });
        }
        return Ok(SecretValue::new(first_line));
    }

    if let Some(keyring_path) = trimmed.strip_prefix("keyring://") {
        let Some((service, account)) = keyring_path.split_once('/') else {
            return Err(SecretBrokerError::InvalidKeyringRef(trimmed.to_string()));
        };
        let service = service.trim();
        let account = account.trim();
        if service.is_empty() || account.is_empty() {
            return Err(SecretBrokerError::InvalidKeyringRef(trimmed.to_string()));
        }

        let output = Command::new("secret-tool")
            .args(["lookup", "service", service, "account", account])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|err| SecretBrokerError::BackendFailed {
                backend: "keyring",
                detail: format!("{err} (install libsecret / secret-tool)"),
            })?;

        if !output.status.success() {
            return Err(SecretBrokerError::BackendFailed {
                backend: "keyring",
                detail: format!(
                    "no keyring secret found for service='{service}' account='{account}' (store one with `secret-tool store --label=\"tunway {account}\" service {service} account {account}`)"
                ),
            });
        }

        let value = String::from_utf8_lossy(&output.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if value.is_empty() {
            return Err(SecretBrokerError::BackendFailed {
                backend: "keyring",
                detail: format!("keyring entry '{service}/{account}' is empty"),
            });
        }
        return Ok(SecretValue::new(value));
    }

    Err(SecretBrokerError::UnsupportedScheme(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_env_secret_and_rejects_plaintext_or_bad_keyring_ref() {
        let key = "TUNWAY_TEST_SECRET_BROKER_VAR";
        // SAFETY: isolated test-only env variable name.
        unsafe { std::env::set_var(key, "s3cr3t-value") };
        let resolved = resolve_secret_ref(&format!("env://{key}")).await.unwrap();
        assert_eq!(resolved.expose(), "s3cr3t-value");
        assert_eq!(format!("{resolved:?}"), "[REDACTED]");
        unsafe { std::env::remove_var(key) };

        assert!(matches!(
            resolve_secret_ref("plaintext-password").await.unwrap_err(),
            SecretBrokerError::UnsupportedScheme(_)
        ));
        assert!(matches!(
            resolve_secret_ref("keyring://missing-slash")
                .await
                .unwrap_err(),
            SecretBrokerError::InvalidKeyringRef(_)
        ));
    }
}
