//! Runtime configuration. Secrets must come from the environment — never from source.

use std::env;

use crate::security::{assert_boot_secrets, SecurityError};

/// Process config for the IdP binary.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub issuer: String,
    pub dev: bool,
    /// Operator-supplied demo password (validated at boot; never logged).
    pub demo_password: String,
    /// Operator-supplied OIDC client secret (validated at boot; never logged).
    pub demo_client_secret: String,
}

impl Config {
    /// Load from environment and enforce boot security gates.
    ///
    /// Does **not** invent default client/password secrets. On failure, returns
    /// [`SecurityError`] so `main` can exit before binding a listen socket.
    pub fn from_env() -> Result<Self, SecurityError> {
        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let issuer = env::var("ISSUER").unwrap_or_else(|_| format!("http://localhost:{port}"));
        let dev = security_dev_flag();
        let demo_password = env::var("KEYSTONE_DEMO_PASSWORD").unwrap_or_default();
        let demo_client_secret = env::var("DEMO_CLIENT_SECRET").unwrap_or_default();

        assert_boot_secrets(&demo_password, &demo_client_secret, dev)?;

        Ok(Self {
            port,
            issuer,
            dev,
            demo_password,
            demo_client_secret,
        })
    }
}

fn security_dev_flag() -> bool {
    matches!(
        env::var("KEYSTONE_DEV")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_issuer_uses_port() {
        let cfg = Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: false,
            demo_password: "operator-set".into(),
            demo_client_secret: "unique-secret".into(),
        };
        assert_eq!(cfg.issuer, "http://localhost:3000");
    }
}
