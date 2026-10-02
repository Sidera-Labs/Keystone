//! Runtime configuration. Secrets must come from the environment — never from source.
//!
//! Boot asserts validate demo password / client secret, then **drop** them — they must
//! not ride on this `Clone`/`Debug` HTTP config or axum `State`.

use std::env;

use crate::security::{assert_boot_secrets, SecurityError};

/// HTTP-facing process config (safe for axum `State`). No secrets.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub issuer: String,
    pub dev: bool,
    /// `KEYSTONE_TRUST_PROXY`: take the client address from `X-Forwarded-For`.
    pub trust_proxy: bool,
    /// `KEYSTONE_SETUP_TRUST_GATEWAY`: first-run setup also accepts the
    /// container's default gateway (compose publishes on host loopback only).
    pub setup_trust_gateway: bool,
}

impl Config {
    /// Load HTTP config and enforce boot security gates.
    ///
    /// Reads `KEYSTONE_DEMO_PASSWORD` / `DEMO_CLIENT_SECRET` only long enough to
    /// `assert_boot_secrets`, then drops them. Does not invent defaults.
    pub fn from_env() -> Result<Self, SecurityError> {
        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let issuer = env::var("ISSUER").unwrap_or_else(|_| format!("http://localhost:{port}"));
        let dev = env_flag("KEYSTONE_DEV");
        let trust_proxy = env_flag("KEYSTONE_TRUST_PROXY");
        let setup_trust_gateway = env_flag("KEYSTONE_SETUP_TRUST_GATEWAY");

        let demo_password = env::var("KEYSTONE_DEMO_PASSWORD").unwrap_or_default();
        let demo_client_secret = env::var("DEMO_CLIENT_SECRET").unwrap_or_default();
        assert_boot_secrets(&demo_password, &demo_client_secret, dev)?;
        drop((demo_password, demo_client_secret));

        Ok(Self {
            port,
            issuer,
            dev,
            trust_proxy,
            setup_trust_gateway,
        })
    }
}

fn env_flag(name: &str) -> bool {
    matches!(
        env::var(name)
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
    fn http_config_has_no_secret_fields() {
        let cfg = Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: false,
            trust_proxy: false,
            setup_trust_gateway: false,
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.to_ascii_lowercase().contains("password"));
        assert!(!debug.to_ascii_lowercase().contains("secret"));
        assert_eq!(cfg.issuer, "http://localhost:3000");
    }
}
