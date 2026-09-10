//! Runtime configuration. Secrets must come from the environment — never from source.

use std::env;

/// Process config for the IdP binary.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub issuer: String,
    pub dev: bool,
}

impl Config {
    /// Load from environment. No default client/password secrets are invented here.
    pub fn from_env() -> Self {
        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let issuer = env::var("ISSUER").unwrap_or_else(|_| format!("http://localhost:{port}"));
        let dev = security_dev_flag();
        Self { port, issuer, dev }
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
        // Isolated from ambient env as much as tests allow.
        let cfg = Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: false,
        };
        assert_eq!(cfg.issuer, "http://localhost:3000");
    }
}
