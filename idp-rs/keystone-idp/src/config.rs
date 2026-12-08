//! Runtime configuration. Secrets must come from the environment — never from source.
//!
//! Boot asserts validate demo password / client secret, then **drop** them — they must
//! not ride on this `Clone`/`Debug` HTTP config or axum `State`.

use std::env;

use crate::proxy::TrustedProxies;
use crate::security::{assert_boot_secrets, SecurityError};

/// HTTP-facing process config (safe for axum `State`). No secrets.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub issuer: String,
    pub dev: bool,
    /// `KEYSTONE_TRUST_PROXY` + `KEYSTONE_TRUSTED_PROXIES`: TCP peers whose
    /// `X-Forwarded-For` names the client (rightmost untrusted hop). Empty
    /// means forwarded headers are ignored. Never used by `/setup`.
    pub trusted_proxies: TrustedProxies,
    /// `KEYSTONE_SETUP_TRUST_GATEWAY`: first-run setup also accepts the
    /// container's default gateway as a TCP peer (compose publishes on host
    /// loopback only). Never compared against forwarded headers.
    pub setup_trust_gateway: bool,
    /// `KEYSTONE_HSTS_MAX_AGE`: seconds in `Strict-Transport-Security`.
    /// `None` = default (one year). Sent only when `ISSUER` is `https:` and
    /// not in development; `Some(0)` turns it off (#85).
    pub hsts_max_age: Option<u64>,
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
        let dev = dev_mode(env::var("KEYSTONE_DEV").ok().as_deref());
        let trusted_proxies = trusted_proxies(
            env_flag("KEYSTONE_TRUST_PROXY"),
            &env::var("KEYSTONE_TRUSTED_PROXIES").unwrap_or_default(),
        )?;
        let setup_trust_gateway = env_flag("KEYSTONE_SETUP_TRUST_GATEWAY");
        let hsts_max_age = hsts_max_age(env::var("KEYSTONE_HSTS_MAX_AGE").ok().as_deref())?;

        let demo_password = env::var("KEYSTONE_DEMO_PASSWORD").unwrap_or_default();
        let demo_client_secret = env::var("DEMO_CLIENT_SECRET").unwrap_or_default();
        assert_boot_secrets(&demo_password, &demo_client_secret, dev)?;
        drop((demo_password, demo_client_secret));

        Ok(Self {
            port,
            issuer,
            dev,
            trusted_proxies,
            setup_trust_gateway,
            hsts_max_age,
        })
    }
}

/// Development is opt-in: only the exact values `1` and `true` enable it.
fn dev_mode(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true"))
}

/// Forwarded headers need both the opt-in and an explicit allowlist. The
/// opt-in alone used to trust any peer's `X-Forwarded-For`; now it refuses
/// to boot, in development too.
fn trusted_proxies(trust_proxy: bool, list: &str) -> Result<TrustedProxies, SecurityError> {
    let parsed = TrustedProxies::parse(list)
        .map_err(|e| SecurityError::new(format!("KEYSTONE_TRUSTED_PROXIES: {e}")))?;
    if !trust_proxy {
        if !parsed.is_empty() {
            tracing::warn!(
                "KEYSTONE_TRUSTED_PROXIES is set but KEYSTONE_TRUST_PROXY is not; \
                 forwarded headers stay ignored"
            );
        }
        return Ok(TrustedProxies::default());
    }
    if parsed.is_empty() {
        return Err(SecurityError::new(
            "KEYSTONE_TRUST_PROXY is set without KEYSTONE_TRUSTED_PROXIES. \
List the reverse proxy's IPs or CIDRs (for example KEYSTONE_TRUSTED_PROXIES=172.30.84.2), \
or unset KEYSTONE_TRUST_PROXY; the IdP will not trust X-Forwarded-For from any peer.",
        ));
    }
    tracing::info!(trusted_proxies = %parsed, "X-Forwarded-For honored only from these peers");
    Ok(parsed)
}

/// Default `Strict-Transport-Security` max-age: one year, as in the
/// `docs/deploy-tls.md` proxy examples.
pub const DEFAULT_HSTS_MAX_AGE: u64 = 31_536_000;

/// `KEYSTONE_HSTS_MAX_AGE`: unset or empty is the default; otherwise whole
/// seconds (`0` disables HSTS). Anything else refuses to boot.
fn hsts_max_age(value: Option<&str>) -> Result<Option<u64>, SecurityError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => v.parse::<u64>().map(Some).map_err(|_| {
            SecurityError::new(format!(
                "KEYSTONE_HSTS_MAX_AGE must be a whole number of seconds (0 disables HSTS), got `{v}`"
            ))
        }),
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
    fn development_requires_explicit_opt_in() {
        for value in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("garbage"),
            Some("yes"),
            Some("TRUE"),
            Some(" 1 "),
        ] {
            assert!(!dev_mode(value), "unexpected dev mode for {value:?}");
        }
        for value in [Some("1"), Some("true")] {
            assert!(dev_mode(value));
        }
    }

    #[test]
    fn trust_proxy_needs_an_allowlist() {
        let err = trusted_proxies(true, "").unwrap_err();
        assert!(err.message().contains("KEYSTONE_TRUSTED_PROXIES"));
        assert!(trusted_proxies(true, " , ").is_err());
        assert!(trusted_proxies(true, "0.0.0.0/0").is_err());
        let err = trusted_proxies(true, "0.0.0.0/1,128.0.0.0/1").unwrap_err();
        assert!(err.message().contains("`0.0.0.0/1`"));
        assert!(err.message().contains("/8"));
        assert!(trusted_proxies(true, "::/1,8000::/1").is_err());
        assert!(trusted_proxies(true, "::ffff:0:0/97").is_err());
        assert!(trusted_proxies(true, "caddy").is_err());
        let ok = trusted_proxies(true, "172.30.84.2, 10.0.0.0/8").unwrap();
        assert!(ok.contains("10.1.2.3".parse().unwrap()));
        // A bad list is refused even with the flag off.
        assert!(trusted_proxies(false, "caddy").is_err());
        let ok = trusted_proxies(true, "172.30.84.2").unwrap();
        assert!(ok.contains("172.30.84.2".parse().unwrap()));
        // The list alone does not turn forwarded headers on.
        assert!(trusted_proxies(false, "172.30.84.2").unwrap().is_empty());
        assert!(trusted_proxies(false, "").unwrap().is_empty());
    }

    #[test]
    fn hsts_max_age_parsing() {
        assert_eq!(hsts_max_age(None).unwrap(), None);
        assert_eq!(hsts_max_age(Some("")).unwrap(), None);
        assert_eq!(hsts_max_age(Some(" 0 ")).unwrap(), Some(0));
        assert_eq!(hsts_max_age(Some("600")).unwrap(), Some(600));
        for bad in ["-1", "1y", "3.5", "abc"] {
            assert!(hsts_max_age(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn http_config_has_no_secret_fields() {
        let cfg = Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: false,
            trusted_proxies: TrustedProxies::default(),
            setup_trust_gateway: false,
            hsts_max_age: None,
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.to_ascii_lowercase().contains("password"));
        assert!(!debug.to_ascii_lowercase().contains("secret"));
        assert_eq!(cfg.issuer, "http://localhost:3000");
    }
}
