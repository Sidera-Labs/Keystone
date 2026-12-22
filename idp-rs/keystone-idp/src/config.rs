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
    /// `KEYSTONE_AUTH_RATE_LIMIT`: `/auth` requests allowed per client IP
    /// per window (#105). Default 30.
    pub auth_rate_limit: u32,
    /// `KEYSTONE_AUTH_RATE_WINDOW_SECS`: the `/auth` rate-limit window in
    /// seconds (#105). Default 60.
    pub auth_rate_window_secs: u64,
    /// `KEYSTONE_INTERACTION_TTL_SECS`: how long a pending sign-in (`/auth`
    /// interaction row and its `ks_interaction` cookie) lives (#105).
    /// Default 600 (10 minutes).
    pub interaction_ttl_secs: u64,
    /// `KEYSTONE_PENDING_INTERACTIONS_MAX`: live pending sign-in rows allowed
    /// at once; a new `/auth` that would add one past this gets 429 (#105).
    /// Default 10 000.
    pub pending_interactions_max: usize,
    /// `KEYSTONE_SESSION_IDLE_SECS`: idle timeout in seconds for IdP sessions
    /// (`ks_session`). Default 28 800 (8 hours); 0 and invalid values refuse
    /// to boot (#9). Never extends past the 14-day absolute session lifetime.
    pub session_idle_secs: u64,
    /// `KEYSTONE_KEY_OVERLAP_SECS`: seconds a rotated-out signing key stays in
    /// `/jwks` for token verification before retiring (#3). Default 86 400 (24h).
    /// `0` retires the previous key immediately.
    pub key_overlap_secs: u64,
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
        let auth_rate_limit = positive_env("KEYSTONE_AUTH_RATE_LIMIT", 30)? as u32;
        let auth_rate_window_secs = positive_env("KEYSTONE_AUTH_RATE_WINDOW_SECS", 60)?;
        let interaction_ttl_secs = positive_env("KEYSTONE_INTERACTION_TTL_SECS", 600)?;
        let pending_interactions_max =
            positive_env("KEYSTONE_PENDING_INTERACTIONS_MAX", 10_000)? as usize;
        let session_idle_secs = positive_env("KEYSTONE_SESSION_IDLE_SECS", 8 * 60 * 60)?;
        let key_overlap_secs = non_negative_env(
            "KEYSTONE_KEY_OVERLAP_SECS",
            crate::keys::DEFAULT_OVERLAP_SECS,
        )?;

        let demo_password = env::var("KEYSTONE_DEMO_PASSWORD").unwrap_or_default();
        let demo_client_secret = env::var("DEMO_CLIENT_SECRET").unwrap_or_default();
        assert_boot_secrets(&demo_password, &demo_client_secret, dev)?;
        drop((demo_password, demo_client_secret));
        assert_issuer_scheme(&issuer, dev)?;

        Ok(Self {
            port,
            issuer,
            dev,
            trusted_proxies,
            setup_trust_gateway,
            hsts_max_age,
            auth_rate_limit,
            auth_rate_window_secs,
            interaction_ttl_secs,
            pending_interactions_max,
            session_idle_secs,
            key_overlap_secs,
        })
    }
}

/// True when ISSUER is exactly `https://` followed by a non-empty host, with
/// no surrounding or inner whitespace and a lowercase scheme (#106).
///
/// The raw ISSUER is also the `iss` claim and the discovery issuer, so it is
/// never normalized. The boot check, `Secure` cookies and HSTS all use this
/// one test, so they cannot disagree about what counts as https.
pub fn issuer_is_https(issuer: &str) -> bool {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return false;
    };
    if issuer.chars().any(char::is_whitespace) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !host.is_empty()
}

impl Config {
    /// See [`issuer_is_https`].
    pub fn issuer_is_https(&self) -> bool {
        issuer_is_https(&self.issuer)
    }
}

/// Outside development, ISSUER must be an exact lowercase `https://` URL with
/// a host (#106). An `http://` ISSUER drops the `Secure` flag on cookies and
/// turns off HSTS, so a typo in production would quietly downgrade every
/// session. There is no override; development (`KEYSTONE_DEV=1` or `true`)
/// still allows `http://localhost` and `http://127.0.0.1`. The message does
/// not echo the ISSUER value.
fn assert_issuer_scheme(issuer: &str, dev: bool) -> Result<(), SecurityError> {
    if dev || issuer_is_https(issuer) {
        return Ok(());
    }
    Err(SecurityError::new(
        "ISSUER must be an https:// URL with a host, lowercase scheme and no surrounding \
         whitespace, outside development: a plain-http ISSUER drops Secure cookies and HSTS. \
         Set ISSUER=https://<your-idp-host>, or for a local lab run `cp .env.example .env` \
         (sets KEYSTONE_DEV=1).",
    ))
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

/// A whole number greater than zero from the environment; unset or empty is
/// `default`. Anything else refuses to boot, so a typo cannot silently turn a
/// limit off.
fn non_negative_env(name: &str, default: u64) -> Result<u64, SecurityError> {
    match env::var(name) {
        Err(_) => Ok(default),
        Ok(v) if v.trim().is_empty() => Ok(default),
        Ok(v) => v.trim().parse::<u64>().map_err(|_| {
            SecurityError::new(format!(
                "{name} must be a whole number of seconds (0 allowed), got `{v}`"
            ))
        }),
    }
}

fn positive_env(name: &str, default: u64) -> Result<u64, SecurityError> {
    match env::var(name) {
        Err(_) => Ok(default),
        Ok(v) if v.trim().is_empty() => Ok(default),
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(n) if n > 0 && n <= u32::MAX as u64 => Ok(n),
            _ => Err(SecurityError::new(format!(
                "{name} must be a whole number from 1 to {}, got `{v}`",
                u32::MAX
            ))),
        },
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
            auth_rate_limit: 30,
            auth_rate_window_secs: 60,
            interaction_ttl_secs: 600,
            pending_interactions_max: 10_000,
            session_idle_secs: 8 * 60 * 60,
            key_overlap_secs: crate::keys::DEFAULT_OVERLAP_SECS,
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.to_ascii_lowercase().contains("password"));
        assert!(!debug.to_ascii_lowercase().contains("secret"));
        assert_eq!(cfg.issuer, "http://localhost:3000");
    }

    #[test]
    fn production_requires_an_https_issuer() {
        for issuer in [
            "http://example.com",
            "HTTP://example.com",
            "Http://localhost:3000",
            "http://localhost:3000",
            "ftp://example.com",
            "example.com",
            "",
            // Not exact lowercase, or padded.
            "HTTPS://idp.example.com",
            "Https://idp.example.com",
            " https://idp.example.com",
            "https://idp.example.com ",
            "https://idp.example.com\n",
            // No host.
            "https://",
            "https:///path",
            "https://:8443",
            "https://idp.example .com",
        ] {
            assert!(assert_issuer_scheme(issuer, false).is_err(), "{issuer:?}");
            assert!(!issuer_is_https(issuer), "{issuer:?}");
        }
        for issuer in [
            "https://idp.example.com",
            "https://idp.example.com/",
            "https://localhost:3443",
            "https://[::1]:3443",
        ] {
            assert!(assert_issuer_scheme(issuer, false).is_ok(), "{issuer:?}");
            assert!(issuer_is_https(issuer), "{issuer:?}");
        }
        // Development still allows loopback http.
        for issuer in [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "HTTP://localhost",
        ] {
            assert!(assert_issuer_scheme(issuer, true).is_ok(), "{issuer:?}");
        }
    }
}
