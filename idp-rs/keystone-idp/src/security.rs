//! Security helpers and denylists (parity with JS `security.js`).
//!
//! No default secrets are shipped in this crate. Callers must supply
//! `DEMO_CLIENT_SECRET` / `KEYSTONE_DEMO_PASSWORD` from the environment when those
//! features land; denylist checks reject known placeholders outside labeled dev.

/// Passwords that must never be accepted (JS parity).
pub const PASSWORD_DENYLIST: &[&str] = &[
    "changeme",
    "password",
    "admin",
    "123456",
    "letmein",
    "demo",
    "keystone",
    "secret",
];

/// Client secrets that must never ship in non-dev (JS parity).
pub const CLIENT_SECRET_DENYLIST: &[&str] = &[
    "local-demo-secret",
    "changeme",
    "secret",
    "password",
    "client-secret",
];

pub fn is_denied_password(password: &str) -> bool {
    let lower = password.to_ascii_lowercase();
    PASSWORD_DENYLIST.iter().any(|d| *d == lower)
}

pub fn is_denied_client_secret(secret: &str) -> bool {
    CLIENT_SECRET_DENYLIST.iter().any(|d| *d == secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_catches_placeholders() {
        assert!(is_denied_password("changeme"));
        assert!(is_denied_client_secret("local-demo-secret"));
        assert!(!is_denied_password("unique-strong-passphrase"));
    }
}
