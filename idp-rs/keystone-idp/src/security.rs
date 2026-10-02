//! Security helpers and denylists (parity with JS `security.js`).
//!
//! Boot gates refuse unsafe lab defaults. No silent fallback to placeholders.

use std::fmt;

/// Passwords that must never be accepted (JS parity).
pub const PASSWORD_DENYLIST: &[&str] = &[
    "changeme", "password", "admin", "123456", "letmein", "demo", "keystone", "secret",
];

/// Client secrets that must never ship in non-dev (JS parity).
pub const CLIENT_SECRET_DENYLIST: &[&str] = &[
    "local-demo-secret",
    "changeme",
    "secret",
    "password",
    "client-secret",
];

/// Boot / assert failure with a clear operator-facing message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityError(String);

impl SecurityError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecurityError {}

pub fn is_denied_password(password: &str) -> bool {
    let lower = password.to_ascii_lowercase();
    PASSWORD_DENYLIST.iter().any(|d| *d == lower)
}

pub fn is_denied_client_secret(secret: &str) -> bool {
    CLIENT_SECRET_DENYLIST.contains(&secret)
}

/// Fail if demo password is unset or denylisted (JS `assertDemoPassword`).
pub fn assert_demo_password(password: &str) -> Result<(), SecurityError> {
    if password.is_empty() || is_denied_password(password) {
        return Err(SecurityError(
            "KEYSTONE_DEMO_PASSWORD is unset or on the denylist. \
Set a unique password in the environment; the IdP will not boot with a shipped placeholder."
                .into(),
        ));
    }
    Ok(())
}

/// Fail if client secret is missing; reject shipped placeholder unless labeled dev
/// (JS `assertClientSecret`).
pub fn assert_client_secret(secret: &str, dev: bool) -> Result<(), SecurityError> {
    if secret.is_empty() {
        return Err(SecurityError("DEMO_CLIENT_SECRET is required".into()));
    }
    if is_denied_client_secret(secret) && !dev {
        return Err(SecurityError(
            "DEMO_CLIENT_SECRET is a shipped placeholder. \
Set a unique secret, or KEYSTONE_DEV=1 for a labeled local-dev profile only."
                .into(),
        ));
    }
    Ok(())
}

/// Validate boot-time secrets from the environment. Call before binding a socket.
///
/// The demo password is optional (first run needs none, #7); a placeholder is
/// still refused when one is set.
pub fn assert_boot_secrets(
    demo_password: &str,
    client_secret: &str,
    dev: bool,
) -> Result<(), SecurityError> {
    if !demo_password.is_empty() {
        assert_demo_password(demo_password)?;
    }
    assert_client_secret(client_secret, dev)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_password_refuses_changeme_and_empty() {
        assert!(assert_demo_password("changeme").is_err());
        assert!(assert_demo_password("").is_err());
        assert!(assert_demo_password("password").is_err());
        assert!(is_denied_password("changeme"));
    }

    #[test]
    fn demo_password_accepts_operator_set() {
        assert!(assert_demo_password("correct-horse-lab-only").is_ok());
    }

    #[test]
    fn client_secret_refuses_placeholder_outside_dev() {
        assert!(assert_client_secret("local-demo-secret", false).is_err());
    }

    #[test]
    fn client_secret_allows_placeholder_only_on_labeled_dev() {
        assert!(assert_client_secret("local-demo-secret", true).is_ok());
    }

    #[test]
    fn client_secret_requires_non_empty() {
        assert!(assert_client_secret("", false).is_err());
        assert!(assert_client_secret("", true).is_err());
    }

    #[test]
    fn boot_secrets_all_or_nothing() {
        assert!(assert_boot_secrets("changeme", "ok-secret", false).is_err());
        assert!(assert_boot_secrets("ok-pass", "local-demo-secret", false).is_err());
        assert!(assert_boot_secrets("ok-pass", "local-demo-secret", true).is_ok());
        assert!(assert_boot_secrets("ok-pass", "unique-client-secret", false).is_ok());
        assert!(assert_boot_secrets("", "unique-client-secret", false).is_ok());
    }
}
