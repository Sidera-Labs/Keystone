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
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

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
    // bcrypt would silently keep only the first 72 bytes (#103).
    if password_too_long(password) {
        return Err(SecurityError(format!(
            "KEYSTONE_DEMO_PASSWORD is longer than {MAX_PASSWORD_BYTES} bytes. {PASSWORD_TOO_LONG}"
        )));
    }
    Ok(())
}

/// Minimum production strength heuristic, not an entropy estimate. Generate
/// secrets randomly; length alone does not make a predictable value safe.
fn assert_production_strength(secret: &str, name: &str) -> Result<(), SecurityError> {
    let distinct = secret
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len();
    if secret.chars().filter(|c| !c.is_whitespace()).count() < 32 || distinct < 8 {
        return Err(SecurityError(format!(
            "{name} is weak: production requires at least 32 non-whitespace characters \
             and 8 distinct characters; generate a unique random secret"
        )));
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
    if !dev {
        assert_production_strength(secret, "DEMO_CLIENT_SECRET")?;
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
        if !dev {
            assert_production_strength(demo_password, "KEYSTONE_DEMO_PASSWORD")?;
        }
    }
    assert_client_secret(client_secret, dev)?;
    Ok(())
}

/// Fill `bytes` from the operating system CSPRNG (`getrandom` via rand 0.10
/// `SysRng`). Every secret and token in the IdP comes from here (#82).
/// Panics if the OS RNG fails, rather than handing out a weak value.
pub fn fill_random(bytes: &mut [u8]) {
    use rand::TryRng;
    rand::rngs::SysRng
        .try_fill_bytes(bytes)
        .expect("operating system RNG failed");
}

/// bcrypt only uses the first 72 bytes of a password, so anything longer is
/// silently cut (#103). Counted in UTF-8 bytes, not characters.
pub const MAX_PASSWORD_BYTES: usize = 72;

/// Shown on the setup form and by the user CLI when a password is over
/// [`MAX_PASSWORD_BYTES`]. Prism's copy.
pub const PASSWORD_TOO_LONG: &str =
    "Use a password of 72 characters or fewer (fewer if it has accents or emoji).";

pub fn password_too_long(password: &str) -> bool {
    password.len() > MAX_PASSWORD_BYTES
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
    fn production_refuses_weak_client_secrets() {
        for secret in [
            "short",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "01234567                                ",
        ] {
            assert!(assert_client_secret(secret, false).is_err());
        }
        assert!(assert_client_secret("0123456789abcdef0123456789abcdef", false).is_ok());
        assert!(assert_client_secret(
            "0123456789abcdef0123456789abcdef".trim_end_matches('f'),
            false
        )
        .is_err());
        assert!(assert_client_secret("short", true).is_ok());
    }

    #[test]
    fn production_refuses_weak_optional_demo_password() {
        let client = "0123456789abcdef0123456789abcdef";
        assert!(assert_boot_secrets("short", client, false).is_err());
        assert!(assert_boot_secrets("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", client, false).is_err());
        assert!(assert_boot_secrets("correct-horse-production-password-42", client, false).is_ok());
        assert!(assert_boot_secrets("", client, false).is_ok());
        assert!(assert_boot_secrets("short", client, true).is_ok());
    }

    #[test]
    fn boot_secrets_all_or_nothing() {
        assert!(assert_boot_secrets("changeme", "ok-secret", false).is_err());
        assert!(assert_boot_secrets("ok-pass", "local-demo-secret", false).is_err());
        assert!(assert_boot_secrets("ok-pass", "local-demo-secret", true).is_ok());
        assert!(assert_boot_secrets(
            "correct-horse-production-password-42",
            "0123456789abcdef0123456789abcdef",
            false
        )
        .is_ok());
        assert!(assert_boot_secrets("", "0123456789abcdef0123456789abcdef", false).is_ok());
    }

    #[test]
    fn demo_password_over_72_bytes_refuses_to_boot() {
        let client = "0123456789abcdef0123456789abcdef";
        assert!(assert_boot_secrets(&"a".repeat(72), client, true).is_ok());
        assert!(assert_boot_secrets(&"a".repeat(73), client, true).is_err());
        assert!(assert_boot_secrets(&"\u{e9}".repeat(40), client, true).is_err());
    }
}
