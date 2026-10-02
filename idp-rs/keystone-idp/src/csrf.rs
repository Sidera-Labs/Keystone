//! Double-submit CSRF token for the login form (parity with JS `csrf.js`).
//!
//! The interaction binding cookie is SameSite=Lax, which already blocks a
//! cross-site POST, but login CSRF is worth a second lock: an attacker who can
//! forge the POST can sign a victim's browser into an account the attacker
//! controls. A cross-site page can neither read this cookie nor have it sent
//! (Strict), so it cannot echo the value back in the form.

use axum::http::HeaderMap;
use base64::Engine;
use rand::RngCore;

use crate::cookies::{read_cookie, tokens_match, CookieSpec};

pub const CSRF_COOKIE: &str = "ks_csrf";
const MAX_AGE_SEC: u64 = 3600;

pub fn issue_csrf_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn csrf_cookie(token: &str, secure: bool) -> String {
    csrf_cookie_at(token, "/interaction", secure)
}

/// The same cookie scoped to another form's path (first-run `/setup`).
pub fn csrf_cookie_at(token: &str, path: &str, secure: bool) -> String {
    CookieSpec {
        name: CSRF_COOKIE,
        value: token,
        path,
        same_site: "Strict",
        max_age: MAX_AGE_SEC,
        secure,
    }
    .header_value()
}

pub fn read_csrf_cookie(headers: &HeaderMap) -> String {
    read_cookie(headers, CSRF_COOKIE)
}

pub fn csrf_token_matches(cookie_token: &str, form_token: &str) -> bool {
    tokens_match(cookie_token, form_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_attributes_match_js() {
        assert_eq!(
            csrf_cookie("t", false),
            "ks_csrf=t; HttpOnly; SameSite=Strict; Path=/interaction; Max-Age=3600"
        );
        assert!(csrf_cookie("t", true).ends_with("; Secure"));
    }

    #[test]
    fn tokens_are_unique_and_url_safe() {
        let a = issue_csrf_token();
        assert_ne!(a, issue_csrf_token());
        assert_eq!(a.len(), 43);
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    #[test]
    fn missing_half_never_matches() {
        assert!(!csrf_token_matches("", ""));
        assert!(!csrf_token_matches("abc", ""));
        assert!(csrf_token_matches("abc", "abc"));
    }
}
