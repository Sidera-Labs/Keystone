//! Minimal cookie read/build helpers. Values here are random tokens we mint
//! ourselves, so no percent-decoding beyond what JS `readCsrfCookie` does.

use axum::http::{header::COOKIE, HeaderMap};
use subtle::ConstantTimeEq;

/// Value of the first cookie named `name` in the request, or `""`.
pub fn read_cookie(headers: &HeaderMap, name: &str) -> String {
    for value in headers.get_all(COOKIE) {
        let Ok(value) = value.to_str() else { continue };
        for part in value.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k == name {
                    return v.to_string();
                }
            }
        }
    }
    String::new()
}

/// Attributes for a `Set-Cookie` header. Always HttpOnly.
pub struct CookieSpec<'a> {
    pub name: &'a str,
    pub value: &'a str,
    pub path: &'a str,
    pub same_site: &'a str,
    pub max_age: u64,
    pub secure: bool,
}

impl CookieSpec<'_> {
    pub fn header_value(&self) -> String {
        let mut out = format!(
            "{}={}; HttpOnly; SameSite={}; Path={}; Max-Age={}",
            self.name, self.value, self.same_site, self.path, self.max_age
        );
        if self.secure {
            out.push_str("; Secure");
        }
        out
    }
}

/// Constant-time equality for two tokens; false unless both are present.
pub fn tokens_match(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_named_cookie_among_several() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, "a=1; ks_csrf=tok; b=2".parse().unwrap());
        assert_eq!(read_cookie(&h, "ks_csrf"), "tok");
        assert_eq!(read_cookie(&h, "missing"), "");
    }

    #[test]
    fn empty_tokens_never_match() {
        assert!(!tokens_match("", ""));
        assert!(!tokens_match("abc", "abcd"));
        assert!(tokens_match("abc", "abc"));
    }

    #[test]
    fn secure_flag_only_when_asked() {
        let mut spec = CookieSpec {
            name: "n",
            value: "v",
            path: "/p",
            same_site: "Strict",
            max_age: 60,
            secure: false,
        };
        assert_eq!(
            spec.header_value(),
            "n=v; HttpOnly; SameSite=Strict; Path=/p; Max-Age=60"
        );
        spec.secure = true;
        assert!(spec.header_value().ends_with("; Secure"));
    }
}
