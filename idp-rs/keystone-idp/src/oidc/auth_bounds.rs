//! Bounds on unauthenticated `/auth` (#105, part 1): size caps on the query
//! and on each parameter, and a scope allowlist. Checked before anything is
//! written, so an oversized or unknown-scope request leaves no pending
//! sign-in row and sets no cookie.
//!
//! The `/auth` rate limit and the 10-minute pending-row lifetime are part 2.

/// Whole query string (raw, percent-encoded, without the `?`), in bytes.
pub const MAX_QUERY_BYTES: usize = 4 * 1024;
/// `state`, decoded, in bytes.
pub const MAX_STATE_BYTES: usize = 512;
/// `nonce`, decoded, in bytes.
pub const MAX_NONCE_BYTES: usize = 512;
/// `client_id`, decoded, in bytes. Keystone has one client.
pub const MAX_CLIENT_ID_BYTES: usize = 256;
/// `redirect_uri`, decoded, in bytes.
pub const MAX_REDIRECT_URI_BYTES: usize = 2048;
/// `scope`, decoded, in bytes.
pub const MAX_SCOPE_BYTES: usize = 256;
/// `response_type`, `prompt`, `code_challenge` and `code_challenge_method`,
/// decoded, in bytes each. A valid S256 challenge is 43 characters.
pub const MAX_SMALL_PARAM_BYTES: usize = 128;
/// Any other (unknown) parameter: name and value together, decoded, in bytes.
pub const MAX_OTHER_PARAM_BYTES: usize = 512;

/// Scopes `/auth` accepts. Same list as discovery `scopes_supported`.
pub const ALLOWED_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// The `/auth` parameters, decoded. Unknown parameters are dropped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuthParams {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// Why `/auth` was refused before any other check.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundsError {
    /// A size cap was exceeded. The text names the limit, never the value.
    TooLarge(&'static str),
    /// A known parameter appeared more than once, or was not valid UTF-8.
    Malformed(&'static str),
}

fn cap_for(name: &str) -> Option<usize> {
    Some(match name {
        "state" => MAX_STATE_BYTES,
        "nonce" => MAX_NONCE_BYTES,
        "client_id" => MAX_CLIENT_ID_BYTES,
        "redirect_uri" => MAX_REDIRECT_URI_BYTES,
        "scope" => MAX_SCOPE_BYTES,
        "response_type" | "prompt" | "code_challenge" | "code_challenge_method" => {
            MAX_SMALL_PARAM_BYTES
        }
        _ => return None,
    })
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `application/x-www-form-urlencoded` decode: `+` is a space, `%XX` a byte.
/// A stray `%` is kept as is, as browsers and `serde_urlencoded` do.
fn decode(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push(h * 16 + l);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Parse and bound the raw `/auth` query string.
///
/// Every pair is checked, so `client_id` and `redirect_uri` are known even
/// when a later parameter is over its cap: the caller can then decide between
/// an error redirect and the error page. An oversized value is not kept.
/// `Err((params, error))` carries what was parsed around the error.
pub fn parse_auth_query(query: &str) -> Result<AuthParams, Box<(AuthParams, BoundsError)>> {
    let mut params = AuthParams::default();
    if query.len() > MAX_QUERY_BYTES {
        return Err(Box::new((
            params,
            BoundsError::TooLarge("the /auth query string is longer than 4 KB"),
        )));
    }
    let mut error: Option<BoundsError> = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_name, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let name_bytes = decode(raw_name);
        let value_bytes = decode(raw_value);
        let Ok(name) = String::from_utf8(name_bytes) else {
            if value_bytes.len() > MAX_OTHER_PARAM_BYTES {
                error.get_or_insert(BoundsError::TooLarge("a parameter is too long"));
            }
            continue;
        };
        let Some(cap) = cap_for(&name) else {
            if name.len() + value_bytes.len() > MAX_OTHER_PARAM_BYTES {
                error.get_or_insert(BoundsError::TooLarge(
                    "an unknown parameter is longer than 512 bytes",
                ));
            }
            continue;
        };
        if value_bytes.len() > cap {
            error.get_or_insert(BoundsError::TooLarge(match name.as_str() {
                "state" => "state is longer than 512 bytes",
                "nonce" => "nonce is longer than 512 bytes",
                "client_id" => "client_id is longer than 256 bytes",
                "redirect_uri" => "redirect_uri is longer than 2048 bytes",
                "scope" => "scope is longer than 256 bytes",
                _ => "a parameter is longer than 128 bytes",
            }));
            continue;
        }
        let Ok(value) = String::from_utf8(value_bytes) else {
            error.get_or_insert(BoundsError::Malformed("a parameter is not valid UTF-8"));
            continue;
        };
        let slot = match name.as_str() {
            "client_id" => &mut params.client_id,
            "redirect_uri" => &mut params.redirect_uri,
            "response_type" => &mut params.response_type,
            "scope" => &mut params.scope,
            "state" => &mut params.state,
            "nonce" => &mut params.nonce,
            "prompt" => &mut params.prompt,
            "code_challenge" => &mut params.code_challenge,
            _ => &mut params.code_challenge_method,
        };
        if slot.is_some() {
            // RFC 6749 §3.1: a parameter must not be sent more than once.
            error.get_or_insert(BoundsError::Malformed(
                "a parameter was sent more than once",
            ));
            continue;
        }
        *slot = Some(value);
    }
    match error {
        Some(e) => Err(Box::new((params, e))),
        None => Ok(params),
    }
}
/// Collapse duplicate scopes and check the allowlist. A missing or empty
/// scope keeps the old default, `openid profile email`.
///
/// A scope that is sent must include `openid` (OpenID Connect Core §3.1.2.1),
/// and scopes may only be separated by single spaces (RFC 6749 §3.3): a tab,
/// another whitespace character, a double space or a leading or trailing
/// space is refused.
///
/// `Err(())` means `invalid_scope`.
pub fn normalize_scope(scope: Option<&str>) -> Result<String, ()> {
    let Some(scope) = scope else {
        return Ok(ALLOWED_SCOPES.join(" "));
    };
    if scope.is_empty() {
        return Ok(ALLOWED_SCOPES.join(" "));
    }
    if scope.chars().any(|c| c.is_whitespace() && c != ' ') {
        return Err(());
    }
    let mut out: Vec<&str> = Vec::new();
    for s in scope.split(' ') {
        if s.is_empty() || !ALLOWED_SCOPES.contains(&s) {
            return Err(());
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if !out.contains(&"openid") {
        return Err(());
    }
    Ok(out.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_plus_and_percent() {
        let p = parse_auth_query("state=a+b%26c&nonce=%C3%A9").unwrap();
        assert_eq!(p.state.as_deref(), Some("a b&c"));
        assert_eq!(p.nonce.as_deref(), Some("é"));
    }

    #[test]
    fn caps_state_and_nonce_at_512_decoded_bytes() {
        assert!(parse_auth_query(&format!("state={}", "a".repeat(512))).is_ok());
        assert!(matches!(
            parse_auth_query(&format!("state={}", "a".repeat(513))),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
        ));
        assert!(parse_auth_query(&format!("nonce={}", "a".repeat(512))).is_ok());
        assert!(matches!(
            parse_auth_query(&format!("nonce={}", "a".repeat(513))),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
        ));
        // Percent-encoded: the decoded length counts.
        let encoded = "%61".repeat(513);
        assert!(matches!(
            parse_auth_query(&format!("state={encoded}")),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
        ));
    }

    #[test]
    fn caps_whole_query_at_4kb() {
        let filler = |n: usize| format!("x={}", "a".repeat(n));
        let mut q = String::new();
        while q.len() < MAX_QUERY_BYTES {
            if !q.is_empty() {
                q.push('&');
            }
            q.push_str(&filler(400));
        }
        assert!(q.len() > MAX_QUERY_BYTES);
        assert!(matches!(
            parse_auth_query(&q),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
        ));
    }

    #[test]
    fn caps_other_parameters() {
        for (name, cap) in [
            ("client_id", MAX_CLIENT_ID_BYTES),
            ("redirect_uri", MAX_REDIRECT_URI_BYTES),
            ("scope", MAX_SCOPE_BYTES),
            ("response_type", MAX_SMALL_PARAM_BYTES),
            ("prompt", MAX_SMALL_PARAM_BYTES),
            ("code_challenge", MAX_SMALL_PARAM_BYTES),
            ("code_challenge_method", MAX_SMALL_PARAM_BYTES),
        ] {
            assert!(
                parse_auth_query(&format!("{name}={}", "a".repeat(cap))).is_ok(),
                "{name} at cap"
            );
            assert!(
                matches!(
                    parse_auth_query(&format!("{name}={}", "a".repeat(cap + 1))),
                    Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
                ),
                "{name} over cap"
            );
        }
        assert!(parse_auth_query(&format!("zz={}", "a".repeat(500))).is_ok());
        assert!(matches!(
            parse_auth_query(&format!("zz={}", "a".repeat(600))),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::TooLarge(_)))
        ));
    }

    #[test]
    fn duplicate_known_parameter_is_malformed() {
        assert!(matches!(
            parse_auth_query("state=a&state=b"),
            Err(b) if matches!(b.as_ref(), (_, BoundsError::Malformed(_)))
        ));
    }

    #[test]
    fn scopes_are_allowlisted_and_deduplicated() {
        assert_eq!(normalize_scope(None).unwrap(), "openid profile email");
        assert_eq!(normalize_scope(Some("")).unwrap(), "openid profile email");
        assert_eq!(
            normalize_scope(Some("openid openid email")).unwrap(),
            "openid email"
        );
        assert_eq!(
            normalize_scope(Some("openid email profile")).unwrap(),
            "openid email profile"
        );
        // #105 part 2 (Tess): `openid` is required when a scope is sent.
        assert!(normalize_scope(Some("profile email")).is_err());
        assert!(normalize_scope(Some("email")).is_err());
        // Scopes are separated by single spaces only (RFC 6749 §3.3).
        for bad in [
            "openid\temail",
            "openid\nemail",
            "openid\u{a0}email",
            "openid  email",
            " openid",
            "openid ",
        ] {
            assert!(normalize_scope(Some(bad)).is_err(), "{bad:?}");
        }
        assert!(normalize_scope(Some("openid admin")).is_err());
        assert!(normalize_scope(Some("offline_access")).is_err());
        assert!(normalize_scope(Some("OpenID")).is_err());
    }
}
