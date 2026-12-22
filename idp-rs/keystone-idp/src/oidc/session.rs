//! IdP session cookie (oidc-provider `_session`). The value is an opaque
//! random id looked up server-side, so it needs no signature.

use axum::{
    http::{header, HeaderMap, HeaderValue},
    response::Response,
};

use super::state::{AppState, Session, SessionLookup, TTL_SESSION};
use crate::cookies::{read_cookie, CookieSpec};

pub const SESSION_COOKIE: &str = "ks_session";

pub fn session_cookie(id: &str, secure: bool) -> String {
    CookieSpec {
        name: SESSION_COOKIE,
        value: id,
        path: "/",
        same_site: "Lax",
        max_age: TTL_SESSION,
        secure,
    }
    .header_value()
}

pub fn clear_session_cookie(secure: bool) -> String {
    CookieSpec {
        name: SESSION_COOKIE,
        value: "",
        path: "/",
        same_site: "Lax",
        max_age: 0,
        secure,
    }
    .header_value()
}

/// The live session this browser presents, if any.
pub fn current_session(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    state.get_session(&read_cookie(headers, SESSION_COOKIE))
}

/// Look up the browser's session, distinguishing expired sessions so callers
/// can clear `ks_session` (#9).
pub fn current_session_lookup(state: &AppState, headers: &HeaderMap) -> SessionLookup {
    state.lookup_session(&read_cookie(headers, SESSION_COOKIE))
}

pub fn append_cookie(res: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
}
