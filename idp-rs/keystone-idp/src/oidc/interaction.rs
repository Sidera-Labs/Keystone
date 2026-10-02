//! Interaction login (parity with JS `routes.js`): login page, CSRF-protected
//! sign-in, failed-login throttle, and a browser-bound interaction.

use std::net::SocketAddr;
use std::time::Instant;

use axum::{
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use serde::Deserialize;

use super::session::{append_cookie, current_session, session_cookie};
use super::state::{
    expires_in, random_token, AppState, AuthCode, Interaction, TTL_CODE, TTL_INTERACTION,
};
use crate::cookies::{read_cookie, tokens_match, CookieSpec};
use crate::csrf::{csrf_cookie, csrf_token_matches, issue_csrf_token, read_csrf_cookie};
use crate::throttle::login_keys;
use crate::views::{error_page, login_page, percent_encode};

pub const BINDING_COOKIE: &str = "ks_interaction";

const STORE_FAILED: &str =
    "Keystone could not save this sign-in. Try again in a moment; if it keeps failing, check the IdP's log.";

const EXPIRED: &str =
    "This sign-in session expired or is not valid. Go back to the app and sign in again.";

/// Cookie that ties an interaction to the browser that started `/auth`.
/// Scoped to this interaction's path; Lax so the top-level redirect carries it.
pub fn binding_cookie(uid: &str, value: &str, secure: bool) -> String {
    CookieSpec {
        name: BINDING_COOKIE,
        value,
        path: &format!("/interaction/{}", percent_encode(uid)),
        same_site: "Lax",
        max_age: TTL_INTERACTION,
        secure,
    }
    .header_value()
}

/// HTML response with the headers every interaction page carries.
pub(super) fn html(status: StatusCode, body: String) -> Response {
    let mut res = (status, body).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // Inline <style> only; no scripts, no framing. form-action is left open
    // because the login POST redirects to the client's callback origin.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

fn error_response(status: StatusCode, message: &str) -> Response {
    html(status, error_page(message))
}

/// Login page with a fresh CSRF token and its cookie.
fn login_response(
    state: &AppState,
    uid: &str,
    status: StatusCode,
    error: Option<&str>,
) -> Response {
    let token = issue_csrf_token();
    let mut res = html(status, login_page(uid, &token, error));
    if let Ok(v) = HeaderValue::from_str(&csrf_cookie(&token, state.secure_cookies())) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

fn bound_to_this_browser(headers: &HeaderMap, binding: &str) -> bool {
    tokens_match(&read_cookie(headers, BINDING_COOKIE), binding)
}

/// Client address for the throttle. Behind a TLS terminator
/// (`KEYSTONE_TRUST_PROXY`), the leftmost `X-Forwarded-For` entry, as Express
/// `trust proxy: true` does; otherwise the socket peer.
pub(super) fn client_ip(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> String {
    if state.config.trust_proxy {
        if let Some(first) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return first.to_string();
        }
    }
    peer.map(|Extension(ConnectInfo(addr))| addr.ip().to_string())
        .unwrap_or_default()
}

pub async fn get_interaction(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    headers: HeaderMap,
) -> Response {
    // Nobody can sign in yet: send the operator to create the first admin,
    // then back to this sign-in (#6).
    if !state.is_configured() {
        return super::setup::setup_redirect(Some(&format!("/interaction/{uid}")));
    }
    match state.get_interaction(&uid) {
        Some(interaction) if bound_to_this_browser(&headers, &interaction.binding) => {
            login_response(&state, &uid, StatusCode::OK, None)
        }
        _ => error_response(StatusCode::BAD_REQUEST, EXPIRED),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LoginForm {
    pub csrf_token: String,
    pub username: String,
    pub password: String,
}

pub async fn post_login(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    // Consume first — concurrent POSTs must not both mint codes. Every
    // rejection below puts it back so the operator can retry.
    let interaction = match state.take_interaction(&uid) {
        Ok(Some(i)) => i,
        Ok(None) => return error_response(StatusCode::BAD_REQUEST, EXPIRED),
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED),
    };
    let retry = |status: StatusCode, error: &str| {
        if state.put_interaction(interaction.clone()).is_err() {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
        login_response(&state, &uid, status, Some(error))
    };

    if !bound_to_this_browser(&headers, &interaction.binding) {
        if state.put_interaction(interaction.clone()).is_err() {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
        return error_response(StatusCode::BAD_REQUEST, EXPIRED);
    }

    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return retry(
            StatusCode::FORBIDDEN,
            "This form expired. Try signing in again.",
        );
    }

    let keys = login_keys(&client_ip(&state, &headers, peer), &form.username);
    // Reserve the attempt before the (slow) password check, so a concurrent
    // burst counts against the limit immediately.
    let admitted = state
        .throttle
        .lock()
        .expect("throttle lock")
        .begin(&keys, Instant::now());
    if let Err(retry_after) = admitted {
        let minutes = retry_after.div_ceil(60);
        let mut res = retry(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Too many failed sign-in attempts. Try again in {minutes} minute(s)."),
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }

    // bcrypt is CPU-bound; keep it off the async workers.
    let verifier = state.clone();
    let (username, password) = (form.username, form.password);
    let account_id =
        tokio::task::spawn_blocking(move || verifier.verify_user(&username, &password))
            .await
            .ok()
            .flatten();

    state.throttle.lock().expect("throttle lock").finish(
        &keys,
        Instant::now(),
        account_id.is_some(),
    );
    let Some(account_id) = account_id else {
        // One message for a bad username and a bad password alike.
        return retry(StatusCode::UNAUTHORIZED, "Invalid username or password");
    };

    // A sign-in always starts a new session; any earlier one in this browser
    // is dropped rather than reused (no session fixation).
    let previous = current_session(&state, &headers);
    let Ok(session) = state.replace_session(previous.as_ref(), &account_id) else {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    let mut res = redirect_with_code(&state, &interaction, &account_id, &session.id);
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    res
}

/// Mint a code for a finished (or already signed-in) authorization request and
/// redirect to the client with it.
pub(super) fn redirect_with_code(
    state: &AppState,
    request: &Interaction,
    account_id: &str,
    session_id: &str,
) -> Response {
    let code = random_token();
    let saved = state.put_code(AuthCode {
        code: code.clone(),
        client_id: request.client_id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        account_id: account_id.to_string(),
        scope: request.scope.clone(),
        nonce: request.nonce.clone(),
        session_id: session_id.to_string(),
        expires_at: expires_in(TTL_CODE),
    });
    if saved.is_err() {
        // Never hand the client a code that was not stored.
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    }
    let mut params = vec![("code", code.as_str())];
    if let Some(state_val) = &request.state {
        params.push(("state", state_val));
    }
    Redirect::to(&with_query(&request.redirect_uri, &params)).into_response()
}

/// Append percent-encoded query parameters to a registered URI.
pub(super) fn with_query(uri: &str, params: &[(&str, &str)]) -> String {
    let mut out = uri.to_string();
    for (i, (k, v)) in params.iter().enumerate() {
        let sep = if i == 0 && !uri.contains('?') {
            '?'
        } else {
            '&'
        };
        out.push(sep);
        out.push_str(k);
        out.push('=');
        out.push_str(&percent_encode(v));
    }
    out
}
