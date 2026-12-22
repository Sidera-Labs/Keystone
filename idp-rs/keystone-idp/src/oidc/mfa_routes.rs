//! MFA HTTP routes (#2):
//! - Login challenge: `GET/POST /interaction/{uid}/mfa`, `POST /interaction/{uid}/mfa/cancel`
//! - Account sign-in + MFA management: `/account/login`, `/account/login/mfa`,
//!   `/account/logout`, `/account/mfa`, `/account/mfa/totp/start|setup|verify`,
//!   `/account/mfa/recovery`, `/account/mfa/recovery/confirm|regenerate`,
//!   `/account/mfa/disable`
//! - Progressive-enhancement static script: `GET /assets/mfa.js`

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use serde::Deserialize;

use super::interaction::{bound_to_this_browser, client_ip, redirect_with_code, BINDING_COOKIE};
use super::session::{
    append_cookie, clear_session_cookie, current_session, current_session_lookup, session_cookie,
};
use super::state::{expires_in, random_token, AppState, PendingAccountMfa, Session, SessionLookup};
use crate::audit::{self, AuditEvent, AuditEventKind, AuditOutcome};
use crate::cookies::{read_cookie, tokens_match, CookieSpec};
use crate::csrf::{csrf_cookie_at, csrf_token_matches, issue_csrf_token, read_csrf_cookie};
use crate::mfa::{base32_encode, format_secret_groups, otpauth_uri, qr_data_uri_svg};
use crate::throttle::login_keys;
use crate::views::{
    account_login_page, error_page, mfa_account_page, mfa_cancelled_page, mfa_challenge_page,
    mfa_disable_page, mfa_enabled_success_page, mfa_enroll_scan_page, mfa_recovery_codes_page,
    mfa_regenerate_page, percent_encode, MFA_JS,
};

const STORE_FAILED: &str =
    "Keystone could not save this action. Try again in a moment; if it keeps failing, check the IdP's log.";
const EXPIRED: &str = "Your sign-in timed out. Start again from your application.";
const INVALID_CODE_MSG: &str = "That code didn't work. Check your app and try again.";
const INVALID_RECOVERY_MSG: &str = "That recovery code didn't work. Check the code and try again.";
const ACCOUNT_MFA_COOKIE: &str = "ks_account_mfa";
pub const ACR_MFA: &str = "urn:keystone:acr:mfa";

/// HTML response for MFA pages: `Cache-Control: no-store`, `nosniff`,
/// `Referrer-Policy: no-referrer`, and strict CSP (no inline scripts;
/// external `script-src 'self'` + `img-src 'self' data:` for QR SVG).
pub(super) fn mfa_html(status: StatusCode, body: String) -> Response {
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
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

fn with_csrf_at(
    state: &AppState,
    path: &str,
    status: StatusCode,
    body_fn: impl FnOnce(&str) -> String,
) -> Response {
    let token = issue_csrf_token();
    let mut res = mfa_html(status, body_fn(&token));
    append_cookie(
        &mut res,
        &csrf_cookie_at(&token, path, state.secure_cookies()),
    );
    res
}

fn mfa_error(status: StatusCode, msg: &str) -> Response {
    mfa_html(status, error_page(msg))
}

fn throttle_keys_for_account(state: &AppState, ip: &str, account_id: &str) -> Vec<String> {
    let username = state
        .user_claims(account_id)
        .map(|c| c.preferred_username)
        .unwrap_or_else(|| account_id.to_string());
    login_keys(ip, &username)
}

fn account_mfa_binding_cookie(value: &str, secure: bool, max_age: u64) -> String {
    CookieSpec {
        name: ACCOUNT_MFA_COOKIE,
        value,
        path: "/account/login",
        same_site: "Lax",
        max_age,
        secure,
    }
    .header_value()
}

/// Progressive-enhancement JS for copy buttons (and WebAuthn in follow-up PR).
pub async fn get_mfa_js() -> Response {
    let mut res = (StatusCode::OK, MFA_JS).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

// ---------------------------------------------------------------------------
// 1. OIDC Login MFA Challenge (/interaction/{uid}/mfa)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct MfaQuery {
    pub mode: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct MfaChallengeForm {
    pub csrf_token: String,
    pub mode: String,
    pub code: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CsrfOnlyForm {
    pub csrf_token: String,
}

fn challenge_response(
    state: &AppState,
    uid: &str,
    has_webauthn: bool,
    status: StatusCode,
    mode_recovery: bool,
    error: Option<&str>,
) -> Response {
    let enc_uid = percent_encode(uid);
    let action = format!("/interaction/{enc_uid}/mfa");
    let cancel_action = format!("/interaction/{enc_uid}/mfa/cancel");
    let switch_href = if mode_recovery {
        format!("/interaction/{enc_uid}/mfa")
    } else {
        format!("/interaction/{enc_uid}/mfa?mode=recovery")
    };
    let opt_url = format!("/interaction/{enc_uid}/mfa/webauthn/options");
    let ver_url = format!("/interaction/{enc_uid}/mfa/webauthn/verify");
    let wa_urls = has_webauthn.then_some((opt_url.as_str(), ver_url.as_str()));
    with_csrf_at(state, "/interaction", status, |csrf| {
        mfa_challenge_page(
            &action,
            &cancel_action,
            &switch_href,
            csrf,
            mode_recovery,
            wa_urls,
            error,
        )
    })
}

pub async fn get_interaction_mfa(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    Query(query): Query<MfaQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(interaction) = state.get_interaction(&uid) else {
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    };
    if !bound_to_this_browser(&headers, &interaction.binding)
        || interaction.pending_account_id.is_none()
    {
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    }
    let account_id = interaction.pending_account_id.as_deref().unwrap_or("");
    let has_webauthn = state.user_has_webauthn(account_id).unwrap_or(false);
    let mode_recovery = query.mode.as_deref() == Some("recovery");
    challenge_response(
        &state,
        &uid,
        has_webauthn,
        StatusCode::OK,
        mode_recovery,
        None,
    )
}

pub async fn post_interaction_mfa(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<MfaChallengeForm>,
) -> Response {
    let mode_recovery = form.mode == "recovery";
    let interaction = match state.take_interaction(&uid) {
        Ok(Some(i)) => i,
        Ok(None) => return mfa_error(StatusCode::BAD_REQUEST, EXPIRED),
        Err(_) => return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED),
    };
    let has_webauthn = interaction
        .pending_account_id
        .as_deref()
        .is_some_and(|aid| state.user_has_webauthn(aid).unwrap_or(false));
    let retry = |status: StatusCode, msg: &str| {
        if state.put_interaction(interaction.clone()).is_err() {
            return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
        challenge_response(&state, &uid, has_webauthn, status, mode_recovery, Some(msg))
    };

    let Some(account_id) = interaction.pending_account_id.clone() else {
        let _ = state.put_interaction(interaction);
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    };
    if !bound_to_this_browser(&headers, &interaction.binding) {
        let _ = state.put_interaction(interaction);
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    }
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return retry(
            StatusCode::FORBIDDEN,
            "This form expired. Try verifying again.",
        );
    }

    let ip = client_ip(&state, &headers, peer);
    let keys = throttle_keys_for_account(&state, &ip, &account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        audit::emit(
            AuditEvent::new(AuditEventKind::LoginThrottled, AuditOutcome::Denied)
                .actor(&account_id)
                .ip(&ip)
                .client_id(&interaction.client_id)
                .method(if mode_recovery { "recovery" } else { "totp" })
                .reason("throttled")
                .retry_after_secs(retry_after),
        );
        let minutes = retry_after.div_ceil(60);
        let mut res = retry(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Too many failed sign-in attempts. Try again in {minutes} minute(s)."),
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }

    let verified = if mode_recovery {
        state.verify_recovery_code_for_user(&account_id, &form.code)
    } else {
        state.verify_totp_for_user(&account_id, &form.code)
    };
    let ok = match verified {
        Ok(v) => v,
        Err(_) => {
            let _ = state.throttle_finish(&keys, false);
            let _ = state.put_interaction(interaction);
            return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
    };
    let locked_secs = state.throttle_finish(&keys, ok);
    let method_name = if mode_recovery { "recovery" } else { "totp" };

    if !ok {
        audit::emit(
            AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Failure)
                .actor(&account_id)
                .ip(&ip)
                .client_id(&interaction.client_id)
                .method(method_name)
                .reason("invalid_code"),
        );
        if let Some(secs) = locked_secs {
            audit::emit(
                AuditEvent::new(AuditEventKind::LoginLockout, AuditOutcome::Denied)
                    .actor(&account_id)
                    .ip(&ip)
                    .client_id(&interaction.client_id)
                    .method(method_name)
                    .reason("max_failures_exceeded")
                    .retry_after_secs(secs),
            );
        }
        let msg = if mode_recovery {
            INVALID_RECOVERY_MSG
        } else {
            INVALID_CODE_MSG
        };
        return retry(StatusCode::UNAUTHORIZED, msg);
    }

    let amr = if mode_recovery {
        vec!["pwd".to_string(), "mfa".to_string()]
    } else {
        vec!["pwd".to_string(), "otp".to_string(), "mfa".to_string()]
    };
    let acr = Some(ACR_MFA.to_string());

    let previous = current_session(&state, &headers);
    let Ok(session) =
        state.replace_session_with_auth(previous.as_ref(), &account_id, amr.clone(), acr.clone())
    else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };

    audit::emit(
        AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Success)
            .actor(&account_id)
            .ip(&ip)
            .client_id(&interaction.client_id)
            .method(method_name),
    );
    audit::emit(
        AuditEvent::new(AuditEventKind::LoginSuccess, AuditOutcome::Success)
            .actor(&account_id)
            .ip(&ip)
            .client_id(&interaction.client_id)
            .method(method_name),
    );

    let mut res = redirect_with_code(
        &state,
        &interaction,
        &account_id,
        &session.id,
        &session.amr,
        session.acr.as_deref(),
    );
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    res
}

pub async fn post_interaction_mfa_cancel(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return mfa_error(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }
    let _ = state.take_interaction(&uid);
    if let Some(sess) = current_session(&state, &headers) {
        let _ = state.end_session(&sess.id);
    }
    let mut res = mfa_html(StatusCode::OK, mfa_cancelled_page());
    append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
    let clear_binding = CookieSpec {
        name: BINDING_COOKIE,
        value: "",
        path: &format!("/interaction/{}", percent_encode(&uid)),
        same_site: "Lax",
        max_age: 0,
        secure: state.secure_cookies(),
    }
    .header_value();
    append_cookie(&mut res, &clear_binding);
    res
}

// ---------------------------------------------------------------------------
// 2. Direct Account Sign-In & Sign-Out (/account/login, /account/logout)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AccountLoginForm {
    pub csrf_token: String,
    pub username: String,
    pub password: String,
}

pub async fn get_account_login(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let SessionLookup::Active(_) = current_session_lookup(&state, &headers) {
        return Redirect::to("/account/mfa").into_response();
    }
    with_csrf_at(&state, "/account", StatusCode::OK, |csrf| {
        account_login_page(csrf, None)
    })
}

pub async fn post_account_login(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<AccountLoginForm>,
) -> Response {
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return with_csrf_at(&state, "/account", StatusCode::FORBIDDEN, |csrf| {
            account_login_page(csrf, Some("This form expired. Try signing in again."))
        });
    }
    let ip = client_ip(&state, &headers, peer);
    let submitted_username = form.username.trim().to_string();
    let keys = login_keys(&ip, &form.username);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        audit::emit(
            AuditEvent::new(AuditEventKind::LoginThrottled, AuditOutcome::Denied)
                .actor(&submitted_username)
                .ip(&ip)
                .reason("throttled")
                .retry_after_secs(retry_after),
        );
        let minutes = retry_after.div_ceil(60);
        let mut res = with_csrf_at(&state, "/account", StatusCode::TOO_MANY_REQUESTS, |csrf| {
            account_login_page(
                csrf,
                Some(&format!(
                    "Too many failed sign-in attempts. Try again in {minutes} minute(s)."
                )),
            )
        });
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }

    let verifier = state.clone();
    let (username, password) = (form.username, form.password);
    let account_id =
        tokio::task::spawn_blocking(move || verifier.verify_user(&username, &password))
            .await
            .ok()
            .flatten();
    let locked_secs = state.throttle_finish(&keys, account_id.is_some());
    let Some(account_id) = account_id else {
        audit::emit(
            AuditEvent::new(AuditEventKind::LoginFailure, AuditOutcome::Failure)
                .actor(&submitted_username)
                .ip(&ip)
                .reason("invalid_credentials"),
        );
        if let Some(secs) = locked_secs {
            audit::emit(
                AuditEvent::new(AuditEventKind::LoginLockout, AuditOutcome::Denied)
                    .actor(&submitted_username)
                    .ip(&ip)
                    .reason("max_failures_exceeded")
                    .retry_after_secs(secs),
            );
        }
        return with_csrf_at(&state, "/account", StatusCode::UNAUTHORIZED, |csrf| {
            account_login_page(csrf, Some("Invalid username or password"))
        });
    };

    let has_mfa = match state.user_has_mfa(&account_id) {
        Ok(v) => v,
        Err(_) => return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED),
    };
    if has_mfa {
        let pending = PendingAccountMfa {
            id: random_token(),
            account_id,
            binding: random_token(),
            expires_at: expires_in(600),
        };
        let pid = pending.id.clone();
        let binding = pending.binding.clone();
        if state.put_account_mfa(pending).is_err() {
            return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
        let mut res = Redirect::to(&format!("/account/login/mfa?id={}", percent_encode(&pid)))
            .into_response();
        append_cookie(
            &mut res,
            &account_mfa_binding_cookie(&binding, state.secure_cookies(), 600),
        );
        return res;
    }

    let previous = current_session(&state, &headers);
    let Ok(session) = state.replace_session(previous.as_ref(), &account_id) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    audit::emit(
        AuditEvent::new(AuditEventKind::LoginSuccess, AuditOutcome::Success)
            .actor(&account_id)
            .ip(&ip),
    );
    let mut res = Redirect::to("/account/mfa").into_response();
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    res
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AccountMfaQuery {
    pub id: String,
    pub mode: Option<String>,
}

fn account_challenge_response(
    state: &AppState,
    id: &str,
    has_webauthn: bool,
    status: StatusCode,
    mode_recovery: bool,
    error: Option<&str>,
) -> Response {
    let enc_id = percent_encode(id);
    let action = format!("/account/login/mfa?id={enc_id}");
    let switch_href = if mode_recovery {
        format!("/account/login/mfa?id={enc_id}")
    } else {
        format!("/account/login/mfa?id={enc_id}&mode=recovery")
    };
    let opt_url = format!("/account/login/mfa/webauthn/options?id={enc_id}");
    let ver_url = format!("/account/login/mfa/webauthn/verify?id={enc_id}");
    let wa_urls = has_webauthn.then_some((opt_url.as_str(), ver_url.as_str()));
    with_csrf_at(state, "/account", status, |csrf| {
        mfa_challenge_page(
            &action,
            "/account/logout",
            &switch_href,
            csrf,
            mode_recovery,
            wa_urls,
            error,
        )
    })
}

pub async fn get_account_login_mfa(
    State(state): State<AppState>,
    Query(query): Query<AccountMfaQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(pending) = state.get_account_mfa(&query.id) else {
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    };
    if !tokens_match(&read_cookie(&headers, ACCOUNT_MFA_COOKIE), &pending.binding) {
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    }
    let has_webauthn = state
        .user_has_webauthn(&pending.account_id)
        .unwrap_or(false);
    let mode_recovery = query.mode.as_deref() == Some("recovery");
    account_challenge_response(
        &state,
        &query.id,
        has_webauthn,
        StatusCode::OK,
        mode_recovery,
        None,
    )
}

pub async fn post_account_login_mfa(
    State(state): State<AppState>,
    Query(query): Query<AccountMfaQuery>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<MfaChallengeForm>,
) -> Response {
    let mode_recovery = form.mode == "recovery";
    let pending = match state.take_account_mfa(&query.id) {
        Ok(Some(p)) => p,
        Ok(None) => return mfa_error(StatusCode::BAD_REQUEST, EXPIRED),
        Err(_) => return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED),
    };
    let has_webauthn = state
        .user_has_webauthn(&pending.account_id)
        .unwrap_or(false);
    let retry = |status: StatusCode, msg: &str| {
        if state.put_account_mfa(pending.clone()).is_err() {
            return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
        account_challenge_response(
            &state,
            &query.id,
            has_webauthn,
            status,
            mode_recovery,
            Some(msg),
        )
    };
    if !tokens_match(&read_cookie(&headers, ACCOUNT_MFA_COOKIE), &pending.binding) {
        let _ = state.put_account_mfa(pending);
        return mfa_error(StatusCode::BAD_REQUEST, EXPIRED);
    }
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return retry(
            StatusCode::FORBIDDEN,
            "This form expired. Try verifying again.",
        );
    }
    let ip = client_ip(&state, &headers, peer);
    let keys = throttle_keys_for_account(&state, &ip, &pending.account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        let minutes = retry_after.div_ceil(60);
        let mut res = retry(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Too many failed sign-in attempts. Try again in {minutes} minute(s)."),
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }
    let verified = if mode_recovery {
        state.verify_recovery_code_for_user(&pending.account_id, &form.code)
    } else {
        state.verify_totp_for_user(&pending.account_id, &form.code)
    };
    let ok = match verified {
        Ok(v) => v,
        Err(_) => {
            let _ = state.throttle_finish(&keys, false);
            let _ = state.put_account_mfa(pending);
            return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
        }
    };
    let _ = state.throttle_finish(&keys, ok);
    let method_name = if mode_recovery { "recovery" } else { "totp" };
    if !ok {
        audit::emit(
            AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Failure)
                .actor(&pending.account_id)
                .ip(&ip)
                .method(method_name)
                .reason("invalid_code"),
        );
        return retry(
            StatusCode::UNAUTHORIZED,
            if mode_recovery {
                INVALID_RECOVERY_MSG
            } else {
                INVALID_CODE_MSG
            },
        );
    }
    let amr = if mode_recovery {
        vec!["pwd".to_string(), "mfa".to_string()]
    } else {
        vec!["pwd".to_string(), "otp".to_string(), "mfa".to_string()]
    };
    let previous = current_session(&state, &headers);
    let Ok(session) = state.replace_session_with_auth(
        previous.as_ref(),
        &pending.account_id,
        amr,
        Some(ACR_MFA.to_string()),
    ) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    audit::emit(
        AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Success)
            .actor(&pending.account_id)
            .ip(&ip)
            .method(method_name),
    );
    let mut res = Redirect::to("/account/mfa").into_response();
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    append_cookie(
        &mut res,
        &account_mfa_binding_cookie("", state.secure_cookies(), 0),
    );
    res
}

pub async fn post_account_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return mfa_error(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }
    if let Some(sess) = current_session(&state, &headers) {
        let _ = state.end_session(&sess.id);
    }
    let mut res = mfa_html(StatusCode::OK, mfa_cancelled_page());
    append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
    res
}

// ---------------------------------------------------------------------------
// 3. MFA Enrollment, Recovery Codes, Disable (/account/mfa/...)
// ---------------------------------------------------------------------------

#[allow(clippy::result_large_err)]
fn require_account_session(state: &AppState, headers: &HeaderMap) -> Result<Session, Response> {
    match current_session_lookup(state, headers) {
        SessionLookup::Active(mut s) => {
            state.touch_session(&mut s);
            Ok(s)
        }
        SessionLookup::Expired => {
            let mut res = Redirect::to("/account/login").into_response();
            append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
            Err(res)
        }
        SessionLookup::None => Err(Redirect::to("/account/login").into_response()),
    }
}

pub async fn get_account_mfa(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let username = state
        .user_claims(&session.account_id)
        .map(|c| c.preferred_username)
        .unwrap_or_else(|| session.account_id.clone());
    let enabled = match state.user_has_totp(&session.account_id) {
        Ok(v) => v,
        Err(_) => return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED),
    };
    let count = state.recovery_code_count(&session.account_id).unwrap_or(0);
    let webauthn_creds = state
        .webauthn_credentials(&session.account_id)
        .unwrap_or_default();
    with_csrf_at(&state, "/account", StatusCode::OK, |csrf| {
        mfa_account_page(&username, enabled, count, &webauthn_creds, csrf, None)
    })
}

pub async fn post_totp_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return mfa_error(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }
    let Ok(enrollment) = state.start_totp_enrollment(&session.id, &session.account_id) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    Redirect::to(&format!(
        "/account/mfa/totp/setup?id={}",
        percent_encode(&enrollment.id)
    ))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct IdQuery {
    pub id: String,
}

fn render_scan_page(
    state: &AppState,
    session: &Session,
    enrollment_id: &str,
    status: StatusCode,
    error: Option<&str>,
) -> Response {
    let Some(enrollment) = state.get_totp_enrollment(enrollment_id) else {
        return mfa_error(
            StatusCode::BAD_REQUEST,
            "This setup session expired. Start authenticator setup again.",
        );
    };
    if enrollment.session_id != session.id || enrollment.account_id != session.account_id {
        return mfa_error(StatusCode::FORBIDDEN, "This setup session is not valid.");
    }
    let Ok(secret) = state.decrypt_totp_secret(&session.account_id, &enrollment.secret_enc) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    let username = state
        .user_claims(&session.account_id)
        .map(|c| c.preferred_username)
        .unwrap_or_else(|| session.account_id.clone());
    let b32 = base32_encode(&secret);
    let formatted = format_secret_groups(&b32);
    let uri = otpauth_uri("Keystone", &username, &b32);
    let Ok(qr) = qr_data_uri_svg(&uri) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    with_csrf_at(state, "/account", status, |csrf| {
        mfa_enroll_scan_page(csrf, enrollment_id, &qr, &formatted, &b32, &uri, error)
    })
}

pub async fn get_totp_setup(
    State(state): State<AppState>,
    Query(query): Query<IdQuery>,
    headers: HeaderMap,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    render_scan_page(&state, &session, &query.id, StatusCode::OK, None)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct TotpVerifyForm {
    pub csrf_token: String,
    pub enrollment_id: String,
    pub code: String,
}

pub async fn post_totp_verify(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<TotpVerifyForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return render_scan_page(
            &state,
            &session,
            &form.enrollment_id,
            StatusCode::FORBIDDEN,
            Some("This form expired. Try verifying again."),
        );
    }
    let ip = client_ip(&state, &headers, peer);
    let keys = throttle_keys_for_account(&state, &ip, &session.account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        let minutes = retry_after.div_ceil(60);
        let mut res = render_scan_page(
            &state,
            &session,
            &form.enrollment_id,
            StatusCode::TOO_MANY_REQUESTS,
            Some(&format!(
                "Too many failed attempts. Try again in {minutes} minute(s)."
            )),
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }

    match state.complete_totp_enrollment(
        &session.id,
        &session.account_id,
        &form.enrollment_id,
        &form.code,
    ) {
        Ok(Some(view)) => {
            let _ = state.throttle_finish(&keys, true);
            audit::emit(
                AuditEvent::new(AuditEventKind::MfaEnrolled, AuditOutcome::Success)
                    .actor(&session.account_id)
                    .ip(&ip)
                    .method("totp")
                    .source("http"),
            );
            Redirect::to(&format!(
                "/account/mfa/recovery?id={}",
                percent_encode(&view.id)
            ))
            .into_response()
        }
        Ok(None) => {
            let _ = state.throttle_finish(&keys, false);
            render_scan_page(
                &state,
                &session,
                &form.enrollment_id,
                StatusCode::UNAUTHORIZED,
                Some(INVALID_CODE_MSG),
            )
        }
        Err(_) => {
            let _ = state.throttle_finish(&keys, false);
            mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED)
        }
    }
}

pub async fn get_recovery_view(
    State(state): State<AppState>,
    Query(query): Query<IdQuery>,
    headers: HeaderMap,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(view) = state.get_recovery_view(&query.id) else {
        return mfa_error(
            StatusCode::BAD_REQUEST,
            "Recovery codes are only shown once and this page has expired.",
        );
    };
    if view.session_id != session.id || view.account_id != session.account_id {
        return mfa_error(StatusCode::FORBIDDEN, "Not authorized to view these codes.");
    }
    let Ok(codes) = state.decrypt_recovery_codes(&session.account_id, &view.codes_enc) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    with_csrf_at(&state, "/account", StatusCode::OK, |csrf| {
        mfa_recovery_codes_page(csrf, &view.id, &codes, view.is_regeneration, None)
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RecoveryConfirmForm {
    pub csrf_token: String,
    pub view_id: String,
    pub saved: Option<String>,
}

pub async fn post_recovery_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RecoveryConfirmForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return mfa_error(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }
    if form.saved.as_deref() != Some("1") {
        if let Some(view) = state.get_recovery_view(&form.view_id) {
            if view.session_id == session.id && view.account_id == session.account_id {
                if let Ok(codes) =
                    state.decrypt_recovery_codes(&session.account_id, &view.codes_enc)
                {
                    return with_csrf_at(&state, "/account", StatusCode::BAD_REQUEST, |csrf| {
                        mfa_recovery_codes_page(
                            csrf,
                            &view.id,
                            &codes,
                            view.is_regeneration,
                            Some("Confirm that you saved your recovery codes before continuing."),
                        )
                    });
                }
            }
        }
        return mfa_error(
            StatusCode::BAD_REQUEST,
            "Confirm that you saved your recovery codes.",
        );
    }
    let _ = state.take_recovery_view(&form.view_id);
    with_csrf_at(&state, "/account", StatusCode::OK, mfa_enabled_success_page)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ReauthMfaForm {
    pub csrf_token: String,
    pub password: String,
    pub code: String,
}

async fn verify_reauth(
    state: &AppState,
    session: &Session,
    ip: &str,
    password: String,
    code: &str,
    allow_recovery: bool,
) -> Result<(), (StatusCode, String, Option<u64>)> {
    let keys = throttle_keys_for_account(state, ip, &session.account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        let minutes = retry_after.div_ceil(60);
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            format!("Too many failed attempts. Try again in {minutes} minute(s)."),
            Some(retry_after),
        ));
    }
    let username = state
        .user_claims(&session.account_id)
        .map(|c| c.preferred_username)
        .unwrap_or_default();
    let verifier = state.clone();
    let verified_id =
        tokio::task::spawn_blocking(move || verifier.verify_user(&username, &password))
            .await
            .ok()
            .flatten();
    let pw_ok = verified_id.as_deref() == Some(session.account_id.as_str());
    let code_ok = if pw_ok {
        let totp_ok = state
            .verify_totp_for_user(&session.account_id, code)
            .unwrap_or(false);
        if totp_ok {
            true
        } else if allow_recovery {
            state
                .verify_recovery_code_for_user(&session.account_id, code)
                .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };
    let ok = pw_ok && code_ok;
    let _ = state.throttle_finish(&keys, ok);
    if ok {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "Invalid password or authentication code.".to_string(),
            None,
        ))
    }
}

pub async fn get_mfa_disable(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let _session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    with_csrf_at(&state, "/account", StatusCode::OK, |csrf| {
        mfa_disable_page(csrf, None)
    })
}

pub async fn post_mfa_disable(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ReauthMfaForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return with_csrf_at(&state, "/account", StatusCode::FORBIDDEN, |csrf| {
            mfa_disable_page(csrf, Some("This form expired. Try again."))
        });
    }
    let ip = client_ip(&state, &headers, peer);
    if let Err((status, msg, retry_after)) =
        verify_reauth(&state, &session, &ip, form.password, &form.code, true).await
    {
        let mut res = with_csrf_at(&state, "/account", status, |csrf| {
            mfa_disable_page(csrf, Some(&msg))
        });
        if let Some(ra) = retry_after {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(ra));
        }
        return res;
    }
    if state.disable_totp_for_user(&session.account_id).is_err() {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    }
    audit::emit(
        AuditEvent::new(AuditEventKind::MfaDisabled, AuditOutcome::Success)
            .actor(&session.account_id)
            .ip(&ip)
            .method("totp")
            .source("http"),
    );
    Redirect::to("/account/mfa").into_response()
}

pub async fn get_recovery_regenerate(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let _session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    with_csrf_at(&state, "/account", StatusCode::OK, |csrf| {
        mfa_regenerate_page(csrf, None)
    })
}

pub async fn post_recovery_regenerate(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ReauthMfaForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return with_csrf_at(&state, "/account", StatusCode::FORBIDDEN, |csrf| {
            mfa_regenerate_page(csrf, Some("This form expired. Try again."))
        });
    }
    let ip = client_ip(&state, &headers, peer);
    if let Err((status, msg, retry_after)) =
        verify_reauth(&state, &session, &ip, form.password, &form.code, false).await
    {
        let mut res = with_csrf_at(&state, "/account", status, |csrf| {
            mfa_regenerate_page(csrf, Some(&msg))
        });
        if let Some(ra) = retry_after {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(ra));
        }
        return res;
    }
    let Ok(view) = state.regenerate_recovery_codes(&session.id, &session.account_id) else {
        return mfa_error(StatusCode::INTERNAL_SERVER_ERROR, STORE_FAILED);
    };
    audit::emit(
        AuditEvent::new(
            AuditEventKind::MfaRecoveryRegenerated,
            AuditOutcome::Success,
        )
        .actor(&session.account_id)
        .ip(&ip)
        .method("recovery")
        .source("http"),
    );
    Redirect::to(&format!(
        "/account/mfa/recovery?id={}",
        percent_encode(&view.id)
    ))
    .into_response()
}

// ---------------------------------------------------------------------------
// 4. WebAuthn / Passkey Registration & Authentication Ceremonies (#2)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WebAuthnOptionsReq {
    pub csrf_token: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WebAuthnRegisterVerifyReq {
    pub csrf_token: String,
    pub challenge_id: String,
    pub label: String,
    pub client_data_json: String,
    pub attestation_object: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WebAuthnAuthVerifyReq {
    pub csrf_token: String,
    pub challenge_id: String,
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WebAuthnDeleteForm {
    pub csrf_token: String,
    pub credential_id: String,
}

fn json_no_store(status: StatusCode, body: serde_json::Value) -> Response {
    let mut res = (status, axum::Json(body)).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn csrf_from_header_or_body<'a>(headers: &'a HeaderMap, body_token: &'a str) -> &'a str {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or(body_token)
}

pub async fn post_webauthn_register_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnOptionsReq>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(_) => {
            return json_no_store(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "sign in required" }),
            )
        }
    };
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "CSRF token invalid or expired" }),
        );
    }
    let Ok(rp) = state.relying_party() else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "invalid issuer configuration" }),
        );
    };
    let Ok(ch) = state.webauthn_create_challenge(&session.account_id, &session.id, "register")
    else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": STORE_FAILED }),
        );
    };
    let claims = state.user_claims(&session.account_id);
    let username = claims
        .as_ref()
        .map(|c| c.preferred_username.clone())
        .unwrap_or_else(|| session.account_id.clone());
    let display_name = claims
        .as_ref()
        .map(|c| c.name.clone())
        .unwrap_or_else(|| username.clone());
    let user_id_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        session.account_id.as_bytes(),
    );
    let exclude: Vec<serde_json::Value> = state
        .webauthn_credentials(&session.account_id)
        .unwrap_or_default()
        .into_iter()
        .map(|c| serde_json::json!({ "type": "public-key", "id": c.credential_id }))
        .collect();

    json_no_store(
        StatusCode::OK,
        serde_json::json!({
            "challenge_id": ch.id,
            "challenge": ch.challenge,
            "rp": { "id": rp.id, "name": rp.name },
            "user": { "id": user_id_b64, "name": username, "displayName": display_name },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": crate::webauthn::COSE_ALG_ES256 },
                { "type": "public-key", "alg": crate::webauthn::COSE_ALG_RS256 }
            ],
            "timeout": 60000,
            "attestation": "none",
            "authenticatorSelection": { "userVerification": "preferred" },
            "excludeCredentials": exclude
        }),
    )
}

pub async fn post_webauthn_register_verify(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnRegisterVerifyReq>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(_) => {
            return json_no_store(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "sign in required" }),
            )
        }
    };
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "CSRF token invalid or expired" }),
        );
    }
    let ch = match state.webauthn_take_challenge(&req.challenge_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "challenge expired or already used" }),
            )
        }
        Err(_) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": STORE_FAILED }),
            )
        }
    };
    if ch.purpose != "register" || ch.account_id != session.account_id || ch.scope_id != session.id
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "challenge scope mismatch" }),
        );
    }
    let Ok(rp) = state.relying_party() else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "invalid issuer configuration" }),
        );
    };
    let verified = match crate::webauthn::verify_registration(
        &rp,
        &ch.challenge,
        &req.client_data_json,
        &req.attestation_object,
    ) {
        Ok(v) => v,
        Err(_) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "security key registration verification failed" }),
            )
        }
    };
    let cred = match state.webauthn_register_credential(&session.account_id, &req.label, verified) {
        Ok(c) => c,
        Err(_) => {
            return json_no_store(
                StatusCode::CONFLICT,
                serde_json::json!({ "error": "could not save security key (may already be registered)" }),
            )
        }
    };
    let ip = client_ip(&state, &headers, peer);
    audit::emit(
        AuditEvent::new(AuditEventKind::MfaEnrolled, AuditOutcome::Success)
            .actor(&session.account_id)
            .ip(&ip)
            .method("webauthn")
            .source("http"),
    );
    json_no_store(
        StatusCode::OK,
        serde_json::json!({ "credential_id": cred.credential_id, "label": cred.label }),
    )
}

pub async fn post_webauthn_delete(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<WebAuthnDeleteForm>,
) -> Response {
    let session = match require_account_session(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return mfa_error(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }
    if state
        .webauthn_delete_credential(&session.account_id, &form.credential_id)
        .unwrap_or(false)
    {
        let ip = client_ip(&state, &headers, peer);
        audit::emit(
            AuditEvent::new(AuditEventKind::MfaDisabled, AuditOutcome::Success)
                .actor(&session.account_id)
                .ip(&ip)
                .method("webauthn")
                .source("http"),
        );
    }
    Redirect::to("/account/mfa").into_response()
}

pub async fn post_interaction_webauthn_options(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnOptionsReq>,
) -> Response {
    let Some(interaction) = state.get_interaction(&uid) else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": EXPIRED }),
        );
    };
    let Some(account_id) = interaction.pending_account_id.as_deref() else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": EXPIRED }),
        );
    };
    if !bound_to_this_browser(&headers, &interaction.binding) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": EXPIRED }),
        );
    }
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "CSRF token invalid or expired" }),
        );
    }
    let Ok(rp) = state.relying_party() else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "invalid issuer configuration" }),
        );
    };
    let creds = state.webauthn_credentials(account_id).unwrap_or_default();
    if creds.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "no security keys registered" }),
        );
    }
    let Ok(ch) = state.webauthn_create_challenge(account_id, &uid, "auth") else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": STORE_FAILED }),
        );
    };
    let allow: Vec<serde_json::Value> = creds
        .into_iter()
        .map(|c| serde_json::json!({ "type": "public-key", "id": c.credential_id }))
        .collect();
    json_no_store(
        StatusCode::OK,
        serde_json::json!({
            "challenge_id": ch.id,
            "challenge": ch.challenge,
            "rpId": rp.id,
            "timeout": 60000,
            "userVerification": "preferred",
            "allowCredentials": allow
        }),
    )
}

pub async fn post_interaction_webauthn_verify(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnAuthVerifyReq>,
) -> Response {
    let interaction = match state.take_interaction(&uid) {
        Ok(Some(i)) => i,
        Ok(None) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": EXPIRED }),
            )
        }
        Err(_) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": STORE_FAILED }),
            )
        }
    };
    let put_back = |status: StatusCode, msg: &str| {
        let _ = state.put_interaction(interaction.clone());
        json_no_store(status, serde_json::json!({ "error": msg }))
    };
    let Some(account_id) = interaction.pending_account_id.clone() else {
        return put_back(StatusCode::BAD_REQUEST, EXPIRED);
    };
    if !bound_to_this_browser(&headers, &interaction.binding) {
        return put_back(StatusCode::BAD_REQUEST, EXPIRED);
    }
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return put_back(StatusCode::FORBIDDEN, "CSRF token invalid or expired");
    }

    let ip = client_ip(&state, &headers, peer);
    let keys = throttle_keys_for_account(&state, &ip, &account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        audit::emit(
            AuditEvent::new(AuditEventKind::LoginThrottled, AuditOutcome::Denied)
                .actor(&account_id)
                .ip(&ip)
                .client_id(&interaction.client_id)
                .method("webauthn")
                .reason("throttled")
                .retry_after_secs(retry_after),
        );
        let mut res = put_back(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again shortly.",
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }

    let ch = match state.webauthn_take_challenge(&req.challenge_id) {
        Ok(Some(c)) if c.purpose == "auth" && c.account_id == account_id && c.scope_id == uid => c,
        _ => {
            let _ = state.throttle_finish(&keys, false);
            return put_back(
                StatusCode::UNAUTHORIZED,
                "Security key verification failed.",
            );
        }
    };

    let ok = state
        .webauthn_verify_assertion(
            &account_id,
            &req.credential_id,
            &ch.challenge,
            &req.client_data_json,
            &req.authenticator_data,
            &req.signature,
        )
        .unwrap_or(false);
    let locked_secs = state.throttle_finish(&keys, ok);

    if !ok {
        audit::emit(
            AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Failure)
                .actor(&account_id)
                .ip(&ip)
                .client_id(&interaction.client_id)
                .method("webauthn")
                .reason("invalid_assertion"),
        );
        if let Some(secs) = locked_secs {
            audit::emit(
                AuditEvent::new(AuditEventKind::LoginLockout, AuditOutcome::Denied)
                    .actor(&account_id)
                    .ip(&ip)
                    .client_id(&interaction.client_id)
                    .method("webauthn")
                    .reason("max_failures_exceeded")
                    .retry_after_secs(secs),
            );
        }
        return put_back(
            StatusCode::UNAUTHORIZED,
            "Security key verification failed.",
        );
    }

    let amr = vec!["pwd".to_string(), "hwk".to_string(), "mfa".to_string()];
    let acr = Some(ACR_MFA.to_string());
    let previous = current_session(&state, &headers);
    let Ok(session) =
        state.replace_session_with_auth(previous.as_ref(), &account_id, amr.clone(), acr.clone())
    else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": STORE_FAILED }),
        );
    };

    audit::emit(
        AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Success)
            .actor(&account_id)
            .ip(&ip)
            .client_id(&interaction.client_id)
            .method("webauthn"),
    );
    audit::emit(
        AuditEvent::new(AuditEventKind::LoginSuccess, AuditOutcome::Success)
            .actor(&account_id)
            .ip(&ip)
            .client_id(&interaction.client_id)
            .method("webauthn"),
    );

    let redirect_res = redirect_with_code(
        &state,
        &interaction,
        &account_id,
        &session.id,
        &session.amr,
        session.acr.as_deref(),
    );
    let redirect_url = redirect_res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/")
        .to_string();
    let mut res = json_no_store(
        StatusCode::OK,
        serde_json::json!({ "redirect": redirect_url }),
    );
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    res
}

pub async fn post_account_webauthn_options(
    State(state): State<AppState>,
    Query(query): Query<AccountMfaQuery>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnOptionsReq>,
) -> Response {
    let Some(pending) = state.get_account_mfa(&query.id) else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": EXPIRED }),
        );
    };
    if !tokens_match(&read_cookie(&headers, ACCOUNT_MFA_COOKIE), &pending.binding) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": EXPIRED }),
        );
    }
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "CSRF token invalid or expired" }),
        );
    }
    let Ok(rp) = state.relying_party() else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "invalid issuer configuration" }),
        );
    };
    let creds = state
        .webauthn_credentials(&pending.account_id)
        .unwrap_or_default();
    if creds.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "no security keys registered" }),
        );
    }
    let Ok(ch) = state.webauthn_create_challenge(&pending.account_id, &query.id, "auth") else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": STORE_FAILED }),
        );
    };
    let allow: Vec<serde_json::Value> = creds
        .into_iter()
        .map(|c| serde_json::json!({ "type": "public-key", "id": c.credential_id }))
        .collect();
    json_no_store(
        StatusCode::OK,
        serde_json::json!({
            "challenge_id": ch.id,
            "challenge": ch.challenge,
            "rpId": rp.id,
            "timeout": 60000,
            "userVerification": "preferred",
            "allowCredentials": allow
        }),
    )
}

pub async fn post_account_webauthn_verify(
    State(state): State<AppState>,
    Query(query): Query<AccountMfaQuery>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<WebAuthnAuthVerifyReq>,
) -> Response {
    let pending = match state.take_account_mfa(&query.id) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": EXPIRED }),
            )
        }
        Err(_) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": STORE_FAILED }),
            )
        }
    };
    let put_back = |status: StatusCode, msg: &str| {
        let _ = state.put_account_mfa(pending.clone());
        json_no_store(status, serde_json::json!({ "error": msg }))
    };
    if !tokens_match(&read_cookie(&headers, ACCOUNT_MFA_COOKIE), &pending.binding) {
        return put_back(StatusCode::BAD_REQUEST, EXPIRED);
    }
    let csrf = csrf_from_header_or_body(&headers, &req.csrf_token);
    if !csrf_token_matches(&read_csrf_cookie(&headers), csrf) {
        return put_back(StatusCode::FORBIDDEN, "CSRF token invalid or expired");
    }
    let ip = client_ip(&state, &headers, peer);
    let keys = throttle_keys_for_account(&state, &ip, &pending.account_id);
    if let Err(retry_after) = state.throttle_begin(&keys) {
        let mut res = put_back(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again shortly.",
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }
    let ch = match state.webauthn_take_challenge(&req.challenge_id) {
        Ok(Some(c))
            if c.purpose == "auth"
                && c.account_id == pending.account_id
                && c.scope_id == query.id =>
        {
            c
        }
        _ => {
            let _ = state.throttle_finish(&keys, false);
            return put_back(
                StatusCode::UNAUTHORIZED,
                "Security key verification failed.",
            );
        }
    };
    let ok = state
        .webauthn_verify_assertion(
            &pending.account_id,
            &req.credential_id,
            &ch.challenge,
            &req.client_data_json,
            &req.authenticator_data,
            &req.signature,
        )
        .unwrap_or(false);
    let _ = state.throttle_finish(&keys, ok);
    if !ok {
        audit::emit(
            AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Failure)
                .actor(&pending.account_id)
                .ip(&ip)
                .method("webauthn")
                .reason("invalid_assertion"),
        );
        return put_back(
            StatusCode::UNAUTHORIZED,
            "Security key verification failed.",
        );
    }
    let previous = current_session(&state, &headers);
    let Ok(session) = state.replace_session_with_auth(
        previous.as_ref(),
        &pending.account_id,
        vec!["pwd".to_string(), "hwk".to_string(), "mfa".to_string()],
        Some(ACR_MFA.to_string()),
    ) else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": STORE_FAILED }),
        );
    };
    audit::emit(
        AuditEvent::new(AuditEventKind::MfaChallenge, AuditOutcome::Success)
            .actor(&pending.account_id)
            .ip(&ip)
            .method("webauthn"),
    );
    let mut res = json_no_store(
        StatusCode::OK,
        serde_json::json!({ "redirect": "/account/mfa" }),
    );
    append_cookie(
        &mut res,
        &session_cookie(&session.id, state.secure_cookies()),
    );
    append_cookie(
        &mut res,
        &account_mfa_binding_cookie("", state.secure_cookies(), 0),
    );
    res
}
