use axum::{
    extract::ConnectInfo,
    extract::State,
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde_json::json;
use std::net::SocketAddr;
use uuid::Uuid;

use super::auth_bounds::{self, AuthParams, BoundsError};
use super::discovery::{jwks, openid_configuration};
use super::interaction::{
    binding_cookie, get_interaction, post_login, redirect_with_code, with_query,
};
use super::logout::{end_session_confirm, end_session_get, end_session_post, end_session_success};
use super::mfa_routes::{
    get_account_login, get_account_login_mfa, get_account_mfa, get_interaction_mfa,
    get_mfa_disable, get_mfa_js, get_recovery_regenerate, get_recovery_view, get_totp_setup,
    post_account_login, post_account_login_mfa, post_account_logout, post_account_webauthn_options,
    post_account_webauthn_verify, post_interaction_mfa, post_interaction_mfa_cancel,
    post_interaction_webauthn_options, post_interaction_webauthn_verify, post_mfa_disable,
    post_recovery_confirm, post_recovery_regenerate, post_totp_start, post_totp_verify,
    post_webauthn_delete, post_webauthn_register_options, post_webauthn_register_verify,
};
use super::pkce;
use super::session::{append_cookie, clear_session_cookie, current_session_lookup};
use super::setup::{get_setup, post_setup, root};
use super::state::{
    expires_in, random_token, AppState, Interaction, NewInteraction, SessionLookup,
};
use super::token::{revocation, token};

pub fn oidc_router() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route("/jwks", get(jwks))
        .route("/auth", get(authorize))
        .route("/token", post(token))
        .route("/me", get(userinfo))
        .route("/interaction/{uid}", get(get_interaction))
        .route("/interaction/{uid}/login", post(post_login))
        .route(
            "/interaction/{uid}/mfa",
            get(get_interaction_mfa).post(post_interaction_mfa),
        )
        .route(
            "/interaction/{uid}/mfa/cancel",
            post(post_interaction_mfa_cancel),
        )
        .route(
            "/interaction/{uid}/mfa/webauthn/options",
            post(post_interaction_webauthn_options),
        )
        .route(
            "/interaction/{uid}/mfa/webauthn/verify",
            post(post_interaction_webauthn_verify),
        )
        .route("/assets/mfa.js", get(get_mfa_js))
        .route(
            "/account/login",
            get(get_account_login).post(post_account_login),
        )
        .route(
            "/account/login/mfa",
            get(get_account_login_mfa).post(post_account_login_mfa),
        )
        .route(
            "/account/login/mfa/webauthn/options",
            post(post_account_webauthn_options),
        )
        .route(
            "/account/login/mfa/webauthn/verify",
            post(post_account_webauthn_verify),
        )
        .route("/account/logout", post(post_account_logout))
        .route("/account/mfa", get(get_account_mfa))
        .route("/account/mfa/totp/start", post(post_totp_start))
        .route("/account/mfa/totp/setup", get(get_totp_setup))
        .route("/account/mfa/totp/verify", post(post_totp_verify))
        .route("/account/mfa/recovery", get(get_recovery_view))
        .route("/account/mfa/recovery/confirm", post(post_recovery_confirm))
        .route(
            "/account/mfa/recovery/regenerate",
            get(get_recovery_regenerate).post(post_recovery_regenerate),
        )
        .route(
            "/account/mfa/disable",
            get(get_mfa_disable).post(post_mfa_disable),
        )
        .route(
            "/account/mfa/webauthn/register/options",
            post(post_webauthn_register_options),
        )
        .route(
            "/account/mfa/webauthn/register/verify",
            post(post_webauthn_register_verify),
        )
        .route("/account/mfa/webauthn/delete", post(post_webauthn_delete))
        .route("/session/end", get(end_session_get).post(end_session_post))
        .route("/session/end/confirm", post(end_session_confirm))
        .route("/session/end/success", get(end_session_success))
        .route("/token/revocation", post(revocation))
        .route("/", get(root))
        .route("/setup", get(get_setup).post(post_setup))
        .route("/admin/keys/rotate", post(rotate_keys))
}

#[derive(serde::Deserialize, Default)]
struct RotateKeysQuery {
    overlap_secs: Option<u64>,
}

/// Local-only live signing-key rotation endpoint (#3).
/// Enforces the exact same loopback-only + no-forwarding-headers gate as `/setup`.
async fn rotate_keys(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(query): axum::extract::Query<RotateKeysQuery>,
) -> Response {
    let peer_ip = peer.map(|Extension(ConnectInfo(addr))| addr.ip());
    let has_forwarded = ["x-forwarded-for", "forwarded", "x-real-ip"]
        .iter()
        .any(|h| headers.contains_key(*h));
    let from_trusted_proxy = peer_ip.is_some_and(|ip| state.config.trusted_proxies.contains(ip));
    if !state.is_local(peer_ip) || has_forwarded || from_trusted_proxy {
        return (
            StatusCode::FORBIDDEN,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": "forbidden", "error_description": "local-only operator endpoint" })),
        )
            .into_response();
    }
    match state.rotate_signing_key(query.overlap_secs, "http") {
        Ok(outcome) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(outcome),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": "server_error", "error_description": err })),
        )
            .into_response(),
    }
}

async fn authorize(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: axum::http::HeaderMap,
    uri: Uri,
) -> Response {
    // #105: per-client-IP rate limit, before parsing or writing anything.
    // Same client-IP logic as the login throttle.
    let ip = super::interaction::client_ip(&state, &headers, peer);
    if let Err(retry_after) = state.auth_rate_check(&ip) {
        return too_many(
            retry_after,
            "Too many sign-in requests from your address. Try again shortly.",
        );
    }
    // #105: bound the raw query and every parameter before anything else,
    // so a refused request writes no pending sign-in row and sets no cookie.
    let q = match auth_bounds::parse_auth_query(uri.query().unwrap_or("")) {
        Ok(q) => q,
        Err(boxed) => {
            let (partial, err) = *boxed;
            let description = match err {
                BoundsError::TooLarge(m) | BoundsError::Malformed(m) => m,
            };
            return auth_error(
                &state,
                &partial,
                "invalid_request",
                description,
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let response_type = q.response_type.as_deref().unwrap_or("");
    let client_id = q.client_id.as_deref().unwrap_or("");
    let redirect_uri = q.redirect_uri.as_deref().unwrap_or("");
    if response_type != "code" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"unsupported_response_type"})),
        )
            .into_response();
    }
    if client_id != state.client.client_id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_client"})),
        )
            .into_response();
    }
    if redirect_uri != state.client.redirect_uri {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_request","error_description":"redirect_uri mismatch"})),
        )
            .into_response();
    }
    // #105: only openid, profile and email; duplicates collapsed.
    let scope = match auth_bounds::normalize_scope(q.scope.as_deref()) {
        Ok(scope) => scope,
        Err(()) => {
            return auth_error(
                &state,
                &q,
                "invalid_scope",
                "scope must be a subset of: openid profile email",
                StatusCode::BAD_REQUEST,
            );
        }
    };
    // PKCE is mandatory (RFC 7636, S256 only; no default method). The client
    // and redirect_uri are valid by now, so errors go back to the client.
    let pkce_error = match (
        q.code_challenge.as_deref(),
        q.code_challenge_method.as_deref(),
    ) {
        (None, _) => Some("code_challenge required (PKCE with S256 is mandatory)"),
        (Some(_), None) => Some("code_challenge_method required (S256)"),
        (Some(_), Some(m)) if m != "S256" => Some("code_challenge_method must be S256"),
        (Some(c), Some(_)) if !pkce::valid_challenge(c) => {
            Some("code_challenge must be 43 base64url characters")
        }
        _ => None,
    };
    if let Some(description) = pkce_error {
        let mut params = vec![
            ("error", "invalid_request"),
            ("error_description", description),
        ];
        if let Some(s) = &q.state {
            params.push(("state", s));
        }
        return Redirect::to(&with_query(redirect_uri, &params)).into_response();
    }
    let prompts: Vec<&str> = q
        .prompt
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    if prompts.contains(&"none") && prompts.len() > 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_request","error_description":"prompt none must only be used alone"})),
        )
            .into_response();
    }

    let uid = Uuid::new_v4().to_string();
    let binding = random_token();
    let request = Interaction {
        uid: uid.clone(),
        client_id: q.client_id.unwrap_or_default(),
        redirect_uri: q.redirect_uri.unwrap_or_default(),
        scope,
        state: q.state,
        nonce: q.nonce,
        code_challenge: q.code_challenge.unwrap_or_default(),
        binding,
        expires_at: expires_in(state.config.interaction_ttl_secs),
        pending_account_id: None,
    };

    // Already signed in here: skip the login page (single sign-on), unless the
    // client asked to re-authenticate. Consent is implicit for the one
    // first-party client, as in the JS `loadExistingGrant`.
    let lookup = current_session_lookup(&state, &headers);
    let expired_session = matches!(lookup, SessionLookup::Expired);
    if !prompts.contains(&"login") {
        if let SessionLookup::Active(mut session) = lookup {
            state.touch_session(&mut session);
            return redirect_with_code(
                &state,
                &request,
                &session.account_id,
                &session.id,
                &session.amr,
                session.acr.as_deref(),
            );
        }
    }
    if prompts.contains(&"none") {
        let mut params = vec![
            ("error", "login_required"),
            ("error_description", "End-User authentication is required"),
        ];
        if let Some(s) = &request.state {
            params.push(("state", s));
        }
        let mut res = Redirect::to(&with_query(&request.redirect_uri, &params)).into_response();
        if expired_session {
            append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
        }
        return res;
    }

    let cookie = binding_cookie(
        &uid,
        &request.binding,
        state.secure_cookies(),
        state.config.interaction_ttl_secs,
    );
    // #105: global cap on live pending sign-ins. Expired ones are pruned
    // first; nothing is evicted to make room.
    match state.put_new_interaction(request, state.config.pending_interactions_max) {
        NewInteraction::Stored => {}
        NewInteraction::Full => {
            return too_many(
                PENDING_FULL_RETRY_SECS,
                "Too many sign-ins are waiting. Try again in a few minutes.",
            );
        }
        NewInteraction::StoreFailed => {
            return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"server_error","error_description":"could not save the sign-in"})),
        )
            .into_response();
        }
    }
    let mut res = (
        [(header::SET_COOKIE, cookie)],
        Redirect::to(&format!("/interaction/{uid}")),
    )
        .into_response();
    if expired_session {
        append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
    }
    res
}

async fn userinfo(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    let Some(token) = bearer_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"invalid_token"})),
        )
            .into_response();
    };
    let Some(record) = state.get_access_token(&token) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"invalid_token"})),
        )
            .into_response();
    };
    let Some(claims) = state.user_claims(&record.account_id) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"invalid_token"})),
        )
            .into_response();
    };
    Json(claims).into_response()
}

fn bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value.strip_prefix("Bearer ").map(|s| s.to_string())
}

/// An `/auth` error (#105). When `client_id` and `redirect_uri` both match the
/// registered client, redirect back with `error` (and `state`, if it passed
/// its size cap). Otherwise show the error page with `page_status`.
fn auth_error(
    state: &AppState,
    q: &AuthParams,
    error: &str,
    description: &str,
    page_status: StatusCode,
) -> Response {
    let client_ok = q.client_id.as_deref() == Some(state.client.client_id.as_str());
    let redirect_ok = q.redirect_uri.as_deref() == Some(state.client.redirect_uri.as_str());
    if client_ok && redirect_ok {
        let mut params = vec![("error", error), ("error_description", description)];
        if let Some(s) = &q.state {
            params.push(("state", s));
        }
        return Redirect::to(&with_query(&state.client.redirect_uri, &params)).into_response();
    }
    super::interaction::html(page_status, crate::views::error_page(description))
}

/// `Retry-After` when the global cap on pending sign-ins is reached: pending
/// rows live at most 10 minutes by default, so a slot frees up soon.
const PENDING_FULL_RETRY_SECS: u64 = 60;

/// 429 with `Retry-After`, on the HTML error page.
fn too_many(retry_after: u64, message: &str) -> Response {
    let mut res = super::interaction::html(
        StatusCode::TOO_MANY_REQUESTS,
        crate::views::error_page(message),
    );
    res.headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from(retry_after));
    res
}
