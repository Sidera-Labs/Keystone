use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::discovery::{jwks, openid_configuration};
use super::interaction::{
    binding_cookie, get_interaction, post_login, redirect_with_code, with_query,
};
use super::logout::{end_session_confirm, end_session_get, end_session_post, end_session_success};
use super::pkce;
use super::session::current_session;
use super::setup::{get_setup, post_setup, root};
use super::state::{expires_in, random_token, AppState, Interaction, TTL_INTERACTION};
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
        .route("/session/end", get(end_session_get).post(end_session_post))
        .route("/session/end/confirm", post(end_session_confirm))
        .route("/session/end/success", get(end_session_success))
        .route("/token/revocation", post(revocation))
        .route("/", get(root))
        .route("/setup", get(get_setup).post(post_setup))
}

#[derive(Debug, Deserialize)]
pub struct AuthQuery {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

async fn authorize(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(q): Query<AuthQuery>,
) -> Response {
    if q.response_type != "code" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"unsupported_response_type"})),
        )
            .into_response();
    }
    if q.client_id != state.client.client_id {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_client"})),
        )
            .into_response();
    }
    if q.redirect_uri != state.client.redirect_uri {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"invalid_request","error_description":"redirect_uri mismatch"})),
        )
            .into_response();
    }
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
        return Redirect::to(&with_query(&q.redirect_uri, &params)).into_response();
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
        client_id: q.client_id,
        redirect_uri: q.redirect_uri,
        scope: q.scope.unwrap_or_else(|| "openid profile email".into()),
        state: q.state,
        nonce: q.nonce,
        code_challenge: q.code_challenge.unwrap_or_default(),
        binding,
        expires_at: expires_in(TTL_INTERACTION),
    };

    // Already signed in here: skip the login page (single sign-on), unless the
    // client asked to re-authenticate. Consent is implicit for the one
    // first-party client, as in the JS `loadExistingGrant`.
    let session = current_session(&state, &headers).filter(|_| !prompts.contains(&"login"));
    if let Some(session) = session {
        return redirect_with_code(&state, &request, &session.account_id, &session.id);
    }
    if prompts.contains(&"none") {
        let mut params = vec![
            ("error", "login_required"),
            ("error_description", "End-User authentication is required"),
        ];
        if let Some(s) = &request.state {
            params.push(("state", s));
        }
        return Redirect::to(&with_query(&request.redirect_uri, &params)).into_response();
    }

    let cookie = binding_cookie(&uid, &request.binding, state.secure_cookies());
    if state.put_interaction(request).is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"server_error","error_description":"could not save the sign-in"})),
        )
            .into_response();
    }
    (
        [(header::SET_COOKIE, cookie)],
        Redirect::to(&format!("/interaction/{uid}")),
    )
        .into_response()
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
