use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Form, Json,
};
use base64::Engine;
use serde::Deserialize;
use serde_json::json;

use super::state::{
    expires_in, random_token, AccessTokenRecord, AppState, TTL_ACCESS,
};

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
}

pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let Some((client_id, client_secret)) = parse_basic(&headers) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "client_secret_basic required");
    };
    if client_id != state.client.client_id || !state.client.secret_matches(&client_secret) {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "bad client credentials");
    }
    if form.grant_type != "authorization_code" {
        return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type", "authorization_code only");
    }
    let Some(code) = form.code.as_deref() else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code required");
    };
    let Some(redirect_uri) = form.redirect_uri.as_deref() else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "redirect_uri required");
    };
    let Some(auth_code) = state.take_code(code) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "code invalid or expired");
    };
    if auth_code.client_id != client_id || auth_code.redirect_uri != redirect_uri {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "code/client/redirect mismatch");
    }

    let access_token = random_token();
    state.put_access_token(AccessTokenRecord {
        token: access_token.clone(),
        account_id: auth_code.account_id.clone(),
        client_id: auth_code.client_id.clone(),
        scope: auth_code.scope.clone(),
        expires_at: expires_in(TTL_ACCESS),
    });

    let id_token = match state.mint_id_token(
        &auth_code.account_id,
        &auth_code.client_id,
        auth_code.nonce.as_deref(),
    ) {
        Ok(t) => t,
        Err(err) => {
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &err);
        }
    };

    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": TTL_ACCESS,
        "id_token": id_token,
        "scope": auth_code.scope,
    }))
    .into_response()
}

fn parse_basic(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let rest = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (id, secret) = pair.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

fn oauth_error(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}
