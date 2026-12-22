use axum::{extract::State, Json};
use serde_json::{json, Value};

use super::state::AppState;

pub async fn openid_configuration(State(state): State<AppState>) -> Json<Value> {
    let issuer = state.config.issuer.trim_end_matches('/');
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/auth"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/me"),
        "jwks_uri": format!("{issuer}/jwks"),
        "end_session_endpoint": format!("{issuer}/session/end"),
        "revocation_endpoint": format!("{issuer}/token/revocation"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "scopes_supported": ["openid", "profile", "email"],
        "acr_values_supported": ["urn:keystone:acr:mfa"],
        "claims_supported": [
            "sub",
            "name",
            "preferred_username",
            "email",
            "email_verified",
            "amr",
            "acr"
        ],
    }))
}

pub async fn jwks(State(state): State<AppState>) -> Json<Value> {
    Json(state.public_jwks())
}
