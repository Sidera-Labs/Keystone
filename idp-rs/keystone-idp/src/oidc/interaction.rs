//! Thin login stub for auth-code walkthrough; full UX in #22.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use serde::Deserialize;

use super::state::{
    expires_in, random_token, AppState, AuthCode, TTL_CODE,
};
use crate::views::stub_login_page;

pub async fn get_interaction(
    State(state): State<AppState>,
    Path(uid): Path<String>,
) -> Response {
    let Some(_) = state.get_interaction(&uid) else {
        return (StatusCode::BAD_REQUEST, Html(error_page("Unknown or expired interaction"))).into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    (headers, Html(stub_login_page(&uid, None))).into_response()
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

pub async fn post_login(
    State(state): State<AppState>,
    Path(uid): Path<String>,
    Form(form): Form<LoginForm>,
) -> Response {
    let Some(interaction) = state.get_interaction(&uid) else {
        return (StatusCode::BAD_REQUEST, Html(error_page("Unknown or expired interaction"))).into_response();
    };

    let Some(user) = state.users.verify_user(&form.username, &form.password) else {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        return (
            StatusCode::UNAUTHORIZED,
            headers,
            Html(stub_login_page(&uid, Some("Invalid username or password"))),
        )
            .into_response();
    };

    // Consume interaction and mint auth code (auto-consent like JS loadExistingGrant).
    let interaction = state.take_interaction(&uid).unwrap_or(interaction);
    let code = random_token();
    state.put_code(AuthCode {
        code: code.clone(),
        client_id: interaction.client_id,
        redirect_uri: interaction.redirect_uri.clone(),
        account_id: user.id.clone(),
        scope: interaction.scope,
        nonce: interaction.nonce,
        expires_at: expires_in(TTL_CODE),
    });

    let mut redirect = interaction.redirect_uri;
    let sep = if redirect.contains('?') { "&" } else { "?" };
    redirect.push_str(sep);
    redirect.push_str("code=");
    redirect.push_str(&code);
    if let Some(state_val) = &interaction.state {
        redirect.push_str("&state=");
        redirect.push_str(state_val);
    }
    Redirect::to(&redirect).into_response()
}

fn error_page(message: &str) -> String {
    format!(
        "<!doctype html><html><body><h1>Error</h1><p>{}</p></body></html>",
        html_escape(message)
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
