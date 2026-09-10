//! Thin login stub for auth-code walkthrough; full UX in #22.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use serde::Deserialize;

use super::state::{expires_in, random_token, AppState, AuthCode, TTL_CODE};
use crate::views::stub_login_page;

pub async fn get_interaction(
    State(state): State<AppState>,
    Path(uid): Path<String>,
) -> Response {
    let Some(_) = state.get_interaction(&uid) else {
        return (
            StatusCode::BAD_REQUEST,
            Html(error_page("Unknown or expired interaction")),
        )
            .into_response();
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
    // Consume first — concurrent POSTs must not both mint codes.
    let Some(interaction) = state.take_interaction(&uid) else {
        return (
            StatusCode::BAD_REQUEST,
            Html(error_page("Unknown or expired interaction")),
        )
            .into_response();
    };

    let Some(user) = state.users.verify_user(&form.username, &form.password) else {
        // Put interaction back so the operator can retry without restarting /auth.
        state.put_interaction(interaction.clone());
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        return (
            StatusCode::UNAUTHORIZED,
            headers,
            Html(stub_login_page(&uid, Some("Invalid username or password"))),
        )
            .into_response();
    };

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
    redirect.push_str(&urlencoding_encode(&code));
    if let Some(state_val) = &interaction.state {
        redirect.push_str("&state=");
        redirect.push_str(&urlencoding_encode(state_val));
    }
    Redirect::to(&redirect).into_response()
}

/// Minimal application/x-www-form-urlencoded component encoder (RFC 3986).
fn urlencoding_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_attacker_influenced_state() {
        assert_eq!(urlencoding_encode("a b"), "a%20b");
        assert_eq!(urlencoding_encode("x&y=z"), "x%26y%3Dz");
        assert_eq!(urlencoding_encode("ok-._~"), "ok-._~");
    }
}
