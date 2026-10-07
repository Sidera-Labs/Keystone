//! RP-initiated logout (parity with oidc-provider `rpInitiatedLogout`).
//!
//! `/session/end` validates the request and, for a signed-in browser, shows a
//! confirmation form carrying a one-shot anti-forgery secret. The confirm POST
//! ends the IdP session (revoking every token issued under it) or, on "No",
//! only this client's sign-in. Both redirect 303 to the registered
//! `post_logout_redirect_uri` (with `state`) or to the success page.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form, Json,
};
use serde::Deserialize;
use serde_json::json;

use super::interaction::{html, with_query};
use super::session::{append_cookie, clear_session_cookie, current_session, session_cookie};
use super::state::{random_token, AppState, LogoutRequest};
use crate::cookies::tokens_match;
use crate::views::{logout_confirm_page, logout_success_page};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct EndSessionParams {
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<String>,
    // Accepted for spec compatibility; not used.
    #[allow(dead_code)]
    pub logout_hint: Option<String>,
    #[allow(dead_code)]
    pub ui_locales: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

pub async fn end_session_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<EndSessionParams>,
) -> Response {
    end_session(&state, &headers, params)
}

pub async fn end_session_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(params): Form<EndSessionParams>,
) -> Response {
    end_session(&state, &headers, params)
}

fn end_session(state: &AppState, headers: &HeaderMap, params: EndSessionParams) -> Response {
    let ours = &state.client.client_id;
    let empty = |v: Option<String>| v.filter(|s| !s.is_empty());
    let (hint, client_param) = (empty(params.id_token_hint), empty(params.client_id));

    let client_id = if let Some(hint) = hint {
        let audience = match state.id_token_hint_audience(&hint) {
            Ok(aud) => aud,
            Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", msg),
        };
        if client_param.as_ref().is_some_and(|c| *c != audience) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "client_id does not match the provided id_token_hint",
            );
        }
        if audience != *ours {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "unrecognized id_token_hint audience",
            );
        }
        Some(audience)
    } else if let Some(client) = client_param {
        if client != *ours {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "client is invalid",
            );
        }
        Some(client)
    } else {
        None
    };

    // A redirect is honored only for an identified client, and only if registered.
    let post_logout_redirect_uri = match (&client_id, params.post_logout_redirect_uri) {
        (Some(_), Some(uri)) if uri != state.client.post_logout_uri => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "post_logout_redirect_uri not registered",
            );
        }
        (Some(_), uri) => uri,
        (None, _) => None,
    };

    let Some(session) = current_session(state, headers) else {
        // Nobody is signed in here: nothing to confirm. oidc-provider auto-posts
        // a hidden form to the confirm step; a direct redirect is equivalent and
        // needs no inline script.
        let mut res = finish(
            post_logout_redirect_uri.as_deref(),
            params.state.as_deref(),
            None,
        );
        append_cookie(&mut res, &clear_session_cookie(state.secure_cookies()));
        return res;
    };

    let secret = random_token();
    let saved = state.set_logout_request(
        &session.id,
        LogoutRequest {
            secret: secret.clone(),
            client_id,
            state: params.state,
            post_logout_redirect_uri,
        },
    );
    if saved.is_err() {
        return store_failed();
    }
    let host = state
        .config
        .issuer
        .split_once("://")
        .map_or(state.config.issuer.as_str(), |(_, rest)| rest)
        .trim_end_matches('/');
    html(StatusCode::OK, logout_confirm_page(&secret, host))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ConfirmForm {
    pub xsrf: String,
    pub logout: Option<String>,
}

pub async fn end_session_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let session = current_session(&state, &headers);
    let taken = match &session {
        Some(s) => match state.take_logout_request(&s.id) {
            Ok(r) => r,
            Err(_) => return store_failed(),
        },
        None => None,
    };
    let Some(request) = taken else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "could not find logout details",
        );
    };
    let session = session.expect("request implies session");
    if !tokens_match(&request.secret, &form.xsrf) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "xsrf token invalid",
        );
    }

    let secure = state.secure_cookies();
    let sign_out_everywhere = form.logout.is_some_and(|v| !v.is_empty());
    // A failed write must not look like a successful sign-out: the tokens
    // would still work while the user believes they are gone.
    let cookie = if sign_out_everywhere {
        if state.end_session(&session.id).is_err() {
            return store_failed();
        }
        clear_session_cookie(secure)
    } else {
        // "No, stay signed in": end only this client's sign-in, keep the IdP
        // session under a fresh id.
        if let Some(client) = &request.client_id {
            if state
                .revoke_session_grants(&session.id, Some(client))
                .is_err()
            {
                return store_failed();
            }
        }
        match state.rotate_session_id(&session.id) {
            Ok(Some(rotated)) => session_cookie(&rotated.id, secure),
            Ok(None) => clear_session_cookie(secure),
            Err(_) => return store_failed(),
        }
    };

    let forward_client = (!sign_out_everywhere)
        .then_some(request.client_id.as_deref())
        .flatten();
    let mut res = finish(
        request.post_logout_redirect_uri.as_deref(),
        request.state.as_deref(),
        forward_client,
    );
    append_cookie(&mut res, &cookie);
    res
}

fn store_failed() -> Response {
    oauth_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "could not save the sign-out; nothing was changed",
    )
}

/// 303 to the client's post-logout URI (with `state`), else the success page.
fn finish(post_logout: Option<&str>, state: Option<&str>, client_id: Option<&str>) -> Response {
    let target = match post_logout {
        Some(uri) => with_query(uri, &state.map(|s| vec![("state", s)]).unwrap_or_default()),
        None => with_query(
            "/session/end/success",
            &client_id
                .map(|c| vec![("client_id", c)])
                .unwrap_or_default(),
        ),
    };
    Redirect::to(&target).into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SuccessQuery {
    pub client_id: Option<String>,
}

pub async fn end_session_success(
    State(state): State<AppState>,
    Query(q): Query<SuccessQuery>,
) -> Response {
    let name = match q.client_id.filter(|c| !c.is_empty()) {
        Some(c) if c == state.client.client_id => Some(state.client.client_name()),
        Some(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "client is invalid",
            )
        }
        None => None,
    };
    html(StatusCode::OK, logout_success_page(name))
}
