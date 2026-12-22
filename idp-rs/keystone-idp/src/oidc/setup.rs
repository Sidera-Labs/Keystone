//! First-run setup (#6/#7): with no users, the IdP stays up and serves a
//! "create the first admin" form instead of refusing to boot.
//!
//! Two locks keep a stranger from claiming the IdP first: the request must
//! come from this machine (the TCP peer address; a peer on the trusted-proxy
//! allowlist, or any forwarding header, is refused (#104), whatever
//! `KEYSTONE_TRUST_PROXY` is set to), and it must carry the
//! one-time setup code the IdP printed to its log at boot. Wrong codes count
//! against the login throttle.
//! The code is consumed atomically when the admin is written, so two racing
//! submissions cannot both create one; once a user exists, `/setup` is gone.

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use serde::Deserialize;

use super::interaction::html;
use super::session::append_cookie;
use super::state::AppState;
use crate::audit::{self, AuditEvent, AuditEventKind, AuditOutcome};
use crate::csrf::{csrf_cookie_at, csrf_token_matches, issue_csrf_token, read_csrf_cookie};
use crate::user_cli::{add_user, read_users_file, write_users_file, Flags};
use crate::users::load_users;
use crate::views::{error_page, percent_encode, setup_done_page, setup_not_local_page, setup_page};

const NOT_LOCAL: &str = "First-run setup is only available from the machine Keystone runs on.";
const DONE: &str = "Keystone is already set up.";

type Peer = Option<Extension<ConnectInfo<SocketAddr>>>;

/// Where `/setup` may send the operator afterwards: only a login in progress.
fn safe_return(value: Option<&str>) -> Option<String> {
    let uid = value?.strip_prefix("/interaction/")?;
    let ok = !uid.is_empty()
        && uid.len() <= 64
        && uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    ok.then(|| format!("/interaction/{uid}"))
}

/// Redirect target for an unconfigured IdP; keeps a login in progress.
pub fn setup_redirect(return_to: Option<&str>) -> Response {
    match safe_return(return_to) {
        Some(r) => Redirect::to(&format!("/setup?return_to={}", percent_encode(&r))),
        None => Redirect::to("/setup"),
    }
    .into_response()
}

/// TCP peer for the first-run locality check. Forwarded headers are ignored
/// even when `KEYSTONE_TRUST_PROXY` is set, so a spoofed
/// `X-Forwarded-For: 127.0.0.1` cannot satisfy this gate.
fn socket_peer_ip(peer: Peer) -> Option<IpAddr> {
    peer.map(|Extension(ConnectInfo(addr))| addr.ip())
}

fn form_response(
    state: &AppState,
    status: StatusCode,
    return_to: Option<&str>,
    error: Option<&str>,
) -> Response {
    let token = issue_csrf_token();
    let mut res = html(status, setup_page(&token, return_to, error));
    append_cookie(
        &mut res,
        &csrf_cookie_at(&token, "/setup", state.secure_cookies()),
    );
    res
}

/// Header names that show a proxy handled the request: `Forwarded`, any
/// `X-Forwarded-*`, `X-Real-IP` and `Via` (#104).
fn shows_proxy(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let n = name.as_str();
        n.starts_with("x-forwarded-") || matches!(n, "forwarded" | "x-real-ip" | "via")
    })
}

/// Common gate: 404 once configured; 403 unless the TCP peer is this machine
/// and nothing suggests a proxy. A same-host reverse proxy makes every remote
/// client arrive from loopback, so a peer on the trusted-proxy allowlist, or
/// any forwarding header, is refused. The one-time setup code is still
/// required on every POST; this only narrows who can reach the form.
fn gate(state: &AppState, peer: Peer, headers: &HeaderMap) -> Result<IpAddr, Box<Response>> {
    if state.is_configured() {
        return Err(Box::new(html(StatusCode::NOT_FOUND, error_page(DONE))));
    }
    let proxied = shows_proxy(headers)
        || socket_peer_ip(peer).is_some_and(|ip| {
            state
                .config
                .trusted_proxies
                .contains(crate::proxy::normalize(ip))
        });
    match socket_peer_ip(peer) {
        Some(ip) if !proxied && state.is_local(Some(ip)) => Ok(ip),
        _ => Err(Box::new(html(
            StatusCode::FORBIDDEN,
            setup_not_local_page(NOT_LOCAL),
        ))),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SetupQuery {
    pub return_to: Option<String>,
}

pub async fn get_setup(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Query(q): Query<SetupQuery>,
) -> Response {
    if let Err(res) = gate(&state, peer, &headers) {
        return *res;
    }
    let return_to = safe_return(q.return_to.as_deref());
    form_response(&state, StatusCode::OK, return_to.as_deref(), None)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SetupForm {
    pub csrf_token: String,
    pub return_to: Option<String>,
    pub setup_code: String,
    pub username: String,
    pub password: String,
    pub confirm: String,
}

pub async fn post_setup(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let ip = match gate(&state, peer, &headers) {
        Ok(ip) => ip,
        Err(res) => return *res,
    };
    let return_to = safe_return(form.return_to.as_deref());
    let retry = |status: StatusCode, error: &str| {
        form_response(&state, status, return_to.as_deref(), Some(error))
    };

    if !csrf_token_matches(&read_csrf_cookie(&headers), &form.csrf_token) {
        return retry(StatusCode::FORBIDDEN, "This form expired. Try again.");
    }

    let keys = vec![format!("setup:{ip}")];
    let checked = state.throttle_check(&keys);
    if let Err(retry_after) = checked {
        audit::emit(
            AuditEvent::new(AuditEventKind::SetupThrottled, AuditOutcome::Denied)
                .ip(ip.to_string())
                .reason("throttled")
                .retry_after_secs(retry_after),
        );
        let mut res = retry(
            StatusCode::TOO_MANY_REQUESTS,
            &format!(
                "Too many wrong setup codes. Try again in {} minute(s).",
                retry_after.div_ceil(60)
            ),
        );
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }
    if !state.setup_code_matches(&form.setup_code) {
        let locked_secs = state.throttle_record_failure(&keys);
        audit::emit(
            AuditEvent::new(AuditEventKind::SetupFailed, AuditOutcome::Failure)
                .ip(ip.to_string())
                .reason("invalid_setup_code"),
        );
        if let Some(secs) = locked_secs {
            audit::emit(
                AuditEvent::new(AuditEventKind::LoginLockout, AuditOutcome::Denied)
                    .ip(ip.to_string())
                    .source("setup")
                    .reason("setup_code_lockout")
                    .retry_after_secs(secs),
            );
        }
        return retry(
            StatusCode::UNAUTHORIZED,
            "That setup code is not right. Copy it from the IdP's log.",
        );
    }

    if form.password != form.confirm {
        return retry(StatusCode::BAD_REQUEST, "The passwords do not match.");
    }

    // Before anything is hashed or the setup code is claimed (#103).
    if crate::security::password_too_long(&form.password) {
        return retry(StatusCode::BAD_REQUEST, crate::security::PASSWORD_TOO_LONG);
    }

    // Validate and hash (bcrypt) off the async workers.
    let path = state.users_path();
    let (username, password) = (form.username.clone(), form.password.clone());
    let read_path = path.clone();
    let built = tokio::task::spawn_blocking(move || {
        let existing = match read_users_file(&read_path) {
            Ok(users) => users,
            Err(_) if !read_path.exists() => Vec::new(),
            Err(err) => return Err(err),
        };
        add_user(existing, &username, &password, &Flags::default())
    })
    .await;
    let users = match built {
        Ok(Ok(users)) => users,
        Ok(Err(msg)) => return retry(StatusCode::BAD_REQUEST, &msg),
        Err(_) => {
            return retry(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Setup failed. Try again.",
            )
        }
    };

    // Commit: only one submission gets the code.
    let Some(code) = state.claim_setup_code(&form.setup_code) else {
        return html(StatusCode::NOT_FOUND, error_page(DONE));
    };
    let loaded = tokio::task::spawn_blocking(move || {
        write_users_file(&path, &users)?;
        load_users(&path, "").map_err(|e| e.message().to_string())
    })
    .await;
    match loaded {
        Ok(Ok(store)) => {
            state.finish_setup(store);
            state.throttle_reset(&keys);
            audit::emit(
                AuditEvent::new(AuditEventKind::UserCreated, AuditOutcome::Success)
                    .actor(form.username.trim())
                    .ip(ip.to_string())
                    .source("setup"),
            );
            audit::emit(
                AuditEvent::new(AuditEventKind::SetupCompleted, AuditOutcome::Success)
                    .actor(form.username.trim())
                    .ip(ip.to_string()),
            );
            tracing::info!(username = %form.username, "first admin created; setup closed");
        }
        other => {
            state.restore_setup_code(code);
            let detail = match other {
                Ok(Err(msg)) => msg,
                _ => "write failed".into(),
            };
            tracing::error!(%detail, "first-run setup could not write users");
            return retry(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save the users file. Check the IdP's log.",
            );
        }
    }

    match return_to {
        Some(r) => Redirect::to(&r).into_response(),
        None => html(StatusCode::OK, setup_done_page(&form.username)),
    }
}

/// `/` on an unconfigured IdP leads to setup; otherwise there is nothing here.
pub async fn root(State(state): State<AppState>) -> Response {
    if state.is_configured() {
        StatusCode::NOT_FOUND.into_response()
    } else {
        setup_redirect(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_interaction_paths_are_returned_to() {
        assert_eq!(
            safe_return(Some("/interaction/abc-123")).as_deref(),
            Some("/interaction/abc-123")
        );
        for bad in [
            "https://evil.example/",
            "//evil.example",
            "/interaction/",
            "/interaction/../token",
            "/interaction/a/b",
            "/interaction/a?x=1",
            "/session/end",
        ] {
            assert_eq!(safe_return(Some(bad)), None, "{bad}");
        }
        assert_eq!(safe_return(None), None);
    }
}
