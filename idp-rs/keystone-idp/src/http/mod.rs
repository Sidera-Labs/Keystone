//! HTTP surface (axum). Compose still boots JS `idp/` by default.

mod healthz;

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue},
    middleware::{self, Next},
    response::Response,
    Extension, Router,
};

use crate::config::{Config, DEFAULT_HSTS_MAX_AGE};
use crate::oidc::{oidc_router, AppState};

/// Build the axum router for the Rust IdP binary.
pub fn app(state: AppState) -> Router {
    Router::new()
        .merge(healthz::routes())
        .merge(oidc_router())
        .layer(middleware::from_fn_with_state(state.clone(), hsts))
        // Outer layer: every response, including the fallback 404 and the
        // router/extractor rejections (405, 415, 422), passes through here.
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// The `Strict-Transport-Security` value for this config, if any (#85).
///
/// Only when `ISSUER` is `https:` (the public scheme; forwarded headers
/// never decide it) and not in development. `KEYSTONE_HSTS_MAX_AGE=0`
/// disables it, for example when the proxy already sends HSTS.
pub fn hsts_value(config: &Config) -> Option<HeaderValue> {
    if config.dev
        || !config
            .issuer
            .trim()
            .to_ascii_lowercase()
            .starts_with("https:")
    {
        return None;
    }
    let max_age = config.hsts_max_age.unwrap_or(DEFAULT_HSTS_MAX_AGE);
    if max_age == 0 {
        return None;
    }
    HeaderValue::from_str(&format!("max-age={max_age}")).ok()
}

/// Adds HSTS (see [`hsts_value`]) and notes forwarded proto/host from an
/// allowlisted proxy in the debug log. Those values never reach URLs,
/// cookies or HSTS, which all follow `ISSUER`.
async fn hsts(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(Extension(ConnectInfo(addr))) = peer {
        let proxies = &state.config.trusted_proxies;
        let proto = proxies.forwarded_proto(addr.ip(), req.headers());
        let host = proxies.forwarded_host(addr.ip(), req.headers());
        if proto.is_some() || host.is_some() {
            tracing::debug!(
                ?proto,
                ?host,
                "forwarded by a trusted proxy; ISSUER still decides"
            );
        }
    }
    let mut res = next.run(req).await;
    if let Some(value) = hsts_value(&state.config) {
        // Keep a value a handler already set rather than sending two.
        if !res
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
        {
            res.headers_mut()
                .insert(header::STRICT_TRANSPORT_SECURITY, value);
        }
    }
    res
}

/// Responses that carry tokens or user claims must not be cached
/// (RFC 6749 §5.1 for the token endpoint). `/token/revocation` answers with an empty body and is left
/// alone.
fn no_store_path(path: &str) -> bool {
    path == "/token" || path == "/me"
}

/// `X-Content-Type-Options: nosniff` on every response; `Cache-Control:
/// no-store` on `/token` and `/me`, plus `Pragma: no-cache` on `/token`.
/// A value a handler already set is kept rather than sent twice (the HTML
/// pages set `nosniff` and `no-store` themselves).
async fn security_headers(req: Request, next: Next) -> Response {
    let no_store = no_store_path(req.uri().path());
    let token_endpoint = req.uri().path() == "/token";
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    insert_if_absent(
        h,
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if no_store {
        insert_if_absent(
            h,
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    if token_endpoint {
        insert_if_absent(h, header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    res
}

fn insert_if_absent(
    headers: &mut axum::http::HeaderMap,
    name: axum::http::HeaderName,
    value: HeaderValue,
) {
    if !headers.contains_key(&name) {
        headers.insert(name, value);
    }
}

pub use healthz::HealthzBody;
