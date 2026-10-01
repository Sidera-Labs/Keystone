//! HTTP surface (axum). Compose still boots JS `idp/` by default.

mod healthz;

use axum::Router;

use crate::oidc::{oidc_router, AppState};

/// Build the axum router for the Rust IdP binary.
pub fn app(state: AppState) -> Router {
    Router::new()
        .merge(healthz::routes())
        .merge(oidc_router())
        .with_state(state)
}

pub use healthz::HealthzBody;
