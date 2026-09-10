//! HTTP surface (axum). Compose still boots JS `idp/` by default.

mod healthz;

use axum::Router;
use crate::config::Config;

/// Build the axum router for the Rust IdP binary.
pub fn app(config: Config) -> Router {
    Router::new().merge(healthz::routes(config))
}

pub use healthz::HealthzBody;
