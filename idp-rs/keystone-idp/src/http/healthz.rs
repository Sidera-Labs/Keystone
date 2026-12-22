//! `/healthz` — JSON parity with JS IdP.

use axum::{extract::State, routing::get, Json, Router};
use serde::{Deserialize, Serialize};

use crate::oidc::AppState;

/// Body shape must match JS: `{ ok, service, issuer, dev }`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthzBody {
    pub ok: bool,
    pub service: String,
    pub issuer: String,
    pub dev: bool,
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/healthz", get(healthz))
}

async fn healthz(State(state): State<AppState>) -> Json<HealthzBody> {
    Json(HealthzBody {
        ok: true,
        service: "keystone-idp".into(),
        issuer: state.config.issuer.clone(),
        dev: state.config.dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::load_key_material;
    use crate::oidc::{ClientConfig, OidcRuntime, StateDb};
    use crate::users::load_users;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_json_parity() {
        let dir = tempfile::tempdir().unwrap();
        let users_path = dir.path().join("users.json");
        std::fs::write(
            &users_path,
            r#"[{"id":"u1","username":"alice","email":"a@x","name":"Alice","email_verified":true}]"#,
        )
        .unwrap();
        let keys = load_key_material(dir.path()).unwrap();
        let users = load_users(&users_path, "correct-horse-lab-only").unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: true,
            trusted_proxies: Default::default(),
            setup_trust_gateway: false,
            hsts_max_age: None,
            auth_rate_limit: 30,
            auth_rate_window_secs: 60,
            interaction_ttl_secs: 600,
            pending_interactions_max: 10_000,
            session_idle_secs: 8 * 60 * 60,
            key_overlap_secs: crate::keys::DEFAULT_OVERLAP_SECS,
        };
        let mut client = ClientConfig::from_env();
        client.client_secret = "ci-test-client-secret".into();
        let state = Arc::new(
            OidcRuntime::new(config, keys, users, client, StateDb::in_memory().unwrap()).unwrap(),
        );
        let app = crate::http::app(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: HealthzBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            HealthzBody {
                ok: true,
                service: "keystone-idp".into(),
                issuer: "http://localhost:3000".into(),
                dev: true,
            }
        );
    }
}
