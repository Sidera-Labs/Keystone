//! `/healthz` — JSON parity with JS IdP.

use axum::{extract::State, routing::get, Json, Router};
use serde::{Deserialize, Serialize};

use crate::config::Config;

/// Body shape must match JS: `{ ok, service, issuer, dev }`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthzBody {
    pub ok: bool,
    pub service: String,
    pub issuer: String,
    pub dev: bool,
}

pub fn routes(config: Config) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .with_state(config)
}

async fn healthz(State(config): State<Config>) -> Json<HealthzBody> {
    Json(HealthzBody {
        ok: true,
        service: "keystone-idp".into(),
        issuer: config.issuer.clone(),
        dev: config.dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_json_parity() {
        let config = Config {
            port: 3000,
            issuer: "http://localhost:3000".into(),
            dev: true,
            demo_password: "correct-horse-lab-only".into(),
            demo_client_secret: "ci-test-client-secret".into(),
        };
        let app = crate::http::app(config);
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
