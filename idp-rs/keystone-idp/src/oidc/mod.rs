//! OIDC authorization-code core (discovery / auth / token / userinfo / jwks).
//! Login HTML is a thin stub; full interaction UX lands in #22.

mod discovery;
mod interaction;
mod routes;
mod state;
mod token;

pub use routes::oidc_router;
pub use state::{AppState, ClientConfig, OidcRuntime};

#[cfg(test)]
mod parity_tests {
    use super::*;
    use crate::keys::load_key_material;
    use crate::users::load_users;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use base64::Engine;
    use http_body_util::BodyExt;
    use josekit::jwk::Jwk;
    use josekit::jws::RS256;
    use josekit::jwt;
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state() -> AppState {
        let dir = tempfile::tempdir().unwrap();
        // leak dir for test lifetime
        let dir = Box::leak(Box::new(dir));
        let users_path = dir.path().join("users.json");
        std::fs::write(
            &users_path,
            r#"[{"id":"usr_michael","username":"michael","email":"michael@keystone.local","name":"Michael Richins","email_verified":true}]"#,
        )
        .unwrap();
        std::env::remove_var("COOKIE_KEYS");
        let keys = load_key_material(dir.path()).unwrap();
        let users = load_users(&users_path, "correct-horse-lab-only").unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://127.0.0.1:3000".into(),
            dev: true,
        };
        let client = ClientConfig {
            client_id: "keystone-demo".into(),
            client_secret: "ci-test-client-secret".into(),
            redirect_uri: "http://localhost:8080/callback".into(),
            post_logout_uri: "http://localhost:8080/".into(),
        };
        Arc::new(OidcRuntime::new(config, keys, users, client).unwrap())
    }

    async fn body_json(res: axum::response::Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn auth_code_walkthrough_and_jwks_verify() {
        let state = test_state();
        let app = crate::http::app(state.clone());

        // Discovery
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let disco = body_json(res).await;
        assert_eq!(disco["authorization_endpoint"], "http://127.0.0.1:3000/auth");
        assert_eq!(disco["token_endpoint"], "http://127.0.0.1:3000/token");
        assert_eq!(disco["userinfo_endpoint"], "http://127.0.0.1:3000/me");

        // Auth → interaction redirect
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile%20email&state=walkthrough")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let loc = res.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(loc.starts_with("/interaction/"));
        let uid = loc.trim_start_matches("/interaction/").to_string();

        // Login
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/interaction/{uid}/login"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=michael&password=correct-horse-lab-only"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let callback = res.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(callback.contains("code="));
        let code = callback
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();

        // Bad secret rejected
        let bad = base64::engine::general_purpose::STANDARD.encode("keystone-demo:wrong-secret");
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {bad}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Token
        let basic = base64::engine::general_purpose::STANDARD
            .encode("keystone-demo:ci-test-client-secret");
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let tokens = body_json(res).await;
        let access = tokens["access_token"].as_str().unwrap();
        let id_token = tokens["id_token"].as_str().unwrap().to_string();

        // UserInfo
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let me = body_json(res).await;
        assert_eq!(me["sub"], "usr_michael");
        assert_eq!(me["preferred_username"], "michael");
        assert_eq!(me["email_verified"], true);

        // JWKS verify ID token
        let res = app
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let jwks = body_json(res).await;
        let jwk = Jwk::from_bytes(serde_json::to_vec(&jwks["keys"][0]).unwrap()).unwrap();
        assert!(jwk.parameter("d").is_none(), "public JWKS must not include d");
        let verifier = RS256.verifier_from_jwk(&jwk).unwrap();
        let (payload, _) = jwt::decode_with_verifier(&id_token, &verifier).unwrap();
        assert_eq!(payload.subject(), Some("usr_michael"));
        assert_eq!(payload.issuer(), Some("http://127.0.0.1:3000"));
    }

    #[tokio::test]
    async fn concurrent_login_mints_only_one_code() {
        let state = test_state();
        let app = crate::http::app(state.clone());
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid&state=a%20b%26c")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = res.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        let uid = loc.trim_start_matches("/interaction/").to_string();

        let s1 = state.clone();
        let s2 = state.clone();
        let u1 = uid.clone();
        let u2 = uid.clone();
        let (r1, r2) = tokio::join!(
            async move {
                crate::http::app(s1)
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/interaction/{u1}/login"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from("username=michael&password=correct-horse-lab-only"))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            },
            async move {
                crate::http::app(s2)
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/interaction/{u2}/login"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from("username=michael&password=correct-horse-lab-only"))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }
        );
        let ok = [r1.status(), r2.status()]
            .into_iter()
            .filter(|s| *s == StatusCode::SEE_OTHER)
            .count();
        let bad = [r1.status(), r2.status()]
            .into_iter()
            .filter(|s| *s == StatusCode::BAD_REQUEST)
            .count();
        assert_eq!(ok, 1, "exactly one login should mint a code");
        assert_eq!(bad, 1, "the other must see consumed interaction");

        let winner = if r1.status() == StatusCode::SEE_OTHER { &r1 } else { &r2 };
        let callback = winner.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(callback.contains("state=a%20b%26c"), "state must be URL-encoded: {callback}");
    }
}
