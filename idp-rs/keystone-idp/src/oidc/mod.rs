//! OIDC authorization-code core (discovery / auth / token / userinfo / jwks)
//! plus the interaction login UI.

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
    use axum::http::{header, Request, StatusCode};
    use axum::response::Response;
    use base64::Engine;
    use http_body_util::BodyExt;
    use josekit::jwk::Jwk;
    use josekit::jws::RS256;
    use josekit::jwt;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tower::ServiceExt;

    const PASSWORD: &str = "correct-horse-lab-only";
    const AUTH: &str = "/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile%20email&state=walkthrough";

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
        let users = load_users(&users_path, PASSWORD).unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://127.0.0.1:3000".into(),
            dev: true,
            trust_proxy: false,
        };
        let client = ClientConfig {
            client_id: "keystone-demo".into(),
            client_secret: "ci-test-client-secret".into(),
            redirect_uri: "http://localhost:8080/callback".into(),
            post_logout_uri: "http://localhost:8080/".into(),
        };
        Arc::new(OidcRuntime::new(config, keys, users, client).unwrap())
    }

    /// A browser: one cookie jar, ignoring Path (every test cookie is for this IdP).
    struct Browser {
        state: AppState,
        jar: BTreeMap<String, String>,
    }

    impl Browser {
        fn new(state: &AppState) -> Self {
            Self { state: state.clone(), jar: BTreeMap::new() }
        }

        async fn send(&mut self, req: axum::http::request::Builder, body: Body) -> Response {
            let cookie = self
                .jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let req = if cookie.is_empty() { req } else { req.header(header::COOKIE, cookie) };
            let res = crate::http::app(self.state.clone())
                .oneshot(req.body(body).unwrap())
                .await
                .unwrap();
            for v in res.headers().get_all(header::SET_COOKIE) {
                let pair = v.to_str().unwrap().split(';').next().unwrap();
                let (k, v) = pair.split_once('=').unwrap();
                self.jar.insert(k.to_string(), v.to_string());
            }
            res
        }

        async fn get(&mut self, uri: &str) -> Response {
            self.send(Request::builder().uri(uri), Body::empty()).await
        }

        async fn post_form(&mut self, uri: &str, form: &str) -> Response {
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            self.send(req, Body::from(form.to_string())).await
        }

        /// `/auth` → interaction uid (binding cookie now in the jar).
        async fn start(&mut self, auth: &str) -> String {
            let res = self.get(auth).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            location(&res).trim_start_matches("/interaction/").to_string()
        }

        /// GET the login page → its CSRF token (cookie now in the jar).
        async fn login_page(&mut self, uid: &str) -> String {
            let res = self.get(&format!("/interaction/{uid}")).await;
            assert_eq!(res.status(), StatusCode::OK);
            csrf_from(&body_text(res).await)
        }

        async fn submit(&mut self, uid: &str, csrf: &str, user: &str, pass: &str) -> Response {
            self.post_form(
                &format!("/interaction/{uid}/login"),
                &format!("csrf_token={csrf}&username={user}&password={pass}"),
            )
            .await
        }
    }

    fn location(res: &Response) -> String {
        res.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string()
    }

    async fn body_text(res: Response) -> String {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn body_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn csrf_from(html: &str) -> String {
        let marker = r#"name="csrf_token" value=""#;
        let start = html.find(marker).expect("csrf field") + marker.len();
        html[start..].split('"').next().unwrap().to_string()
    }

    fn set_cookies(res: &Response) -> Vec<String> {
        res.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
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

        // Auth → interaction → login page → sign in
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let callback = location(&res);
        assert!(callback.starts_with("http://localhost:8080/callback?code="));
        assert!(callback.ends_with("&state=walkthrough"));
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
        let mut browser = Browser::new(&state);
        let uid = browser
            .start("/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid&state=a%20b%26c")
            .await;
        let csrf = browser.login_page(&uid).await;

        // Two tabs of the same browser racing the same form.
        let mut tab1 = Browser { state: state.clone(), jar: browser.jar.clone() };
        let mut tab2 = Browser { state: state.clone(), jar: browser.jar.clone() };
        let (r1, r2) = tokio::join!(
            tab1.submit(&uid, &csrf, "michael", PASSWORD),
            tab2.submit(&uid, &csrf, "michael", PASSWORD),
        );
        let statuses = [r1.status(), r2.status()];
        let ok = statuses.iter().filter(|s| **s == StatusCode::SEE_OTHER).count();
        let bad = statuses.iter().filter(|s| **s == StatusCode::BAD_REQUEST).count();
        assert_eq!(ok, 1, "exactly one login should mint a code");
        assert_eq!(bad, 1, "the other must see consumed interaction");

        let winner = if r1.status() == StatusCode::SEE_OTHER { &r1 } else { &r2 };
        let callback = location(winner);
        assert!(callback.contains("state=a%20b%26c"), "state must be URL-encoded: {callback}");
    }

    #[tokio::test]
    async fn login_page_headers_and_cookies() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let res = browser.get(AUTH).await;
        let uid = location(&res).trim_start_matches("/interaction/").to_string();
        let binding = set_cookies(&res);
        assert_eq!(binding.len(), 1);
        assert!(binding[0].starts_with("ks_interaction="));
        assert!(binding[0].contains(&format!("Path=/interaction/{uid}")));
        assert!(binding[0].contains("HttpOnly") && binding[0].contains("SameSite=Lax"));
        assert!(!binding[0].contains("Secure"), "plain-HTTP issuer must not set Secure");

        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::OK);
        let h = res.headers();
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(h[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/html"));
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        let csrf_cookie = set_cookies(&res).pop().unwrap();
        assert!(csrf_cookie.starts_with("ks_csrf="));
        assert!(csrf_cookie.contains("SameSite=Strict") && csrf_cookie.contains("Path=/interaction"));

        let html = body_text(res).await;
        assert!(html.contains("<title>Sign in to Keystone</title>"));
        assert!(html.contains(&format!(r#"action="/interaction/{uid}/login""#)));
        assert!(!html.contains(PASSWORD), "no password pre-fill");
    }

    #[tokio::test]
    async fn invalid_credentials_rerender_with_one_message() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;

        let res = browser.submit(&uid, &csrf, "michael", "wrong-password").await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        let html = body_text(res).await;
        assert!(html.contains("Invalid username or password"));
        let csrf2 = csrf_from(&html);
        assert_ne!(csrf, csrf2, "each render rotates the CSRF token");

        // Unknown user: same status, same message — no account enumeration.
        let res = browser.submit(&uid, &csrf2, "nobody", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let html = body_text(res).await;
        assert!(html.contains("Invalid username or password"));

        // The interaction survives failures; a correct retry continues the flow.
        let res = browser.submit(&uid, &csrf_from(&html), "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(location(&res).contains("code="));
    }

    #[tokio::test]
    async fn missing_or_wrong_csrf_is_refused() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;

        let res = browser.submit(&uid, "forged", "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let html = body_text(res).await;
        assert!(html.contains("This form expired"));

        // Cookie gone (e.g. a cross-site POST): the form token alone is not enough.
        browser.jar.remove("ks_csrf");
        let res = browser.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Fresh page → works.
        let res = browser.submit(&uid, &csrf_from(&body_text(res).await), "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn interaction_is_bound_to_the_starting_browser() {
        let state = test_state();
        let mut victim = Browser::new(&state);
        let uid = victim.start(AUTH).await;

        // Another browser that learned the uid gets neither the page nor a code.
        let mut other = Browser::new(&state);
        let res = other.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(set_cookies(&res).is_empty());
        other.jar.insert("ks_csrf".into(), "x".into());
        let res = other.submit(&uid, "x", "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // The real browser is unaffected.
        let csrf = victim.login_page(&uid).await;
        let res = victim.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn unknown_or_used_interaction_shows_error_page() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let res = browser.get("/interaction/not-a-real-uid").await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(body_text(res).await.contains("Something went wrong"));

        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "a finished interaction is gone");
    }

    #[tokio::test]
    async fn throttle_locks_out_after_five_failures() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let mut csrf = browser.login_page(&uid).await;
        for _ in 0..5 {
            let res = browser.submit(&uid, &csrf, "michael", "wrong-password").await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        // Locked: even the right password is refused, with Retry-After.
        let res = browser.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = res.headers()[header::RETRY_AFTER].to_str().unwrap().parse().unwrap();
        assert!((899..=900).contains(&retry_after));
        assert!(body_text(res).await.contains("Try again in 15 minute(s)"));
    }

    #[tokio::test]
    async fn concurrent_guesses_across_interactions_respect_the_limit() {
        let state = test_state();
        // Twelve separate sign-in attempts, all submitted at once with a wrong
        // password: no more than five may reach the password check.
        let mut forms = Vec::new();
        for _ in 0..12 {
            let mut b = Browser::new(&state);
            let uid = b.start(AUTH).await;
            let csrf = b.login_page(&uid).await;
            forms.push((b, uid, csrf));
        }
        let results = futures_join_all(forms.into_iter().map(|(mut b, uid, csrf)| async move {
            b.submit(&uid, &csrf, "michael", "wrong-password").await.status()
        }))
        .await;
        let checked = results.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count();
        let refused = results.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count();
        assert!(checked <= 5, "{checked} password checks ran: {results:?}");
        assert_eq!(checked + refused, 12);
        // And the account is locked afterwards, right password or not.
        let mut b = Browser::new(&state);
        let uid = b.start(AUTH).await;
        let csrf = b.login_page(&uid).await;
        let res = b.submit(&uid, &csrf, "michael", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// Minimal join_all so the tests need no extra crate.
    async fn futures_join_all<F>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(h.await.unwrap());
        }
        out
    }
}
