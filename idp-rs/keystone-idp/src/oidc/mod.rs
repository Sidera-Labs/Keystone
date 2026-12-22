//! OIDC authorization-code core (discovery / auth / token / userinfo / jwks)
//! plus the interaction login UI, IdP session, RP-initiated logout and revocation.

mod auth_bounds;
mod discovery;
mod interaction;
mod logout;
mod mfa_routes;
mod pkce;
mod routes;
mod session;
mod setup;
mod state;
pub(crate) mod store;
mod token;

pub use routes::oidc_router;
pub use state::{AppState, ClientConfig, OidcRuntime};
pub use store::StateDb;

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
    const AUTH: &str = "/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile%20email&state=walkthrough&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn test_state() -> AppState {
        let dir = tempfile::tempdir().unwrap();
        // leak dir for test lifetime
        let dir = Box::leak(Box::new(dir));
        state_in(dir.path(), StateDb::in_memory().unwrap())
    }

    /// Runtime over `dir` (keys + users.json there); `store` decides persistence.
    fn state_in(dir: &std::path::Path, store: StateDb) -> AppState {
        state_in_with(dir, store, Default::default())
    }

    fn state_in_with(
        dir: &std::path::Path,
        store: StateDb,
        trusted_proxies: crate::proxy::TrustedProxies,
    ) -> AppState {
        let users_path = dir.join("users.json");
        std::fs::write(
            &users_path,
            r#"[{"id":"usr_alice","username":"alice","email":"alice@example.test","name":"Alice Example","email_verified":true}]"#,
        )
        .unwrap();
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("COOKIE_KEYS");
            load_key_material(dir).unwrap()
        };
        let users = load_users(&users_path, PASSWORD).unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://127.0.0.1:3000".into(),
            dev: true,
            trusted_proxies,
            setup_trust_gateway: false,
            hsts_max_age: None,
            auth_rate_limit: 30,
            auth_rate_window_secs: 60,
            interaction_ttl_secs: 600,
            pending_interactions_max: 10_000,
            session_idle_secs: 8 * 60 * 60,
            key_overlap_secs: crate::keys::DEFAULT_OVERLAP_SECS,
        };
        let client = ClientConfig {
            client_id: "keystone-demo".into(),
            client_secret: "ci-test-client-secret".into(),
            redirect_uri: "http://localhost:8080/callback".into(),
            post_logout_uri: "http://localhost:8080/".into(),
        };
        Arc::new(OidcRuntime::new(config, keys, users, client, store).unwrap())
    }

    /// A browser: one cookie jar, ignoring Path (every test cookie is for this IdP).
    struct Browser {
        state: AppState,
        jar: BTreeMap<String, String>,
        /// Client address the IdP sees (loopback unless a test says otherwise).
        peer: std::net::SocketAddr,
    }

    impl Browser {
        fn new(state: &AppState) -> Self {
            Self {
                state: state.clone(),
                jar: BTreeMap::new(),
                peer: "127.0.0.1:50000".parse().unwrap(),
            }
        }

        async fn send(&mut self, req: axum::http::request::Builder, body: Body) -> Response {
            let cookie = self
                .jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            let req = if cookie.is_empty() {
                req
            } else {
                req.header(header::COOKIE, cookie)
            };
            let req = req.extension(axum::extract::ConnectInfo(self.peer));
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
            location(&res)
                .trim_start_matches("/interaction/")
                .to_string()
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
        res.headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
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
        assert_eq!(
            disco["authorization_endpoint"],
            "http://127.0.0.1:3000/auth"
        );
        assert_eq!(disco["token_endpoint"], "http://127.0.0.1:3000/token");
        assert_eq!(disco["userinfo_endpoint"], "http://127.0.0.1:3000/me");

        // Auth → interaction → login page → sign in
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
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
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Token
        let basic =
            base64::engine::general_purpose::STANDARD.encode("keystone-demo:ci-test-client-secret");
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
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
        assert_eq!(me["sub"], "usr_alice");
        assert_eq!(me["preferred_username"], "alice");
        assert_eq!(me["email_verified"], true);

        // JWKS verify ID token
        let res = app
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let jwks = body_json(res).await;
        let jwk = Jwk::from_bytes(serde_json::to_vec(&jwks["keys"][0]).unwrap()).unwrap();
        assert!(
            jwk.parameter("d").is_none(),
            "public JWKS must not include d"
        );
        let verifier = RS256.verifier_from_jwk(&jwk).unwrap();
        let (payload, _) = jwt::decode_with_verifier(&id_token, &verifier).unwrap();
        assert_eq!(payload.subject(), Some("usr_alice"));
        assert_eq!(payload.issuer(), Some("http://127.0.0.1:3000"));
    }

    #[tokio::test]
    async fn concurrent_login_mints_only_one_code() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser
            .start("/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid&state=a%20b%26c&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
            .await;
        let csrf = browser.login_page(&uid).await;

        // Two tabs of the same browser racing the same form.
        let mut tab1 = Browser {
            state: state.clone(),
            jar: browser.jar.clone(),
            peer: browser.peer,
        };
        let mut tab2 = Browser {
            state: state.clone(),
            jar: browser.jar.clone(),
            peer: browser.peer,
        };
        let (r1, r2) = tokio::join!(
            tab1.submit(&uid, &csrf, "alice", PASSWORD),
            tab2.submit(&uid, &csrf, "alice", PASSWORD),
        );
        let statuses = [r1.status(), r2.status()];
        let ok = statuses
            .iter()
            .filter(|s| **s == StatusCode::SEE_OTHER)
            .count();
        let bad = statuses
            .iter()
            .filter(|s| **s == StatusCode::BAD_REQUEST)
            .count();
        assert_eq!(ok, 1, "exactly one login should mint a code");
        assert_eq!(bad, 1, "the other must see consumed interaction");

        let winner = if r1.status() == StatusCode::SEE_OTHER {
            &r1
        } else {
            &r2
        };
        let callback = location(winner);
        assert!(
            callback.contains("state=a%20b%26c"),
            "state must be URL-encoded: {callback}"
        );
    }

    #[tokio::test]
    async fn login_page_headers_and_cookies() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let res = browser.get(AUTH).await;
        let uid = location(&res)
            .trim_start_matches("/interaction/")
            .to_string();
        let binding = set_cookies(&res);
        assert_eq!(binding.len(), 1);
        assert!(binding[0].starts_with("ks_interaction="));
        assert!(binding[0].contains(&format!("Path=/interaction/{uid}")));
        assert!(binding[0].contains("HttpOnly") && binding[0].contains("SameSite=Lax"));
        assert!(
            !binding[0].contains("Secure"),
            "plain-HTTP issuer must not set Secure"
        );

        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::OK);
        let h = res.headers();
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        let csrf_cookie = set_cookies(&res).pop().unwrap();
        assert!(csrf_cookie.starts_with("ks_csrf="));
        assert!(
            csrf_cookie.contains("SameSite=Strict") && csrf_cookie.contains("Path=/interaction")
        );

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

        let res = browser.submit(&uid, &csrf, "alice", "wrong-password").await;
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
        let res = browser
            .submit(&uid, &csrf_from(&html), "alice", PASSWORD)
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(location(&res).contains("code="));
    }

    #[tokio::test]
    async fn missing_or_wrong_csrf_is_refused() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;

        let res = browser.submit(&uid, "forged", "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let html = body_text(res).await;
        assert!(html.contains("This form expired"));

        // Cookie gone (e.g. a cross-site POST): the form token alone is not enough.
        browser.jar.remove("ks_csrf");
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        // Fresh page → works.
        let res = browser
            .submit(&uid, &csrf_from(&body_text(res).await), "alice", PASSWORD)
            .await;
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
        let res = other.submit(&uid, "x", "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // The real browser is unaffected.
        let csrf = victim.login_page(&uid).await;
        let res = victim.submit(&uid, &csrf, "alice", PASSWORD).await;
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
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "a finished interaction is gone"
        );
    }

    #[tokio::test]
    async fn throttle_locks_out_after_five_failures() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let mut csrf = browser.login_page(&uid).await;
        for _ in 0..5 {
            let res = browser.submit(&uid, &csrf, "alice", "wrong-password").await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        // Locked: even the right password is refused, with Retry-After.
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = res.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((899..=900).contains(&retry_after));
        assert!(body_text(res).await.contains("Try again in 15 minute(s)"));
    }

    impl Browser {
        async fn submit_via(
            &mut self,
            uid: &str,
            csrf: &str,
            user: &str,
            pass: &str,
            xff: &str,
        ) -> Response {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/interaction/{uid}/login"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-forwarded-for", xff);
            let form = format!("csrf_token={csrf}&username={user}&password={pass}");
            self.send(req, Body::from(form)).await
        }
    }

    /// One wrong password per fresh username from `peer` with `xff(i)`, so
    /// only the per-IP key can lock; then a sixth username. Returns its status.
    async fn sixth_attempt_after_five_ip_failures(
        state: &AppState,
        peer: &str,
        xff: impl Fn(usize) -> String,
    ) -> StatusCode {
        let mut b = Browser::new(state);
        b.peer = peer.parse().unwrap();
        let uid = b.start(AUTH).await;
        let mut csrf = b.login_page(&uid).await;
        for i in 0..5 {
            let res = b
                .submit_via(&uid, &csrf, &format!("nobody{i}"), "wrong", &xff(i))
                .await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
            csrf = csrf_from(&body_text(res).await);
        }
        b.submit_via(&uid, &csrf, "nobody-else", "wrong", &xff(5))
            .await
            .status()
    }

    fn proxied_state() -> AppState {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        state_in_with(
            dir.path(),
            StateDb::in_memory().unwrap(),
            crate::proxy::TrustedProxies::parse("172.30.84.2").unwrap(),
        )
    }

    #[tokio::test]
    async fn spoofed_leftmost_xff_is_throttled_on_the_real_client() {
        // Through the allowlisted proxy, rotating the client-written leftmost
        // hop does not dodge the lockout: the key is the hop Caddy appended.
        let state = proxied_state();
        let status = sixth_attempt_after_five_ip_failures(&state, "172.30.84.2:4000", |i| {
            format!("10.9.9.{i}, 198.51.100.7")
        })
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        // A different real client behind the same proxy is not locked out,
        // so the key was the client, not the proxy.
        let mut other = Browser::new(&state);
        other.peer = "172.30.84.2:4001".parse().unwrap();
        let uid = other.start(AUTH).await;
        let csrf = other.login_page(&uid).await;
        let res = other
            .submit_via(&uid, &csrf, "fresh", "wrong", "198.51.100.8")
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn seven_distinct_ips_do_not_hard_lock_owner_from_eighth_ip() {
        let state = proxied_state();
        // 7 distinct client IPs fail against alice; after 5, per-account backoff is 1s
        // (not a 15-min hard lock). Wait the short backoff as needed so all 7 IPs hit
        // the login endpoint, then verify the 8th IP signs in with the right password.
        for i in 1..=7 {
            let mut b = Browser::new(&state);
            b.peer = "172.30.84.2:4000".parse().unwrap();
            let uid = b.start(AUTH).await;
            let csrf = b.login_page(&uid).await;
            let ip = format!("198.51.100.{i}");
            let res = b.submit_via(&uid, &csrf, "alice", "wrong", &ip).await;
            assert!(
                res.status() == StatusCode::UNAUTHORIZED
                    || res.status() == StatusCode::TOO_MANY_REQUESTS,
                "ip {ip} got {}",
                res.status()
            );
            if res.status() == StatusCode::TOO_MANY_REQUESTS {
                let ra: u64 = res
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(999);
                assert!(ra <= 4, "expected short backoff, got Retry-After: {ra}");
            }
        }
        // Wait out the 1s backoff (at most 1s because IPs 6 & 7 fired within the 1s cooldown).
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let mut owner = Browser::new(&state);
        owner.peer = "172.30.84.2:4001".parse().unwrap();
        let uid = owner.start(AUTH).await;
        let csrf = owner.login_page(&uid).await;
        let res = owner
            .submit_via(&uid, &csrf, "alice", PASSWORD, "198.51.100.8")
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_rotate_xff_to_dodge_the_lockout() {
        for state in [proxied_state(), test_state()] {
            let status = sixth_attempt_after_five_ip_failures(&state, "203.0.113.9:4000", |i| {
                format!("198.51.100.{i}")
            })
            .await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        }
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
            b.submit(&uid, &csrf, "alice", "wrong-password")
                .await
                .status()
        }))
        .await;
        let checked = results
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count();
        let refused = results
            .iter()
            .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
            .count();
        assert!(checked <= 5, "{checked} password checks ran: {results:?}");
        assert_eq!(checked + refused, 12);
        // And the account is locked afterwards, right password or not.
        let mut b = Browser::new(&state);
        let uid = b.start(AUTH).await;
        let csrf = b.login_page(&uid).await;
        let res = b.submit(&uid, &csrf, "alice", PASSWORD).await;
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

    // ---- #23: IdP session, RP-initiated logout, revocation ----

    const LOGOUT: &str = "/session/end?client_id=keystone-demo&post_logout_redirect_uri=http://localhost:8080/&state=bye";

    fn basic(secret: &str) -> String {
        let raw = format!("keystone-demo:{secret}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    fn code_from(callback: &str) -> String {
        callback
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string()
    }

    impl Browser {
        /// Full sign-in through the login form → callback URL.
        async fn sign_in(&mut self) -> String {
            let uid = self.start(AUTH).await;
            let csrf = self.login_page(&uid).await;
            let res = self.submit(&uid, &csrf, "alice", PASSWORD).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            location(&res)
        }

        /// Token response JSON for a code.
        async fn exchange(&mut self, code: &str) -> Value {
            let req = Request::builder()
                .method("POST")
                .uri("/token")
                .header(header::AUTHORIZATION, basic("ci-test-client-secret"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            let body = format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
            );
            let res = self.send(req, Body::from(body)).await;
            assert_eq!(res.status(), StatusCode::OK);
            body_json(res).await
        }

        async fn access_token_for_new_sign_in(&mut self) -> String {
            let callback = self.sign_in().await;
            self.exchange(&code_from(&callback)).await["access_token"]
                .as_str()
                .unwrap()
                .to_string()
        }

        async fn userinfo_status(&mut self, access: &str) -> StatusCode {
            let req = Request::builder()
                .uri("/me")
                .header(header::AUTHORIZATION, format!("Bearer {access}"));
            self.send(req, Body::empty()).await.status()
        }

        /// GET the logout page → its xsrf secret.
        async fn logout_page(&mut self, uri: &str) -> String {
            let res = self.get(uri).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
            let html = body_text(res).await;
            let marker = r#"name="xsrf" value=""#;
            let start = html.find(marker).expect("xsrf field") + marker.len();
            html[start..].split('"').next().unwrap().to_string()
        }

        async fn revoke(&mut self, auth: Option<&str>, form: &str) -> StatusCode {
            let mut req = Request::builder()
                .method("POST")
                .uri("/token/revocation")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            self.send(req, Body::from(form.to_string())).await.status()
        }
    }

    #[tokio::test]
    async fn signed_in_browser_gets_sso_and_prompt_is_honored() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        browser.sign_in().await;
        assert!(!browser.jar["ks_session"].is_empty());

        // Second authorization: straight back to the client with a code.
        let res = browser.get(AUTH).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let callback = location(&res);
        assert!(callback.starts_with("http://localhost:8080/callback?code="));
        let tokens = browser.exchange(&code_from(&callback)).await;
        assert!(tokens["access_token"].is_string());

        // prompt=login forces the login page despite the session.
        let res = browser.get(&format!("{AUTH}&prompt=login")).await;
        assert!(location(&res).starts_with("/interaction/"));

        // prompt=none: code with a session, login_required without one.
        let res = browser.get(&format!("{AUTH}&prompt=none")).await;
        assert!(location(&res).contains("code="));
        let mut stranger = Browser::new(&state);
        let res = stranger.get(&format!("{AUTH}&prompt=none")).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            location(&res),
            "http://localhost:8080/callback?error=login_required&error_description=End-User%20authentication%20is%20required&state=walkthrough"
        );
        let res = stranger.get(&format!("{AUTH}&prompt=none%20login")).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn each_sign_in_gets_a_new_session_id() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        browser.sign_in().await;
        let first = browser.jar["ks_session"].clone();
        let uid = browser.start(&format!("{AUTH}&prompt=login")).await;
        let csrf = browser.login_page(&uid).await;
        browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_ne!(browser.jar["ks_session"], first);
        assert!(
            state.get_session(&first).is_none(),
            "old session is dropped"
        );
    }

    #[tokio::test]
    async fn logout_confirmed_clears_session_and_revokes_tokens() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let access = browser.access_token_for_new_sign_in().await;
        assert_eq!(browser.userinfo_status(&access).await, StatusCode::OK);

        let xsrf = browser.logout_page(LOGOUT).await;
        let res = browser
            .post_form("/session/end/confirm", &format!("xsrf={xsrf}&logout=yes"))
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), "http://localhost:8080/?state=bye");
        let cleared = set_cookies(&res).pop().unwrap();
        assert!(cleared.starts_with("ks_session=;") && cleared.contains("Max-Age=0"));

        assert_eq!(
            browser.userinfo_status(&access).await,
            StatusCode::UNAUTHORIZED
        );
        let res = browser.get(AUTH).await;
        assert!(
            location(&res).starts_with("/interaction/"),
            "must sign in again"
        );

        // The confirm form is single-use.
        let res = browser
            .post_form("/session/end/confirm", &format!("xsrf={xsrf}&logout=yes"))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn logout_declined_keeps_idp_session_but_ends_client_sign_in() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let access = browser.access_token_for_new_sign_in().await;
        let before = browser.jar["ks_session"].clone();

        let xsrf = browser.logout_page(LOGOUT).await;
        let res = browser
            .post_form("/session/end/confirm", &format!("xsrf={xsrf}"))
            .await;
        assert_eq!(location(&res), "http://localhost:8080/?state=bye");
        assert_ne!(browser.jar["ks_session"], before, "session id rotates");
        assert_eq!(
            browser.userinfo_status(&access).await,
            StatusCode::UNAUTHORIZED
        );
        let res = browser.get(AUTH).await;
        assert!(
            location(&res).contains("code="),
            "still signed in at the IdP"
        );
    }

    #[tokio::test]
    async fn logout_confirm_rejects_forgery() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        browser.sign_in().await;
        browser.logout_page(LOGOUT).await;
        let res = browser
            .post_form("/session/end/confirm", "xsrf=guess&logout=yes")
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let res = browser.get(AUTH).await;
        assert!(
            location(&res).contains("code="),
            "forged confirm must not sign out"
        );

        // No session at all (e.g. a cross-site POST without cookies).
        let mut other = Browser::new(&state);
        let res = other
            .post_form("/session/end/confirm", "xsrf=x&logout=yes")
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn end_session_validates_client_and_redirect() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let res = browser
            .get("/session/end?client_id=keystone-demo&post_logout_redirect_uri=http://evil.example/")
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(res).await["error_description"],
            "post_logout_redirect_uri not registered"
        );
        let res = browser.get("/session/end?client_id=nope").await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(res).await["error"], "invalid_client");
        let res = browser.get("/session/end?id_token_hint=abc").await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(res).await["error_description"],
            "could not decode id_token_hint"
        );

        // No session: nothing to confirm, straight to the client.
        let res = browser.get(LOGOUT).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), "http://localhost:8080/?state=bye");
        // Without an identified client a redirect is ignored.
        let res = browser
            .get("/session/end?post_logout_redirect_uri=http://localhost:8080/")
            .await;
        assert_eq!(location(&res), "/session/end/success");

        let res = browser
            .get("/session/end/success?client_id=keystone-demo")
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(body_text(res)
            .await
            .contains("Your sign-out with Keystone Demo App was successful."));
        let res = browser.get("/session/end/success?client_id=nope").await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn end_session_accepts_our_id_token_hint() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let callback = browser.sign_in().await;
        let id_token = browser.exchange(&code_from(&callback)).await["id_token"]
            .as_str()
            .unwrap()
            .to_string();
        browser
            .logout_page(&format!(
                "/session/end?id_token_hint={id_token}&post_logout_redirect_uri=http://localhost:8080/"
            ))
            .await;
        let res = browser
            .get(&format!(
                "/session/end?id_token_hint={id_token}&client_id=other"
            ))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // A token whose signature is not ours is refused.
        let mut parts: Vec<&str> = id_token.split('.').collect();
        parts[2] = "AAAA";
        let forged = parts.join(".");
        let res = browser
            .get(&format!("/session/end?id_token_hint={forged}"))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(res).await["error_description"],
            "could not validate id_token_hint"
        );
    }

    #[tokio::test]
    async fn revocation_follows_rfc7009() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let access = browser.access_token_for_new_sign_in().await;
        let good = basic("ci-test-client-secret");

        assert_eq!(
            browser.revoke(None, "token=x").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser
                .revoke(Some(&basic("wrong")), &format!("token={access}"))
                .await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            browser
                .revoke(Some(&good), "token_type_hint=access_token")
                .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser.revoke(Some(&good), "token=unknown").await,
            StatusCode::OK
        );

        assert_eq!(browser.userinfo_status(&access).await, StatusCode::OK);
        let form = format!("token={access}&token_type_hint=refresh_token");
        assert_eq!(browser.revoke(Some(&good), &form).await, StatusCode::OK);
        assert_eq!(
            browser.userinfo_status(&access).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn discovery_advertises_logout_and_revocation() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let disco = body_json(browser.get("/.well-known/openid-configuration").await).await;
        assert_eq!(
            disco["end_session_endpoint"],
            "http://127.0.0.1:3000/session/end"
        );
        assert_eq!(
            disco["revocation_endpoint"],
            "http://127.0.0.1:3000/token/revocation"
        );
    }

    // Codex review on #39: grants must follow the session they belong to.

    #[tokio::test]
    async fn reauthenticating_keeps_tokens_and_logout_still_revokes_them() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let access = browser.access_token_for_new_sign_in().await;

        // Same account signs in again with prompt=login: a new session...
        let before = browser.jar["ks_session"].clone();
        let uid = browser.start(&format!("{AUTH}&prompt=login")).await;
        let csrf = browser.login_page(&uid).await;
        browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_ne!(browser.jar["ks_session"], before);
        // ...the earlier token still works...
        assert_eq!(browser.userinfo_status(&access).await, StatusCode::OK);
        // ...and logging out now revokes it too.
        let xsrf = browser.logout_page(LOGOUT).await;
        browser
            .post_form("/session/end/confirm", &format!("xsrf={xsrf}&logout=yes"))
            .await;
        assert_eq!(
            browser.userinfo_status(&access).await,
            StatusCode::UNAUTHORIZED,
            "token from the replaced session must not survive logout"
        );
    }

    fn token_for(session_id: &str, client_id: &str, token: &str) -> state::AccessTokenRecord {
        state::AccessTokenRecord {
            token: token.into(),
            account_id: "usr_alice".into(),
            client_id: client_id.into(),
            scope: "openid".into(),
            session_id: session_id.into(),
            expires_at: state::expires_in(600),
        }
    }

    #[test]
    fn signing_in_as_someone_else_revokes_the_previous_accounts_tokens() {
        let state = test_state();
        let old = state.create_session("usr_alice").unwrap();
        assert!(state
            .issue_access_token(token_for(&old.id, "keystone-demo", "t-old"))
            .unwrap());
        let new = state
            .replace_session(Some(&old), "usr_someone_else")
            .unwrap();
        assert!(state.get_access_token("t-old").is_none());
        assert!(state.get_session(&old.id).is_none());
        assert_ne!(new.id, old.id);
    }

    #[test]
    fn declined_logout_keeps_other_clients_tokens_on_the_rotated_session() {
        let state = test_state();
        let s = state.create_session("usr_alice").unwrap();
        assert!(state
            .issue_access_token(token_for(&s.id, "other-app", "t-other"))
            .unwrap());
        let rotated = state.rotate_session_id(&s.id).unwrap().unwrap();
        let moved = state.get_access_token("t-other").unwrap();
        assert_eq!(moved.session_id, rotated.id, "follows the session");
        // So a later full logout of the rotated session revokes it.
        state.revoke_session_grants(&rotated.id, None).unwrap();
        assert!(state.get_access_token("t-other").is_none());
    }

    #[test]
    fn no_access_token_for_a_session_that_ended_mid_exchange() {
        let state = test_state();
        let s = state.create_session("usr_alice").unwrap();
        // Logout lands after /token consumed the code but before it stored
        // the access token.
        state.revoke_session_grants(&s.id, None).unwrap();
        state.destroy_session(&s.id).unwrap();
        assert!(!state
            .issue_access_token(token_for(&s.id, "keystone-demo", "late"))
            .unwrap());
        assert!(state.get_access_token("late").is_none());
    }

    // ---- #40: state survives a restart ----

    #[tokio::test]
    async fn session_and_tokens_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("keystone.db");

        let before = state_in(dir.path(), StateDb::open(&db_path).unwrap());
        let mut browser = Browser::new(&before);
        let access = browser.access_token_for_new_sign_in().await;
        let uid = browser.start(&format!("{AUTH}&prompt=login")).await;
        drop(before);

        // "Restart": a new runtime over the same data dir, same cookie jar.
        let after = state_in(dir.path(), StateDb::open(&db_path).unwrap());
        browser.state = after.clone();
        assert_eq!(browser.userinfo_status(&access).await, StatusCode::OK);
        let res = browser.get(AUTH).await;
        assert!(
            location(&res).contains("code="),
            "still signed in after restart"
        );
        // An interaction started before the restart can still be finished.
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }

    /// A runtime with the given issuer, dev flag, allowlist and HSTS setting.
    fn state_for_hsts(
        issuer: &str,
        dev: bool,
        proxies: &str,
        hsts_max_age: Option<u64>,
    ) -> AppState {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        let base = state_in_with(
            dir.path(),
            StateDb::in_memory().unwrap(),
            crate::proxy::TrustedProxies::parse(proxies).unwrap(),
        );
        let mut config = base.config.clone();
        config.issuer = issuer.into();
        config.dev = dev;
        config.hsts_max_age = hsts_max_age;
        // Rebuild with the adjusted config; keys/users are cheap here.
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("COOKIE_KEYS");
            load_key_material(dir.path()).unwrap()
        };
        let users = load_users(&dir.path().join("users.json"), PASSWORD).unwrap();
        Arc::new(
            OidcRuntime::new(
                config,
                keys,
                users,
                base.client.clone(),
                StateDb::in_memory().unwrap(),
            )
            .unwrap(),
        )
    }

    async fn get_from(
        state: &AppState,
        peer: &str,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut req = Request::builder().uri(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req
            .extension(axum::extract::ConnectInfo(
                peer.parse::<std::net::SocketAddr>().unwrap(),
            ))
            .body(Body::empty())
            .unwrap();
        crate::http::app(state.clone()).oneshot(req).await.unwrap()
    }

    fn hsts_of(res: &Response) -> Option<String> {
        res.headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .map(|v| v.to_str().unwrap().to_string())
    }

    #[tokio::test]
    async fn hsts_only_in_production_with_an_https_issuer() {
        let prod_https = state_for_hsts("https://idp.example.com", false, "", None);
        let res = get_from(&prod_https, "203.0.113.9:4000", "/healthz", &[]).await;
        assert_eq!(hsts_of(&res).as_deref(), Some("max-age=31536000"));
        let res = get_from(
            &prod_https,
            "203.0.113.9:4000",
            "/.well-known/openid-configuration",
            &[],
        )
        .await;
        assert_eq!(
            hsts_of(&res).as_deref(),
            Some("max-age=31536000"),
            "JSON too"
        );

        let prod_http = state_for_hsts("http://idp.example.com", false, "203.0.113.9", None);
        let res = get_from(
            &prod_http,
            "203.0.113.9:4000",
            "/healthz",
            &[("x-forwarded-proto", "https")],
        )
        .await;
        assert_eq!(hsts_of(&res), None, "a forwarded https never turns HSTS on");

        let dev_https = state_for_hsts("https://idp.example.com", true, "", None);
        let res = get_from(&dev_https, "203.0.113.9:4000", "/healthz", &[]).await;
        assert_eq!(hsts_of(&res), None, "off in dev");
    }

    #[tokio::test]
    async fn hsts_max_age_is_configurable_and_zero_disables_it() {
        let custom = state_for_hsts("https://idp.example.com", false, "", Some(600));
        let res = get_from(&custom, "203.0.113.9:4000", "/healthz", &[]).await;
        assert_eq!(hsts_of(&res).as_deref(), Some("max-age=600"));
        let off = state_for_hsts("https://idp.example.com", false, "", Some(0));
        let res = get_from(&off, "203.0.113.9:4000", "/healthz", &[]).await;
        assert_eq!(hsts_of(&res), None);
    }

    #[tokio::test]
    async fn forwarded_proto_and_host_never_change_discovery_or_cookies() {
        for proxies in ["", "203.0.113.9", "172.30.84.2"] {
            let state = state_for_hsts("https://idp.example.com", false, proxies, None);
            let res = get_from(
                &state,
                "203.0.113.9:4000",
                "/.well-known/openid-configuration",
                &[
                    ("x-forwarded-proto", "http"),
                    ("x-forwarded-host", "evil.example"),
                    ("x-forwarded-for", "127.0.0.1"),
                ],
            )
            .await;
            let doc = body_json(res).await;
            assert_eq!(doc["issuer"], "https://idp.example.com", "{proxies}");
            assert_eq!(doc["token_endpoint"], "https://idp.example.com/token");
            assert!(!doc.to_string().contains("evil.example"));
            // Login page: CSRF cookie Secure follows ISSUER, not XFP.
            let res = get_from(
                &state,
                "203.0.113.9:4000",
                "/setup",
                &[("x-forwarded-proto", "http")],
            )
            .await;
            for c in set_cookies(&res) {
                assert!(!c.to_ascii_lowercase().contains("secure=false"));
            }
        }
    }

    // #59: a login lockout survives a restart.
    #[tokio::test]
    async fn throttle_lockout_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("keystone.db");

        let before = state_in(dir.path(), StateDb::open(&db_path).unwrap());
        let mut browser = Browser::new(&before);
        let uid = browser.start(AUTH).await;
        let mut csrf = browser.login_page(&uid).await;
        for _ in 0..5 {
            let res = browser.submit(&uid, &csrf, "alice", "wrong-password").await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        drop(before);

        // "Restart": the right password is still refused until the lock ends.
        let after = state_in(dir.path(), StateDb::open(&db_path).unwrap());
        browser.state = after.clone();
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn throttle_store_failure_refuses_sign_in() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        // The throttle cannot save failures (full disk): a miss still gets
        // its 401, then the throttle fails closed instead of open.
        state.refuse_table_writes("login_throttle");
        let res = browser.submit(&uid, &csrf, "alice", "wrong-password").await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let csrf = csrf_from(&body_text(res).await);
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key(header::RETRY_AFTER));
        assert!(set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("ks_session=")));
    }

    // Tess on #78: a table full of live locks fails closed for new keys.
    #[tokio::test]
    async fn full_throttle_table_refuses_new_keys_with_429() {
        let state = test_state();
        state.fill_throttle_with_locks(10_000);
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = res.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((899..=900).contains(&retry_after));
        assert!(set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("ks_session=")));
    }

    // Codex review on #43: a write that fails must never look like success.

    #[tokio::test]
    async fn failed_writes_never_hand_out_unsaved_credentials() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;

        // Provider state only: a throttle write failure is covered below.
        state.refuse_table_writes("oidc_state");
        // Sign-in: no redirect carrying a code that was never stored, no cookie.
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.headers().get(header::LOCATION).is_none());
        assert!(set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("ks_session=")));
        // New authorizations fail loudly too.
        let res = browser.get(AUTH).await;
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn failed_writes_do_not_fake_a_token_or_a_logout() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let callback = browser.sign_in().await;
        let earlier = browser.exchange(&code_from(&callback)).await["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let second = location(&browser.get(AUTH).await);
        let xsrf = browser.logout_page(LOGOUT).await;

        state.refuse_writes();
        // Token exchange: 500, not a token that /me would reject.
        let req = Request::builder()
            .method("POST")
            .uri("/token")
            .header(header::AUTHORIZATION, basic("ci-test-client-secret"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        let body = format!(
            "grant_type=authorization_code&code={}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}",
            code_from(&second)
        );
        let res = browser.send(req, Body::from(body)).await;
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body_text(res).await.contains("access_token"));

        // Logout: not a redirect that claims success, and the token still works
        // (nothing changed) rather than silently half-revoked.
        let res = browser
            .post_form("/session/end/confirm", &format!("xsrf={xsrf}&logout=yes"))
            .await;
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(set_cookies(&res)
            .iter()
            .all(|c| !c.starts_with("ks_session=;")));
        assert_eq!(browser.userinfo_status(&earlier).await, StatusCode::OK);
        // Revocation: not 200.
        let status = browser
            .revoke(
                Some(&basic("ci-test-client-secret")),
                &format!("token={earlier}"),
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ---- H1: PKCE (S256) is mandatory ----

    // RFC 7636 Appendix B pair, and a second pair for "bound to the challenge".
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const OTHER_VERIFIER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const OTHER_CHALLENGE: &str = "QS3EbMnjyybyn3wUFcVWNJr2KQTF0VsKLYz9xc-iKzQ";
    const AUTH_BASE: &str = "/auth?client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code&scope=openid%20profile%20email&state=walkthrough";

    impl Browser {
        /// Redeem a code at /token with an optional code_verifier.
        async fn redeem(&mut self, code: &str, verifier: Option<&str>) -> (StatusCode, Value) {
            let req = Request::builder()
                .method("POST")
                .uri("/token")
                .header(header::AUTHORIZATION, basic("ci-test-client-secret"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            let mut body = format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback"
            );
            if let Some(v) = verifier {
                body.push_str(&format!("&code_verifier={v}"));
            }
            let res = self.send(req, Body::from(body)).await;
            let status = res.status();
            (status, body_json(res).await)
        }

        /// Sign in (or SSO) with the given /auth URL and return the callback URL.
        async fn code_for(&mut self, auth: &str) -> String {
            let res = self.get(auth).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            let to = location(&res);
            if let Some(uid) = to.strip_prefix("/interaction/") {
                let csrf = self.login_page(uid).await;
                return location(&self.submit(uid, &csrf, "alice", PASSWORD).await);
            }
            to
        }
    }

    fn assert_invalid_request_redirect(res: &Response) {
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let to = location(res);
        assert!(
            to.starts_with(
                "http://localhost:8080/callback?error=invalid_request&error_description="
            ),
            "{to}"
        );
        assert!(to.ends_with("&state=walkthrough"), "{to}");
        assert!(!to.contains("code="), "{to}");
    }

    #[tokio::test]
    async fn auth_rejects_a_missing_challenge_method_or_bad_challenge() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let c = CHALLENGE;
        let bad_challenges = [
            "".to_string(),
            c[..42].to_string(),
            format!("{c}A"),
            format!("{c}="),
            c.replace('-', "+"),
            c.replace('-', "!"),
        ];
        let mut urls = vec![
            // No challenge at all, with and without a method.
            AUTH_BASE.to_string(),
            format!("{AUTH_BASE}&code_challenge_method=S256"),
            // No method: never defaults to plain.
            format!("{AUTH_BASE}&code_challenge={c}"),
            // plain, other methods, wrong case, empty.
            format!("{AUTH_BASE}&code_challenge={c}&code_challenge_method=plain"),
            format!("{AUTH_BASE}&code_challenge={c}&code_challenge_method=S512"),
            format!("{AUTH_BASE}&code_challenge={c}&code_challenge_method=s256"),
            format!("{AUTH_BASE}&code_challenge={c}&code_challenge_method="),
        ];
        for bad in &bad_challenges {
            urls.push(format!(
                "{AUTH_BASE}&code_challenge={bad}&code_challenge_method=S256"
            ));
        }
        for url in &urls {
            let res = browser.get(url).await;
            assert_invalid_request_redirect(&res);
            assert!(set_cookies(&res).is_empty(), "no sign-in is started: {url}");
        }
        // The same checks apply once the browser is signed in (the SSO path
        // would otherwise mint a code at once), and with prompt=none.
        let first = browser.code_for(AUTH).await;
        assert!(first.contains("code="));
        for url in &urls {
            assert_invalid_request_redirect(&browser.get(url).await);
        }
        let res = browser.get(&format!("{AUTH_BASE}&prompt=none")).await;
        assert_invalid_request_redirect(&res);
    }

    #[tokio::test]
    async fn auth_with_a_bad_client_or_redirect_never_redirects() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        for url in [
            // Bad redirect_uri (and no challenge): error, never a redirect.
            "/auth?client_id=keystone-demo&redirect_uri=http://evil.example/cb&response_type=code&state=x",
            "/auth?client_id=keystone-demo&redirect_uri=http://evil.example/cb&response_type=code&state=x&code_challenge_method=plain",
            // Bad client (and no challenge).
            "/auth?client_id=nobody&redirect_uri=http://localhost:8080/callback&response_type=code&state=x",
        ] {
            let res = browser.get(url).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{url}");
            assert!(res.headers().get(header::LOCATION).is_none(), "{url}");
        }
    }

    #[tokio::test]
    async fn token_requires_the_matching_code_verifier() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        browser.sign_in().await;
        let bad: [(&str, Option<String>); 7] = [
            ("missing", None),
            ("empty", Some(String::new())),
            ("wrong", Some(OTHER_VERIFIER.to_string())),
            ("too short", Some(VERIFIER[..42].to_string())),
            ("too long", Some("a".repeat(129))),
            ("bad characters", Some(format!("{}!", &VERIFIER[..42]))),
            ("the challenge itself", Some(CHALLENGE.to_string())),
        ];
        for (what, verifier) in bad {
            // SSO: each request mints a fresh code for the same challenge.
            let code = code_from(&browser.code_for(AUTH).await);
            let (status, body) = browser.redeem(&code, verifier.as_deref()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
            assert_eq!(body["error"], "invalid_grant", "{what}");
            assert!(body.get("access_token").is_none(), "{what}");
        }
        // And the right one still works on a fresh code.
        let code = code_from(&browser.code_for(AUTH).await);
        let (status, body) = browser.redeem(&code, Some(VERIFIER)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["access_token"].is_string());
    }

    #[tokio::test]
    async fn a_failed_redemption_burns_the_code() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        browser.sign_in().await;
        for first in [Some(OTHER_VERIFIER), Some("short"), None] {
            let code = code_from(&browser.code_for(AUTH).await);
            let (status, body) = browser.redeem(&code, first).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{first:?}");
            assert_eq!(body["error"], "invalid_grant", "{first:?}");
            // The correct verifier no longer helps: the code is used up.
            let (status, body) = browser.redeem(&code, Some(VERIFIER)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{first:?}");
            assert_eq!(body["error"], "invalid_grant", "{first:?}");
            assert!(body.get("access_token").is_none());
        }
    }

    #[tokio::test]
    async fn the_code_is_bound_to_the_challenge_from_auth() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let url =
            format!("{AUTH_BASE}&code_challenge={OTHER_CHALLENGE}&code_challenge_method=S256");
        // Verifier for a different challenge: refused.
        let code = code_from(&browser.code_for(&url).await);
        let (status, body) = browser.redeem(&code, Some(VERIFIER)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        // Its own verifier: accepted.
        let code = code_from(&browser.code_for(&url).await);
        let (status, body) = browser.redeem(&code, Some(OTHER_VERIFIER)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["id_token"].is_string());
    }

    #[tokio::test]
    async fn discovery_advertises_s256_only() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let res = browser.get("/.well-known/openid-configuration").await;
        assert_eq!(
            body_json(res).await["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
    }

    // ---- #6/#7: first-run setup ----
    /// A runtime with no users.json at all.
    fn unconfigured_state() -> AppState {
        unconfigured_state_with(false, false)
    }

    fn unconfigured_state_with(trust_proxy: bool, setup_trust_gateway: bool) -> AppState {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("COOKIE_KEYS");
            load_key_material(dir.path()).unwrap()
        };
        let users = load_users(&dir.path().join("users.json"), "").unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://127.0.0.1:3000".into(),
            dev: true,
            // "Proxy on" trusts the remote test peer and loopback, the
            // strongest case for /setup to ignore forwarded headers.
            trusted_proxies: if trust_proxy {
                crate::proxy::TrustedProxies::parse("10.0.0.5, 127.0.0.1, ::1").unwrap()
            } else {
                Default::default()
            },
            setup_trust_gateway,
            hsts_max_age: None,
            auth_rate_limit: 30,
            auth_rate_window_secs: 60,
            interaction_ttl_secs: 600,
            pending_interactions_max: 10_000,
            session_idle_secs: 8 * 60 * 60,
            key_overlap_secs: crate::keys::DEFAULT_OVERLAP_SECS,
        };
        let client = ClientConfig {
            client_id: "keystone-demo".into(),
            client_secret: "ci-test-client-secret".into(),
            redirect_uri: "http://localhost:8080/callback".into(),
            post_logout_uri: "http://localhost:8080/".into(),
        };
        let store = StateDb::in_memory().unwrap();
        Arc::new(OidcRuntime::new(config, keys, users, client, store).unwrap())
    }

    const ADMIN_PW: &str = "first-admin-password";

    impl Browser {
        /// GET /setup → its CSRF token.
        async fn setup_page(&mut self, uri: &str) -> String {
            let res = self.get(uri).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
            csrf_from(&body_text(res).await)
        }

        async fn get_with_header(&mut self, uri: &str, name: &str, value: &str) -> Response {
            self.send(
                Request::builder().uri(uri).header(name, value),
                Body::empty(),
            )
            .await
        }

        async fn submit_setup(&mut self, fields: &str) -> Response {
            self.post_form("/setup", fields).await
        }
    }

    fn setup_fields(csrf: &str, code: &str, user: &str, pw: &str, confirm: &str) -> String {
        format!(
            "csrf_token={csrf}&setup_code={code}&username={user}&password={pw}&confirm={confirm}"
        )
    }

    #[tokio::test]
    async fn first_run_creates_the_admin_and_resumes_the_sign_in() {
        let state = unconfigured_state();
        let code = state.setup_code().expect("a code while unconfigured");
        let mut browser = Browser::new(&state);

        // A sign-in started from the app lands on setup, remembering where it was.
        let uid = browser.start(AUTH).await;
        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let setup_url = location(&res);
        assert_eq!(
            setup_url,
            format!("/setup?return_to=%2Finteraction%2F{uid}")
        );

        let csrf = browser.setup_page(&setup_url).await;
        let fields = setup_fields(&csrf, &code.to_lowercase(), "ann", ADMIN_PW, ADMIN_PW);
        let res = browser
            .submit_setup(&format!("{fields}&return_to=/interaction/{uid}"))
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), format!("/interaction/{uid}"));

        // Setup is closed, and the new admin can finish the original sign-in.
        assert!(state.is_configured());
        assert!(state.setup_code().is_none());
        assert_eq!(browser.get("/setup").await.status(), StatusCode::NOT_FOUND);
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "ann", ADMIN_PW).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(location(&res).contains("code="));

        // Written to disk with a real hash, so it survives a restart.
        let saved = std::fs::read_to_string(state.users_path()).unwrap();
        assert!(saved.contains(r#""username": "ann""#) && saved.contains("$2b$"));
        assert!(!saved.contains(ADMIN_PW));
    }

    #[tokio::test]
    async fn setup_is_refused_from_other_machines() {
        let state = unconfigured_state();
        let code = state.setup_code().unwrap();
        let mut remote = Browser::new(&state);
        remote.peer = "10.0.0.5:40000".parse().unwrap();
        let res = remote.get("/setup").await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(set_cookies(&res).is_empty());
        // Prism's next step (#84), with the refusal kept as the heading.
        let page = body_text(res).await;
        assert!(page.contains(
            "<h1>First-run setup is only available from the machine Keystone runs on.</h1>"
        ));
        assert!(page.contains("To finish setup from another machine, open an SSH tunnel"));
        assert!(page.contains("<code>keystone-idp user add</code>"));
        remote.jar.insert("ks_csrf".into(), "x".into());
        let res = remote
            .submit_setup(&setup_fields("x", &code, "ann", ADMIN_PW, ADMIN_PW))
            .await;
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "even with the right code"
        );
        assert!(!state.is_configured());
    }

    #[tokio::test]
    async fn setup_refuses_a_spoofed_xff_from_a_peer_not_on_the_allowlist() {
        // Allowlist set (10.0.0.5, loopback); 203.0.113.9 is not on it.
        for gateway in [false, true] {
            let state = unconfigured_state_with(true, gateway);
            let mut stranger = Browser::new(&state);
            stranger.peer = "203.0.113.9:40000".parse().unwrap();
            for xff in ["127.0.0.1", "::1", "1.2.3.4, 127.0.0.1", "::ffff:127.0.0.1"] {
                let res = stranger
                    .get_with_header("/setup", "x-forwarded-for", xff)
                    .await;
                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{xff}");
            }
            // An IPv4-mapped loopback TCP peer is a genuine local peer, unless
            // loopback is on the trusted-proxy allowlist (#104).
            let mut mapped = Browser::new(&state);
            mapped.peer = "[::ffff:127.0.0.1]:50000".parse().unwrap();
            assert_eq!(mapped.get("/setup").await.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn setup_ignores_forwarded_headers_even_when_trust_proxy_is_on() {
        // A non-local TCP peer must not pass /setup by spoofing a local
        // address in any forwarded header, with the proxy flag on or off.
        for trust_proxy in [false, true] {
            for setup_trust_gateway in [false, true] {
                let state = unconfigured_state_with(trust_proxy, setup_trust_gateway);
                let mut remote = Browser::new(&state);
                remote.peer = "10.0.0.5:40000".parse().unwrap();
                for (name, value) in [
                    ("x-forwarded-for", "127.0.0.1"),
                    ("x-forwarded-for", "127.0.0.1, 10.0.0.5"),
                    // Resolves to 127.0.0.1 through the allowlisted peer:
                    // still not the TCP peer, so still refused.
                    ("x-forwarded-for", "1.2.3.4, 127.0.0.1"),
                    ("x-forwarded-for", "::1"),
                    ("forwarded", "for=127.0.0.1"),
                    ("x-real-ip", "127.0.0.1"),
                ] {
                    let res = remote.get_with_header("/setup", name, value).await;
                    assert_eq!(
                        res.status(),
                        StatusCode::FORBIDDEN,
                        "trust_proxy={trust_proxy} gateway={setup_trust_gateway} {name}={value}"
                    );
                }
                let code = state.setup_code().unwrap();
                let res = remote
                    .send(
                        Request::builder()
                            .method("POST")
                            .uri("/setup")
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .header("x-forwarded-for", "127.0.0.1"),
                        Body::from(setup_fields("x", &code, "ann", ADMIN_PW, ADMIN_PW)),
                    )
                    .await;
                assert_eq!(
                    res.status(),
                    StatusCode::FORBIDDEN,
                    "POST trust_proxy={trust_proxy} gateway={setup_trust_gateway}"
                );
                assert!(!state.is_configured());
            }
        }
    }

    #[tokio::test]
    async fn setup_allows_a_genuine_loopback_peer() {
        // No proxy configured: direct loopback (v4 and v6) is served.
        let state = unconfigured_state_with(false, false);
        let mut browser = Browser::new(&state);
        assert_eq!(browser.get("/setup").await.status(), StatusCode::OK);
        let mut v6 = Browser::new(&state);
        v6.peer = "[::1]:50000".parse().unwrap();
        assert_eq!(v6.get("/setup").await.status(), StatusCode::OK);

        // #104: any forwarding header on a loopback request means a proxy.
        for (name, value) in [
            ("x-forwarded-for", "10.0.0.5"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-forwarded-host", "idp.example.com"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-anything", "1"),
            ("forwarded", "for=127.0.0.1"),
            ("x-real-ip", "127.0.0.1"),
            ("via", "1.1 caddy"),
        ] {
            let res = browser.get_with_header("/setup", name, value).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{name}: {value}");
        }

        // #104: loopback that is itself on the trusted-proxy allowlist (the
        // test allowlist has 127.0.0.1 and ::1), with no headers at all.
        let proxied = unconfigured_state_with(true, false);
        let mut browser = Browser::new(&proxied);
        assert_eq!(browser.get("/setup").await.status(), StatusCode::FORBIDDEN);
        let mut v6 = Browser::new(&proxied);
        v6.peer = "[::1]:50000".parse().unwrap();
        assert_eq!(v6.get("/setup").await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn setup_post_through_a_proxy_is_refused_even_with_the_right_code() {
        for trust_proxy in [false, true] {
            let state = unconfigured_state_with(trust_proxy, false);
            let code = state.setup_code().unwrap();
            let mut browser = Browser::new(&state);
            let res = browser
                .send(
                    Request::builder()
                        .method("POST")
                        .uri("/setup")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header("x-forwarded-proto", "https"),
                    Body::from(setup_fields("x", &code, "ann", ADMIN_PW, ADMIN_PW)),
                )
                .await;
            assert_eq!(
                res.status(),
                StatusCode::FORBIDDEN,
                "trust_proxy={trust_proxy}"
            );
            assert!(!state.is_configured());
            assert!(state.setup_code().is_some(), "the code is not used up");
        }
    }

    #[tokio::test]
    async fn setup_trusts_the_container_gateway_only_as_the_real_peer() {
        let on = unconfigured_state_with(true, true);
        let off = unconfigured_state_with(true, false);
        let remote: std::net::SocketAddr = "10.0.0.5:40000".parse().unwrap();

        // The flag must not widen the allowlist to arbitrary non-loopback peers.
        let mut stranger = Browser::new(&on);
        stranger.peer = remote;
        assert_eq!(stranger.get("/setup").await.status(), StatusCode::FORBIDDEN);

        if let Some(gw) = on.local_setup_ips().first().copied() {
            let gw_addr = std::net::SocketAddr::new(gw, 40000);
            let mut via_gw = Browser::new(&on);
            via_gw.peer = gw_addr;
            assert_eq!(
                via_gw.get("/setup").await.status(),
                StatusCode::OK,
                "real gateway peer {gw} should be accepted when the flag is on"
            );

            let mut via_gw_off = Browser::new(&off);
            via_gw_off.peer = gw_addr;
            assert_eq!(
                via_gw_off.get("/setup").await.status(),
                StatusCode::FORBIDDEN,
                "real gateway peer {gw} should be refused when the flag is off"
            );

            // Spoofing the gateway (or loopback) in X-Forwarded-For is not enough.
            let mut spoof = Browser::new(&on);
            spoof.peer = remote;
            let res = spoof
                .get_with_header("/setup", "x-forwarded-for", &gw.to_string())
                .await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        } else {
            assert!(
                off.local_setup_ips().is_empty(),
                "the flag off must never invent a gateway"
            );
        }
    }

    #[tokio::test]
    async fn setup_rejects_bad_input_without_burning_the_code() {
        let state = unconfigured_state();
        let code = state.setup_code().unwrap();
        let mut browser = Browser::new(&state);
        browser.setup_page("/setup").await; // sets the CSRF cookie

        let res = browser
            .submit_setup(&setup_fields("forged", &code, "ann", ADMIN_PW, ADMIN_PW))
            .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let csrf = csrf_from(&body_text(res).await);
        assert_ne!(csrf, "forged");

        let res = browser
            .submit_setup(&setup_fields(
                &csrf,
                &code,
                "ann",
                ADMIN_PW,
                "something-else-1",
            ))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let html = body_text(res).await;
        assert!(html.contains("do not match"));
        assert!(!html.contains(ADMIN_PW), "never echoes a password back");

        let csrf = csrf_from(&html);
        let res = browser
            .submit_setup(&setup_fields(&csrf, &code, "ann", "short", "short"))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let csrf = csrf_from(&body_text(res).await);
        let res = browser
            .submit_setup(&setup_fields(&csrf, &code, "ann", "changeme", "changeme"))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let csrf = csrf_from(&body_text(res).await);
        let res = browser
            .submit_setup(&setup_fields(&csrf, &code, "-bad-", ADMIN_PW, ADMIN_PW))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // The code still works after all that; an off-site return_to is ignored.
        let csrf = csrf_from(&body_text(res).await);
        let fields = setup_fields(&csrf, &code, "ann", ADMIN_PW, ADMIN_PW);
        let res = browser
            .submit_setup(&format!("{fields}&return_to=https://evil.example/"))
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(body_text(res).await.contains("Keystone is ready"));
    }

    #[tokio::test]
    async fn wrong_setup_codes_lock_out() {
        let state = unconfigured_state();
        let mut browser = Browser::new(&state);
        let mut csrf = browser.setup_page("/setup").await;
        for _ in 0..5 {
            let res = browser
                .submit_setup(&setup_fields(
                    &csrf,
                    "AAAA-AAAA-AAAA",
                    "ann",
                    ADMIN_PW,
                    ADMIN_PW,
                ))
                .await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        let code = state.setup_code().unwrap();
        let res = browser
            .submit_setup(&setup_fields(&csrf, &code, "ann", ADMIN_PW, ADMIN_PW))
            .await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers().contains_key(header::RETRY_AFTER));
        assert!(!state.is_configured());
    }

    #[tokio::test]
    async fn root_points_to_setup_only_until_configured() {
        let state = unconfigured_state();
        let mut browser = Browser::new(&state);
        let res = browser.get("/").await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), "/setup");

        let configured = test_state();
        assert!(configured.setup_code().is_none());
        let mut browser = Browser::new(&configured);
        assert_eq!(browser.get("/").await.status(), StatusCode::NOT_FOUND);
        assert_eq!(browser.get("/setup").await.status(), StatusCode::NOT_FOUND);
        let res = browser.post_form("/setup", "setup_code=x").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn a_claimed_code_is_single_use() {
        let state = unconfigured_state();
        let code = state.setup_code().unwrap();
        assert!(state.claim_setup_code("wrong").is_none());
        let claimed = state.claim_setup_code(&code).unwrap();
        assert!(
            state.claim_setup_code(&code).is_none(),
            "second claim loses"
        );
        state.restore_setup_code(claimed);
        assert!(
            state.setup_code_matches(&code),
            "restored after a failed write"
        );
    }

    /// #106: every ISSUER the production boot check accepts must get Secure
    /// cookies and HSTS; every one it refuses must get neither.
    #[tokio::test]
    async fn secure_cookies_and_hsts_agree_with_the_boot_check() {
        let accepted = [
            "https://idp.example.com",
            "https://idp.example.com/",
            "https://localhost:3443",
        ];
        let refused = [
            "HTTPS://idp.example.com",
            " https://idp.example.com",
            "https://idp.example.com ",
            "https://",
            "http://idp.example.com",
        ];
        for issuer in accepted {
            assert!(crate::config::issuer_is_https(issuer), "{issuer:?}");
            let state = state_for_hsts(issuer, false, "", None);
            assert!(state.secure_cookies(), "Secure cookie: {issuer:?}");
            let res = get_from(&state, "203.0.113.9:4000", "/healthz", &[]).await;
            assert!(hsts_of(&res).is_some(), "HSTS: {issuer:?}");
        }
        for issuer in refused {
            assert!(!crate::config::issuer_is_https(issuer), "{issuer:?}");
            let state = state_for_hsts(issuer, false, "", None);
            assert!(!state.secure_cookies(), "no Secure cookie: {issuer:?}");
            let res = get_from(&state, "203.0.113.9:4000", "/healthz", &[]).await;
            assert_eq!(hsts_of(&res), None, "no HSTS: {issuer:?}");
        }
    }
    // ---- #103: refuse passwords over 72 bytes (bcrypt truncation) ----

    const TOO_LONG_COPY: &str =
        "Use a password of 72 characters or fewer (fewer if it has accents or emoji).";

    fn pct(value: &str) -> String {
        let mut out = String::new();
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn password_input(html: &str) -> String {
        let start = html
            .find(r#"<input id="password""#)
            .expect("password input");
        let end = html[start..].find('>').unwrap() + start;
        html[start..end].to_string()
    }

    #[tokio::test]
    async fn setup_accepts_72_bytes_and_refuses_73_and_multibyte() {
        // 72 ASCII bytes: accepted.
        let state = unconfigured_state();
        let code = state.setup_code().unwrap();
        let mut browser = Browser::new(&state);
        let csrf = browser.setup_page("/setup").await;
        let pw72 = "a".repeat(72);
        let res = browser
            .submit_setup(&setup_fields(&csrf, &code, "ann", &pw72, &pw72))
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(body_text(res).await.contains("Keystone is ready"));

        // 73 ASCII bytes, and 40 x "é" = 40 chars but 80 bytes: refused, with
        // the exact copy, aria-invalid and aria-describedby -> the error box.
        let multibyte = "é".repeat(40);
        assert!(multibyte.chars().count() < 72 && multibyte.len() > 72);
        for long in ["b".repeat(73), multibyte] {
            let state = unconfigured_state();
            let code = state.setup_code().unwrap();
            let mut browser = Browser::new(&state);
            let csrf = browser.setup_page("/setup").await;
            let res = browser
                .submit_setup(&setup_fields(&csrf, &code, "ann", &pct(&long), &pct(&long)))
                .await;
            assert_eq!(
                res.status(),
                StatusCode::BAD_REQUEST,
                "{} bytes",
                long.len()
            );
            let html = body_text(res).await;
            assert!(html.contains(&format!(
                r#"<p id="error" class="error" role="alert">{TOO_LONG_COPY}</p>"#
            )));
            let input = password_input(&html);
            assert!(input.contains(r#"aria-invalid="true""#), "{input}");
            assert!(
                input.contains(r#"aria-describedby="password_help error""#),
                "{input}"
            );
            assert!(!input.contains("maxlength"), "{input}");
            assert!(!html.contains(&long), "never echoes a password back");
            // Nothing was stored and the setup code was not used up.
            assert!(state.setup_code().is_some());
            assert!(!state.is_configured());
        }
    }

    #[tokio::test]
    async fn setup_form_has_no_maxlength_and_no_aria_invalid_without_that_error() {
        let state = unconfigured_state();
        let code = state.setup_code().unwrap();
        let mut browser = Browser::new(&state);
        let res = browser.get("/setup").await;
        let html = body_text(res).await;
        assert!(!html.contains("maxlength"));
        assert!(!html.contains("aria-invalid"));
        assert!(html.contains("12 to 72 characters (fewer if it has accents or emoji)."));

        // Another error (mismatch) does not mark the password invalid.
        let csrf = browser.setup_page("/setup").await;
        let res = browser
            .submit_setup(&setup_fields(
                &csrf,
                &code,
                "ann",
                ADMIN_PW,
                "something-else-1",
            ))
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let html = body_text(res).await;
        assert!(html.contains("do not match"));
        assert!(!password_input(&html).contains("aria-invalid"));
        assert!(!html.contains(TOO_LONG_COPY));
    }

    /// A users.json whose alice hash was made by bcrypt from 72 "a" + a tail,
    /// as an older version would have stored it (bcrypt keeps 72 bytes).
    fn state_with_truncated_long_password(dir: &std::path::Path) -> AppState {
        let stored = format!("{}stored-tail", "a".repeat(72));
        let hash = bcrypt::hash(&stored, 4).unwrap();
        // state_in writes a demo users.json, so overwrite it afterwards.
        let base = state_in(dir, StateDb::in_memory().unwrap());
        let users_path = dir.join("users.json");
        std::fs::write(
            &users_path,
            format!(r#"[{{"id":"usr_alice","username":"alice","password_hash":"{hash}"}}]"#),
        )
        .unwrap();
        let users = load_users(&users_path, "").unwrap();
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            load_key_material(dir).unwrap()
        };
        Arc::new(
            OidcRuntime::new(
                base.config.clone(),
                keys,
                users,
                base.client.clone(),
                StateDb::in_memory().unwrap(),
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn login_refuses_a_password_over_72_bytes_like_a_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_truncated_long_password(dir.path());
        let mut browser = Browser::new(&state);
        let prefix = "a".repeat(72);

        // The original repro: 72-byte prefix + a different tail. bcrypt would
        // have matched it; now it is refused with the generic message.
        for submitted in [
            format!("{prefix}different-tail"),
            format!("{prefix}stored-tail"),
            "é".repeat(40),
        ] {
            let uid = browser.start(AUTH).await;
            let csrf = browser.login_page(&uid).await;
            let res = browser.submit(&uid, &csrf, "alice", &pct(&submitted)).await;
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "{} bytes",
                submitted.len()
            );
            assert!(!location_or_empty(&res).contains("code="));
            let html = body_text(res).await;
            assert!(html.contains("Invalid username or password"));
            assert!(!html.contains(TOO_LONG_COPY), "login does not reveal why");
            assert!(!password_input(&html).contains("aria-invalid"));
        }

        // Exactly 72 bytes (the prefix bcrypt stored) still signs in.
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "alice", &prefix).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(location(&res).contains("code="));
    }

    fn location_or_empty(res: &Response) -> String {
        res.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn over_72_byte_logins_count_toward_the_throttle() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_with_truncated_long_password(dir.path());
        let mut browser = Browser::new(&state);
        let long = format!("{}x", "a".repeat(72));
        let uid = browser.start(AUTH).await;
        let mut csrf = browser.login_page(&uid).await;
        for _ in 0..5 {
            let res = browser.submit(&uid, &csrf, "alice", &long).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        let res = browser.submit(&uid, &csrf, "alice", &"a".repeat(72)).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // ---- #102: no-store on /token and /me; nosniff everywhere ----

    impl Browser {
        /// A request that returns the whole response, so headers can be checked.
        async fn request(
            &mut self,
            method: &str,
            uri: &str,
            auth: Option<String>,
            content_type: Option<&str>,
            body: String,
        ) -> Response {
            let mut req = Request::builder().method(method).uri(uri);
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            if let Some(ct) = content_type {
                req = req.header(header::CONTENT_TYPE, ct);
            }
            self.send(req, Body::from(body)).await
        }

        async fn token_request(&mut self, code: &str) -> Response {
            self.request(
                "POST",
                "/token",
                Some(basic("ci-test-client-secret")),
                Some("application/x-www-form-urlencoded"),
                format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
                ),
            )
            .await
        }
    }

    fn header_values(res: &Response, name: header::HeaderName) -> Vec<String> {
        res.headers()
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    fn assert_nosniff_once(res: &Response, what: &str) {
        assert_eq!(
            header_values(res, header::X_CONTENT_TYPE_OPTIONS),
            ["nosniff"],
            "nosniff exactly once: {what}"
        );
    }

    #[tokio::test]
    async fn token_responses_are_no_store_and_no_cache() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let code = code_from(&browser.sign_in().await);
        let res = browser.token_request(&code).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(header_values(&res, header::CACHE_CONTROL), ["no-store"]);
        assert_eq!(header_values(&res, header::PRAGMA), ["no-cache"]);
        assert_nosniff_once(&res, "/token 200");

        // Error: the same code again (used up) -> invalid_grant.
        let res = browser.token_request(&code).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(header_values(&res, header::CACHE_CONTROL), ["no-store"]);
        assert_eq!(header_values(&res, header::PRAGMA), ["no-cache"]);

        // Error: bad client credentials -> 401.
        let res = browser
            .request(
                "POST",
                "/token",
                Some(basic("wrong-secret")),
                Some("application/x-www-form-urlencoded"),
                "grant_type=authorization_code&code=x&redirect_uri=http://localhost:8080/callback"
                    .into(),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(header_values(&res, header::CACHE_CONTROL), ["no-store"]);
        assert_eq!(header_values(&res, header::PRAGMA), ["no-cache"]);

        // Extractor rejection: no form content type -> 415, still no-store.
        let res = browser
            .request(
                "POST",
                "/token",
                Some(basic("ci-test-client-secret")),
                Some("application/json"),
                "{}".into(),
            )
            .await;
        assert!(res.status().is_client_error(), "{}", res.status());
        assert_eq!(
            header_values(&res, header::CACHE_CONTROL),
            ["no-store"],
            "{}",
            res.status()
        );
        assert_eq!(header_values(&res, header::PRAGMA), ["no-cache"]);

        // Method not allowed on /token.
        let res = browser.get("/token").await;
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(header_values(&res, header::CACHE_CONTROL), ["no-store"]);
        assert_eq!(header_values(&res, header::PRAGMA), ["no-cache"]);
    }

    #[tokio::test]
    async fn userinfo_responses_are_no_store() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        let access = browser.access_token_for_new_sign_in().await;
        for (auth, expected) in [
            (Some(format!("Bearer {access}")), StatusCode::OK),
            (
                Some("Bearer not-a-token".to_string()),
                StatusCode::UNAUTHORIZED,
            ),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let res = browser
                .request("GET", "/me", auth, None, String::new())
                .await;
            assert_eq!(res.status(), expected);
            assert_eq!(
                header_values(&res, header::CACHE_CONTROL),
                ["no-store"],
                "{expected}"
            );
            assert_nosniff_once(&res, "/me");
        }
    }

    #[tokio::test]
    async fn nosniff_is_on_every_kind_of_response() {
        let state = test_state();
        let mut browser = Browser::new(&state);
        for uri in [
            "/healthz",
            "/.well-known/openid-configuration",
            "/jwks",
            "/nonexistent",
            // Redirect to the login page.
            AUTH,
            // Error: bad client -> 400 JSON.
            "/auth?client_id=nobody&redirect_uri=http://localhost:8080/callback&response_type=code",
        ] {
            let res = browser.get(uri).await;
            assert_nosniff_once(&res, uri);
        }
        let res = browser.get("/nonexistent").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        // 405 from the router.
        let res = browser.get("/token/revocation").await;
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_nosniff_once(&res, "405");
        // HTML pages already set nosniff: still exactly one.
        let uid = browser.start(AUTH).await;
        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_nosniff_once(&res, "login page");
        assert_eq!(header_values(&res, header::CACHE_CONTROL), ["no-store"]);
    }

    // ---- #105 part 1: /auth size caps and scope allowlist ----

    fn pending_rows(state: &AppState) -> usize {
        state.count_interactions_for_test()
    }

    const PKCE_OK: &str =
        "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    const CLIENT_OK: &str =
        "client_id=keystone-demo&redirect_uri=http://localhost:8080/callback&response_type=code";

    fn auth_url(extra: &str) -> String {
        format!("/auth?{CLIENT_OK}&{PKCE_OK}&{extra}")
    }

    async fn refused_page(res: Response) {
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(res.headers().get(header::SET_COOKIE).is_none(), "no cookie");
        assert!(res.headers().get(header::LOCATION).is_none(), "no redirect");
        assert!(body_text(res).await.contains("Something went wrong"));
    }

    fn redirect_error(res: &Response) -> String {
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(res.headers().get(header::SET_COOKIE).is_none(), "no cookie");
        let loc = location(res);
        assert!(loc.starts_with("http://localhost:8080/callback?"), "{loc}");
        loc
    }

    #[tokio::test]
    async fn auth_refuses_oversized_state_and_nonce() {
        let state = test_state();
        for name in ["state", "nonce"] {
            // 512 bytes: accepted, a pending row is written.
            let res = get_from(
                &state,
                "127.0.0.1:5000",
                &auth_url(&format!("{name}={}", "a".repeat(512))),
                &[],
            )
            .await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{name} at 512");
            assert!(location(&res).starts_with("/interaction/"));
            // 513 bytes, valid client: redirect invalid_request, no row.
            let before = pending_rows(&state);
            let res = get_from(
                &state,
                "127.0.0.1:5000",
                &auth_url(&format!("{name}={}", "a".repeat(513))),
                &[],
            )
            .await;
            let loc = redirect_error(&res);
            assert!(loc.contains("error=invalid_request"), "{loc}");
            assert!(
                !loc.contains("state="),
                "oversized state is not echoed: {loc}"
            );
            assert_eq!(pending_rows(&state), before, "no row");
        }
    }

    #[tokio::test]
    async fn auth_refuses_a_query_over_4kb() {
        let state = test_state();
        let before = pending_rows(&state);
        let mut extra = String::new();
        for i in 0..12 {
            extra.push_str(&format!("x{i}={}&", "a".repeat(400)));
        }
        let url = auth_url(&extra);
        assert!(url.len() > 4096);
        let res = get_from(&state, "127.0.0.1:5000", &url, &[]).await;
        // The client is valid, but a query over 4 KB is not parsed at all.
        refused_page(res).await;
        assert_eq!(pending_rows(&state), before, "no row");
    }

    #[tokio::test]
    async fn auth_refuses_other_oversized_parameters() {
        let state = test_state();
        let before = pending_rows(&state);
        // Oversized client_id or redirect_uri: they cannot be trusted, error page.
        let res = get_from(
            &state,
            "127.0.0.1:5000",
            &format!("/auth?client_id={}&redirect_uri=http://localhost:8080/callback&response_type=code&{PKCE_OK}", "a".repeat(257)),
            &[],
        )
        .await;
        refused_page(res).await;
        let res = get_from(
            &state,
            "127.0.0.1:5000",
            &format!(
                "/auth?client_id=keystone-demo&redirect_uri={}&response_type=code&{PKCE_OK}",
                "a".repeat(2049)
            ),
            &[],
        )
        .await;
        refused_page(res).await;
        // Oversized prompt or unknown parameter, valid client: redirect.
        for extra in [
            format!("prompt={}", "a".repeat(129)),
            format!("zz={}", "a".repeat(513)),
        ] {
            let res = get_from(&state, "127.0.0.1:5000", &auth_url(&extra), &[]).await;
            let loc = redirect_error(&res);
            assert!(loc.contains("error=invalid_request"), "{loc}");
        }
        // Oversized state with an unknown client: error page.
        let res = get_from(
            &state,
            "127.0.0.1:5000",
            &format!("/auth?client_id=nope&redirect_uri=http://localhost:8080/callback&response_type=code&state={}", "a".repeat(513)),
            &[],
        )
        .await;
        refused_page(res).await;
        assert_eq!(pending_rows(&state), before, "no row");
    }

    #[tokio::test]
    async fn auth_refuses_a_duplicate_parameter() {
        let state = test_state();
        let before = pending_rows(&state);
        let res = get_from(&state, "127.0.0.1:5000", &auth_url("state=a&state=b"), &[]).await;
        let loc = redirect_error(&res);
        assert!(loc.contains("error=invalid_request"), "{loc}");
        assert!(loc.contains("state=a"), "first state echoed: {loc}");
        assert_eq!(pending_rows(&state), before);
    }

    #[tokio::test]
    async fn auth_scope_allowlist_and_duplicates() {
        let state = test_state();
        // Unknown scope, valid client: invalid_scope redirect, no row.
        let before = pending_rows(&state);
        for scope in ["openid%20admin", "offline_access", "OpenID"] {
            let res = get_from(
                &state,
                "127.0.0.1:5000",
                &auth_url(&format!("scope={scope}&state=s1")),
                &[],
            )
            .await;
            let loc = redirect_error(&res);
            assert!(loc.contains("error=invalid_scope"), "{loc}");
            assert!(loc.contains("state=s1"), "{loc}");
        }
        // Unknown scope, unknown client: error page.
        let res = get_from(
            &state,
            "127.0.0.1:5000",
            &format!("/auth?client_id=nope&redirect_uri=http://localhost:8080/callback&response_type=code&scope=admin&{PKCE_OK}"),
            &[],
        )
        .await;
        // Existing behavior, unchanged: a bad client is answered before the
        // scope check, with the JSON invalid_client error.
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(res.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(body_json(res).await["error"], "invalid_client");
        assert_eq!(pending_rows(&state), before, "no row");

        // Duplicates collapsed and stored once.
        let mut browser = Browser::new(&state);
        let uid = browser
            .start(&auth_url("scope=openid%20email%20openid%20email"))
            .await;
        let stored = state.get_interaction(&uid).expect("pending row");
        assert_eq!(stored.scope, "openid email");
        // Missing scope keeps the default.
        let uid = browser.start(&auth_url("state=x")).await;
        assert_eq!(
            state.get_interaction(&uid).unwrap().scope,
            "openid profile email"
        );
    }

    // ---- #105 part 2: /auth rate limit, pending lifetime, pending cap ----

    fn state_with_auth_limits(rate: u32, pending_max: usize, ttl: u64) -> AppState {
        state_with_auth_limits_proxied(rate, pending_max, ttl, "")
    }

    fn state_with_auth_limits_proxied(
        rate: u32,
        pending_max: usize,
        ttl: u64,
        proxies: &str,
    ) -> AppState {
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        let base = state_in_with(
            dir.path(),
            StateDb::in_memory().unwrap(),
            crate::proxy::TrustedProxies::parse(proxies).unwrap(),
        );
        let mut config = base.config.clone();
        config.auth_rate_limit = rate;
        config.pending_interactions_max = pending_max;
        config.interaction_ttl_secs = ttl;
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("COOKIE_KEYS");
            load_key_material(dir.path()).unwrap()
        };
        let users = load_users(&dir.path().join("users.json"), PASSWORD).unwrap();
        Arc::new(
            OidcRuntime::new(
                config,
                keys,
                users,
                base.client.clone(),
                StateDb::in_memory().unwrap(),
            )
            .unwrap(),
        )
    }

    fn retry_after_of(res: &Response) -> u64 {
        res.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn uid_of(res: &Response) -> String {
        location(res)
            .trim_start_matches("/interaction/")
            .to_string()
    }

    #[tokio::test]
    async fn auth_is_rate_limited_per_client_ip() {
        let state = state_with_auth_limits(3, 10_000, 600);
        for _ in 0..3 {
            let res = get_from(&state, "203.0.113.1:4000", &auth_url("state=s"), &[]).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
        }
        let res = get_from(&state, "203.0.113.1:4000", &auth_url("state=s"), &[]).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry = retry_after_of(&res);
        assert!((1..=60).contains(&retry), "{retry}");
        assert!(res.headers().get(header::SET_COOKIE).is_none(), "no cookie");
        assert_eq!(pending_rows(&state), 3, "the refused request wrote no row");
        // Another IP has its own allowance.
        let res = get_from(&state, "203.0.113.2:4000", &auth_url("state=s"), &[]).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(pending_rows(&state), 4);
    }

    #[tokio::test]
    async fn auth_rate_limit_uses_the_trusted_proxy_client_ip() {
        let state = state_with_auth_limits_proxied(2, 10_000, 600, "10.0.0.5");
        // Same proxy peer, two different clients behind it.
        for (client, expected) in [
            ("198.51.100.1", StatusCode::SEE_OTHER),
            ("198.51.100.1", StatusCode::SEE_OTHER),
            ("198.51.100.1", StatusCode::TOO_MANY_REQUESTS),
            ("198.51.100.2", StatusCode::SEE_OTHER),
        ] {
            let res = get_from(
                &state,
                "10.0.0.5:4000",
                &auth_url("state=s"),
                &[("x-forwarded-for", client)],
            )
            .await;
            assert_eq!(res.status(), expected, "{client}");
        }
        // An untrusted peer cannot pick its key with X-Forwarded-For.
        for (xff, expected) in [
            ("192.0.2.1", StatusCode::SEE_OTHER),
            ("192.0.2.2", StatusCode::SEE_OTHER),
            ("192.0.2.3", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let res = get_from(
                &state,
                "203.0.113.9:4000",
                &auth_url("state=s"),
                &[("x-forwarded-for", xff)],
            )
            .await;
            assert_eq!(res.status(), expected, "spoofed {xff}");
        }
    }

    #[tokio::test]
    async fn auth_rate_limit_groups_ipv6_clients_by_slash_64() {
        // Direct peers: two addresses in one /64 share an allowance.
        let state = state_with_auth_limits(2, 10_000, 600);
        for (peer, expected) in [
            ("[2001:db8:7:1::1]:4000", StatusCode::SEE_OTHER),
            ("[2001:db8:7:1::2]:4000", StatusCode::SEE_OTHER),
            ("[2001:db8:7:1:aaaa::3]:4000", StatusCode::TOO_MANY_REQUESTS),
            ("[2001:db8:7:2::1]:4000", StatusCode::SEE_OTHER),
        ] {
            let res = get_from(&state, peer, &auth_url("state=s"), &[]).await;
            assert_eq!(res.status(), expected, "{peer}");
        }
        // Clients behind a trusted proxy: the forwarded IPv6 is grouped too.
        let state = state_with_auth_limits_proxied(2, 10_000, 600, "10.0.0.5");
        for (client, expected) in [
            ("2001:db8:9:1::10", StatusCode::SEE_OTHER),
            ("2001:db8:9:1::11", StatusCode::SEE_OTHER),
            ("2001:db8:9:1:bbbb::12", StatusCode::TOO_MANY_REQUESTS),
            ("2001:db8:9:2::10", StatusCode::SEE_OTHER),
        ] {
            let res = get_from(
                &state,
                "10.0.0.5:4000",
                &auth_url("state=s"),
                &[("x-forwarded-for", client)],
            )
            .await;
            assert_eq!(res.status(), expected, "{client}");
        }
    }

    #[tokio::test]
    async fn pending_sign_ins_expire_after_the_configured_lifetime() {
        let state = state_with_auth_limits(1000, 10_000, 600);
        let mut browser = Browser::new(&state);
        let res = browser.get(&auth_url("state=s")).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cookie = res.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("Max-Age=600"), "{cookie}");
        let uid = uid_of(&res);
        assert!(state.get_interaction(&uid).is_some());

        // Past the lifetime the row is expired: refused when used.
        state.set_interaction_expiry_for_test(0);
        assert!(state.get_interaction(&uid).is_none());
        let res = browser.get(&format!("/interaction/{uid}")).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // ...and pruned.
        assert_eq!(pending_rows(&state), 1, "still on disk until pruned");
        assert_eq!(state.prune_expired(), 1);
        assert_eq!(pending_rows(&state), 0);
    }

    #[tokio::test]
    async fn pending_rows_have_a_global_cap_and_nothing_is_evicted() {
        let state = state_with_auth_limits(1000, 2, 600);
        let mut uids = Vec::new();
        for i in 0..2 {
            let res = get_from(
                &state,
                &format!("203.0.113.{i}:4000"),
                &auth_url("state=s"),
                &[],
            )
            .await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            uids.push(uid_of(&res));
        }
        let res = get_from(&state, "203.0.113.50:4000", &auth_url("state=s"), &[]).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(retry_after_of(&res) >= 1);
        assert!(res.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(pending_rows(&state), 2);
        for uid in &uids {
            assert!(
                state.get_interaction(uid).is_some(),
                "existing pending kept"
            );
        }
        // Once the old ones expire, they are pruned on the next write and
        // new sign-ins fit again.
        state.set_interaction_expiry_for_test(0);
        let res = get_from(&state, "203.0.113.51:4000", &auth_url("state=s"), &[]).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(pending_rows(&state), 1);
    }

    #[tokio::test]
    async fn auth_scope_requires_openid_and_single_space_separators() {
        let state = test_state();
        let before = pending_rows(&state);
        for scope in [
            "profile%20email",
            "email",
            "openid%09email",
            "openid%20%20email",
            "%20openid",
        ] {
            let res = get_from(
                &state,
                "127.0.0.1:5000",
                &auth_url(&format!("scope={scope}&state=s1")),
                &[],
            )
            .await;
            let loc = redirect_error(&res);
            assert!(loc.contains("error=invalid_scope"), "{scope}: {loc}");
        }
        assert_eq!(pending_rows(&state), before, "no row");
        let mut browser = Browser::new(&state);
        let uid = browser.start(&auth_url("scope=openid%20profile")).await;
        assert_eq!(state.get_interaction(&uid).unwrap().scope, "openid profile");
    }

    #[test]
    fn session_idle_timeout_touch_debounce_and_absolute_cap() {
        let dir = tempfile::tempdir().unwrap();
        let users_path = dir.path().join("users.json");
        std::fs::write(
            &users_path,
            r#"[{"id":"usr_alice","username":"alice","email":"alice@example.test","name":"Alice Example","email_verified":true}]"#,
        )
        .unwrap();
        let keys = {
            let _env = crate::keys::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::env::remove_var("COOKIE_KEYS");
            load_key_material(dir.path()).unwrap()
        };
        let users = load_users(&users_path, PASSWORD).unwrap();
        let config = crate::config::Config {
            port: 3000,
            issuer: "http://127.0.0.1:3000".into(),
            dev: true,
            trusted_proxies: crate::proxy::TrustedProxies::default(),
            setup_trust_gateway: false,
            hsts_max_age: None,
            auth_rate_limit: 30,
            auth_rate_window_secs: 60,
            interaction_ttl_secs: 600,
            pending_interactions_max: 10_000,
            session_idle_secs: 300, // 5 minutes
            key_overlap_secs: crate::keys::DEFAULT_OVERLAP_SECS,
        };
        let state = Arc::new(
            OidcRuntime::new(
                config,
                keys,
                users,
                ClientConfig {
                    client_id: "keystone-demo".into(),
                    client_secret: "ci-test-client-secret".into(),
                    redirect_uri: "http://localhost:8080/callback".into(),
                    post_logout_uri: "http://localhost:8080/".into(),
                },
                StateDb::in_memory().unwrap(),
            )
            .unwrap(),
        );

        let mut session = state.create_session("usr_alice").unwrap();
        let t0 = session.last_active_at;
        let orig_exp = session.expires_at;

        // 1. Activity within 60s does not write to DB (debounced).
        assert!(!state.touch_session_at(&mut session, t0 + 30_000));
        assert_eq!(session.last_active_at, t0);

        // 2. Activity just inside the 5-min idle limit stays signed in and advances idle clock.
        let t1 = t0 + 299_000;
        let state::SessionLookup::Active(mut s) = state.lookup_session_at(&session.id, t1) else {
            panic!("session should still be active inside idle limit");
        };
        assert!(state.touch_session_at(&mut s, t1));
        assert_eq!(s.last_active_at, t1);
        assert_eq!(s.expires_at, orig_exp, "touch never extends absolute cap");

        // 3. Stays active 299s after the touch (past original t0 + 300s).
        let t2 = t1 + 299_000;
        assert!(matches!(
            state.lookup_session_at(&session.id, t2),
            state::SessionLookup::Active(_)
        ));

        // 4. Idle past the limit -> Expired and row deleted.
        let t3 = t1 + 301_000;
        assert!(matches!(
            state.lookup_session_at(&session.id, t3),
            state::SessionLookup::Expired
        ));
        assert!(matches!(
            state.lookup_session_at(&session.id, t3),
            state::SessionLookup::None
        ));

        // 5. Absolute 14-day cap applies even with recent activity right before expiry.
        let mut s_abs = state.create_session("usr_alice").unwrap();
        let near_cap = s_abs.expires_at - 10_000;
        assert!(state.touch_session_at(&mut s_abs, near_cap));
        assert_eq!(
            s_abs.expires_at,
            near_cap + 10_000,
            "touch must not push expires_at past 14-day cap"
        );
        assert!(matches!(
            state.lookup_session_at(&s_abs.id, s_abs.expires_at),
            state::SessionLookup::Expired
        ));
        assert!(matches!(
            state.lookup_session_at(&s_abs.id, s_abs.expires_at),
            state::SessionLookup::None
        ));
    }

    #[tokio::test]
    async fn idle_expired_session_requires_relogin_clears_cookie_and_keeps_access_token() {
        let state = test_state();
        let mut b = Browser::new(&state);
        let access_token = b.access_token_for_new_sign_in().await;

        // Backdate the session's last_active_at past the 8h idle timeout.
        let sid = b.jar.get("ks_session").unwrap().clone();
        let mut sess = state.get_session(&sid).unwrap();
        sess.last_active_at = sess.last_active_at.saturating_sub(9 * 3600 * 1000);
        state.save_session_for_test(&sess);

        // prompt=none returns login_required and clears ks_session cookie.
        let res = b.get(&format!("{AUTH}&prompt=none")).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let loc = res.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("error=login_required"), "loc: {loc}");
        let set_cookies: Vec<&str> = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            set_cookies
                .iter()
                .any(|c| c.starts_with("ks_session=;") && c.contains("Max-Age=0")),
            "expected ks_session cleared, got {set_cookies:?}"
        );

        // Already-issued access token keeps its own expiry and still works at /me.
        assert_eq!(b.userinfo_status(&access_token).await, StatusCode::OK);

        // Normal /auth with an idle-expired session redirects to login and clears ks_session.
        let mut b2 = Browser::new(&state);
        let _ = b2.sign_in().await;
        let sid2 = b2.jar.get("ks_session").unwrap().clone();
        let mut sess2 = state.get_session(&sid2).unwrap();
        sess2.last_active_at = sess2.last_active_at.saturating_sub(9 * 3600 * 1000);
        state.save_session_for_test(&sess2);

        let res2 = b2.get(AUTH).await;
        assert_eq!(res2.status(), StatusCode::SEE_OTHER);
        let loc2 = res2.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            loc2.starts_with("/interaction/"),
            "expected login redirect, got {loc2}"
        );
        let set_cookies2: Vec<&str> = res2
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            set_cookies2
                .iter()
                .any(|c| c.starts_with("ks_session=;") && c.contains("Max-Age=0")),
            "expected ks_session cleared on /auth, got {set_cookies2:?}"
        );
    }

    #[tokio::test]
    async fn audit_events_cover_lifecycle_lockout_and_leak_no_secrets() {
        use crate::audit::TestCapture;

        let cap = TestCapture::start();
        let state = test_state();
        let mut b = Browser::new(&state);

        // 1. Five failed logins -> 5 login.failure + 1 alertable login.lockout,
        //    6th attempt -> login.throttled.
        let wrong_pw = "wrong-secret-password-999";
        let res = b.get(AUTH).await;
        let loc = location(&res);
        let page = b.get(&loc).await;
        let mut csrf = csrf_from(&body_text(page).await);
        let login_path = format!("{loc}/login");
        for attempt in 0..6 {
            let form = format!("csrf_token={csrf}&username=alice&password={wrong_pw}");
            let post = b.post_form(&login_path, &form).await;
            if attempt < 5 {
                assert_eq!(post.status(), StatusCode::UNAUTHORIZED);
            } else {
                assert_eq!(post.status(), StatusCode::TOO_MANY_REQUESTS);
            }
            csrf = csrf_from(&body_text(post).await);
        }

        let lock_raw = cap.take_raw();
        let lock_events: Vec<Value> = lock_raw
            .iter()
            .map(|s| serde_json::from_str(s).expect("valid audit json"))
            .collect();
        assert_eq!(
            lock_events
                .iter()
                .filter(|e| e["event"] == "login.failure")
                .count(),
            5
        );
        let lockouts: Vec<&Value> = lock_events
            .iter()
            .filter(|e| e["event"] == "login.lockout")
            .collect();
        assert_eq!(
            lockouts.len(),
            1,
            "expected exactly one alertable lockout event"
        );
        assert_eq!(lockouts[0]["outcome"], "denied");
        assert!(lockouts[0]["retry_after_secs"].as_u64().unwrap() >= 60);
        assert_eq!(
            lock_events
                .iter()
                .filter(|e| e["event"] == "login.throttled")
                .count(),
            1
        );
        for raw in &lock_raw {
            assert!(
                !raw.contains(wrong_pw),
                "wrong password leaked in audit: {raw}"
            );
            assert!(!raw.contains(&csrf), "csrf token leaked in audit: {raw}");
        }

        // 2. Fresh state: login.success, token.refused, and token.issued —
        //    assert no password, code, verifier, client secret, or tokens leak.
        let state2 = test_state();
        let mut b2 = Browser::new(&state2);
        let callback = b2.sign_in().await;
        let code = code_from(&callback);
        let session_cookie = b2.jar.get("ks_session").cloned().unwrap_or_default();

        // Refused token (bad client secret).
        let bad_secret = "not-the-real-client-secret-xyz";
        let refused_res = crate::app(state2.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("authorization", basic(bad_secret))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused_res.status(), StatusCode::UNAUTHORIZED);

        // Issued token (valid credentials + PKCE).
        let ok_res = crate::app(state2.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("authorization", basic("ci-test-client-secret"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res.status(), StatusCode::OK);
        let tok_json = body_json(ok_res).await;
        let access_token = tok_json["access_token"].as_str().unwrap().to_string();
        let id_token = tok_json["id_token"].as_str().unwrap().to_string();

        let flow_raw = cap.take_raw();
        let flow_events: Vec<Value> = flow_raw
            .iter()
            .map(|s| serde_json::from_str(s).expect("valid audit json"))
            .collect();
        assert!(flow_events
            .iter()
            .any(|e| e["event"] == "login.success" && e["actor"] == "usr_alice"));
        assert!(flow_events
            .iter()
            .any(|e| e["event"] == "token.refused" && e["reason"] == "invalid_client_credentials"));
        assert!(flow_events.iter().any(|e| e["event"] == "token.issued"
            && e["actor"] == "usr_alice"
            && e["kid"].is_string()));

        let forbidden = [
            PASSWORD,
            bad_secret,
            "ci-test-client-secret",
            &code,
            VERIFIER,
            &access_token,
            &id_token,
            &session_cookie,
        ];
        for raw in &flow_raw {
            for secret in &forbidden {
                assert!(
                    !secret.is_empty() && !raw.contains(secret),
                    "secret leaked into audit event: {raw}"
                );
            }
        }
    }

    #[tokio::test]
    async fn signing_key_rotation_overlap_retirement_and_local_only_gate() {
        use crate::audit::TestCapture;
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;

        let state = test_state();
        let app_router = crate::app(state.clone());

        // 1. Mint ID token #1 under keystone-v1.
        let tok1 = state
            .mint_id_token("usr_alice", "keystone-demo", Some("n1"))
            .unwrap();
        let hdr1 = josekit::jwt::decode_header(&tok1).unwrap();
        assert_eq!(
            hdr1.claim("kid").and_then(|v| v.as_str()),
            Some("keystone-v1")
        );

        // 2. Non-local and forwarded requests to /admin/keys/rotate are refused (403).
        let remote_req = Request::builder()
            .method("POST")
            .uri("/admin/keys/rotate")
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 43210))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app_router
                .clone()
                .oneshot(remote_req)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let forwarded_req = Request::builder()
            .method("POST")
            .uri("/admin/keys/rotate")
            .header("x-forwarded-for", "198.51.100.10")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 43210))))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app_router
                .clone()
                .oneshot(forwarded_req)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // 3. Local POST /admin/keys/rotate rotates to keystone-v2 and emits audit event.
        let cap = TestCapture::start();
        let local_req = Request::builder()
            .method("POST")
            .uri("/admin/keys/rotate?overlap_secs=3600")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 43210))))
            .body(Body::empty())
            .unwrap();
        let rot_res = app_router.clone().oneshot(local_req).await.unwrap();
        assert_eq!(rot_res.status(), StatusCode::OK);
        let rot_body = body_json(rot_res).await;
        assert_eq!(rot_body["old_kid"], "keystone-v1");
        assert_eq!(rot_body["new_kid"], "keystone-v2");
        assert_eq!(rot_body["overlap_secs"], 3600);
        let events = cap.take_events();
        assert!(events.iter().any(|e| {
            e["event"] == "key.rotated"
                && e["old_kid"] == "keystone-v1"
                && e["new_kid"] == "keystone-v2"
        }));

        // 4. Mint ID token #2 under keystone-v2.
        let tok2 = state
            .mint_id_token("usr_alice", "keystone-demo", Some("n2"))
            .unwrap();
        let hdr2 = josekit::jwt::decode_header(&tok2).unwrap();
        assert_eq!(
            hdr2.claim("kid").and_then(|v| v.as_str()),
            Some("keystone-v2")
        );

        // Helper: verify a token against GET /jwks by matching kid.
        let verify_against_jwks = |jwks: &Value, token: &str| -> bool {
            let Ok(h) = josekit::jwt::decode_header(token) else {
                return false;
            };
            let Some(kid) = h.claim("kid").and_then(|v| v.as_str()) else {
                return false;
            };
            let Some(keys) = jwks["keys"].as_array() else {
                return false;
            };
            let Some(jwk_val) = keys.iter().find(|k| k["kid"].as_str() == Some(kid)) else {
                return false;
            };
            let Ok(jwk) = josekit::jwk::Jwk::from_bytes(serde_json::to_vec(jwk_val).unwrap())
            else {
                return false;
            };
            let Ok(v) = josekit::jws::RS256.verifier_from_jwk(&jwk) else {
                return false;
            };
            josekit::jwt::decode_with_verifier(token, &v).is_ok()
        };

        // 5. During overlap: /jwks has both keys, no private fields, and BOTH tokens verify.
        let jwks_overlap_res = app_router
            .clone()
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let jwks_overlap = body_json(jwks_overlap_res).await;
        assert_eq!(jwks_overlap["keys"].as_array().unwrap().len(), 2);
        for k in jwks_overlap["keys"].as_array().unwrap() {
            for priv_field in ["d", "p", "q", "dp", "dq", "qi", "oth", "ks_retire_at"] {
                assert!(
                    k.get(priv_field).is_none(),
                    "private field {priv_field} exposed"
                );
            }
        }
        assert!(
            verify_against_jwks(&jwks_overlap, &tok1),
            "old token must verify during overlap"
        );
        assert!(
            verify_against_jwks(&jwks_overlap, &tok2),
            "new token must verify during overlap"
        );
        assert_eq!(
            state.id_token_hint_audience(&tok1),
            Ok("keystone-demo".into())
        );
        assert_eq!(
            state.id_token_hint_audience(&tok2),
            Ok("keystone-demo".into())
        );

        // 6. After retirement: keystone-v1 drops from /jwks; tok1 fails, tok2 still verifies.
        state.set_key_retire_at_for_test("keystone-v1", 1);
        assert_eq!(state.prune_retired_keys(), 1);
        let jwks_after_res = app_router
            .clone()
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let jwks_after = body_json(jwks_after_res).await;
        let keys_after = jwks_after["keys"].as_array().unwrap();
        assert_eq!(keys_after.len(), 1);
        assert_eq!(keys_after[0]["kid"], "keystone-v2");
        assert!(
            !verify_against_jwks(&jwks_after, &tok1),
            "retired token must fail verification"
        );
        assert!(
            verify_against_jwks(&jwks_after, &tok2),
            "new token must still verify"
        );
        assert!(state.id_token_hint_audience(&tok1).is_err());
        assert_eq!(
            state.id_token_hint_audience(&tok2),
            Ok("keystone-demo".into())
        );
    }

    #[tokio::test]
    async fn online_backup_restores_into_fresh_instance_with_login_and_old_token_verify() {
        use crate::backup_cli::{backup_data_dir, restore_data_dir};
        use std::os::unix::fs::PermissionsExt;

        // 1. Boot instance A on disk (SQLite WAL mode) with alice.
        let dir_a = tempfile::tempdir().unwrap();
        let data_a = dir_a.path().join("data");
        let users_a = data_a.join("users.json");
        std::fs::create_dir_all(&data_a).unwrap();
        let hash = bcrypt::hash(PASSWORD, 4).unwrap();
        let users_json = serde_json::json!([{
            "id": "usr_alice",
            "username": "alice",
            "email": "alice@example.com",
            "email_verified": true,
            "name": "Alice Example",
            "password_hash": hash
        }]);
        std::fs::write(&users_a, serde_json::to_string_pretty(&users_json).unwrap()).unwrap();

        let keys_a = crate::keys::load_key_material(&data_a).unwrap();
        let store_a = StateDb::open(&data_a.join("keystone.db")).unwrap();
        let user_store_a = crate::users::load_users(&users_a, "").unwrap();
        let state_a = Arc::new(
            OidcRuntime::new(
                test_state().config.clone(),
                keys_a,
                user_store_a,
                test_state().client.clone(),
                store_a,
            )
            .unwrap(),
        );

        // Sign in on instance A and mint an access token + ID token.
        let mut browser_a = Browser::new(&state_a);
        let cb_a = browser_a.sign_in().await;
        let code_a = code_from(&cb_a);
        let tok_res = crate::app(state_a.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("authorization", basic("ci-test-client-secret"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={code_a}&redirect_uri=http://localhost:8080/callback&code_verifier={VERIFIER}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json = body_json(tok_res).await;
        let old_access_token = tok_json["access_token"].as_str().unwrap().to_string();
        let old_id_token = tok_json["id_token"].as_str().unwrap().to_string();

        // 2. Take an online backup while state_a is still open and live.
        let backup_dir = dir_a.path().join("backup-snapshot");
        let manifest = backup_data_dir(&data_a, &users_a, &backup_dir).unwrap();
        assert_eq!(manifest.schema_version, crate::oidc::store::SCHEMA_VERSION);
        for name in [
            "keystone.db",
            "jwks.json",
            "cookie-keys.txt",
            "throttle-key.txt",
            "mfa-key.txt",
            "users.json",
        ] {
            assert!(manifest.files.iter().any(|f| f == name), "missing {name}");
            let mode = std::fs::metadata(backup_dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "backup {name} mode={mode:#o}");
        }

        // 3. Restore into a completely fresh directory (simulating a fresh container).
        let dir_b = tempfile::tempdir().unwrap();
        let data_b = dir_b.path().join("data");
        let users_b = data_b.join("users.json");
        restore_data_dir(&backup_dir, &data_b, &users_b, false).unwrap();
        for name in [
            "keystone.db",
            "jwks.json",
            "cookie-keys.txt",
            "throttle-key.txt",
            "mfa-key.txt",
            "users.json",
        ] {
            let mode = std::fs::metadata(data_b.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "restored {name} mode={mode:#o}");
        }

        // 4. Boot fresh instance B from restored data.
        let keys_b = crate::keys::load_key_material(&data_b).unwrap();
        let store_b = StateDb::open(&data_b.join("keystone.db")).unwrap();
        let user_store_b = crate::users::load_users(&users_b, "").unwrap();
        let state_b = Arc::new(
            OidcRuntime::new(
                test_state().config.clone(),
                keys_b,
                user_store_b,
                test_state().client.clone(),
                store_b,
            )
            .unwrap(),
        );

        // 5a. Old ID token from instance A verifies against instance B's /jwks.
        let jwks_res = crate::app(state_b.clone())
            .oneshot(Request::builder().uri("/jwks").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let jwks_b = body_json(jwks_res).await;
        let jwk =
            josekit::jwk::Jwk::from_bytes(serde_json::to_vec(&jwks_b["keys"][0]).unwrap()).unwrap();
        let verifier = josekit::jws::RS256.verifier_from_jwk(&jwk).unwrap();
        let (payload, _) = josekit::jwt::decode_with_verifier(&old_id_token, &verifier).unwrap();
        assert_eq!(payload.subject(), Some("usr_alice"));

        // 5b. Old access token still works at /me on instance B.
        let mut browser_b = Browser::new(&state_b);
        assert_eq!(
            browser_b.userinfo_status(&old_access_token).await,
            StatusCode::OK
        );

        // 5c. Existing user alice can log in fresh on instance B.
        let cb_b = browser_b.sign_in().await;
        assert!(
            cb_b.contains("code="),
            "expected login callback with code, got {cb_b}"
        );
    }

    // --- MFA (TOTP + recovery codes + OIDC amr/acr + WCAG 2.2 AA, #2) ---

    fn extract_between<'a>(haystack: &'a str, start: &str, end: &str) -> Option<&'a str> {
        let s = haystack.find(start)? + start.len();
        let rest = &haystack[s..];
        let e = rest.find(end)?;
        Some(&rest[..e])
    }

    fn hidden_val(html: &str, name: &str) -> Option<String> {
        let marker = format!(r#"name="{name}" value=""#);
        let start = html.find(&marker)? + marker.len();
        Some(html[start..].split('"').next()?.to_string())
    }

    fn decode_jwt_payload(jwt: &str) -> Value {
        let part = jwt.split('.').nth(1).expect("jwt payload part");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .expect("base64url decode");
        serde_json::from_slice(&bytes).expect("json payload")
    }

    #[tokio::test]
    async fn totp_enroll_login_replay_recovery_and_disable_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_in(
            dir.path(),
            StateDb::open(&dir.path().join("keystone.db")).unwrap(),
        );
        let db_path = dir.path().join("keystone.db");
        let mut browser = Browser::new(&state);

        // 1. Direct account sign-in (/account/login -> /account/mfa)
        let res = browser.get("/account/login").await;
        assert_eq!(res.status(), StatusCode::OK);
        let csrf = csrf_from(&body_text(res).await);
        let res = browser
            .post_form(
                "/account/login",
                &format!("csrf_token={csrf}&username=alice&password={PASSWORD}"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), "/account/mfa");

        // 2. Step 1 of 3: /account/mfa shows setup button, no-store, strict CSP
        let res = browser.get("/account/mfa").await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let csp = res
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            csp.contains("script-src 'self'"),
            "strict script-src: {csp}"
        );
        assert!(
            !csp.contains("script-src 'unsafe-inline'"),
            "no unsafe-inline script: {csp}"
        );
        let body = body_text(res).await;
        assert!(body.contains("Step 1 of 3"));
        assert!(body.contains("Set up authenticator app"));
        assert!(body.contains("Cancel and sign out"));
        let csrf = csrf_from(&body);

        // 3. Start enrollment -> Step 2 of 3 (QR + manual secret + otpauth://)
        let res = browser
            .post_form("/account/mfa/totp/start", &format!("csrf_token={csrf}"))
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let setup_loc = location(&res);
        assert!(setup_loc.starts_with("/account/mfa/totp/setup?id="));

        let res = browser.get(&setup_loc).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_text(res).await;
        assert!(body.contains("Step 2 of 3"));
        assert!(body.contains(r#"alt="QR code for your authenticator app""#));
        assert!(body.contains("data:image/svg+xml;base64,"));
        assert!(body.contains("otpauth://totp/"));
        assert!(body.contains(r#"autocomplete="one-time-code""#));
        let csrf = csrf_from(&body);
        let enrollment_id = hidden_val(&body, "enrollment_id").unwrap();
        let raw_b32 = extract_between(&body, r#"data-copy-value=""#, r#"""#)
            .expect("base32 secret in data-copy-value")
            .to_string();
        let secret_bytes = crate::mfa::base32_decode(&raw_b32).unwrap();

        let now_secs = crate::keys::now_unix_secs();
        let step_prev = (now_secs / 30) as i64 - 1;
        let step_curr = (now_secs / 30) as i64;
        let step_next = (now_secs / 30) as i64 + 1;
        let enroll_code = crate::mfa::totp_code_at(&secret_bytes, step_prev).unwrap();

        // Wrong code fails with WCAG error markup
        let res = browser
            .post_form(
                "/account/mfa/totp/verify",
                &format!("csrf_token={csrf}&enrollment_id={enrollment_id}&code=000000"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let err_body = body_text(res).await;
        assert!(err_body.contains(r#"aria-invalid="true""#));
        assert!(err_body.contains(r#"aria-describedby="code-error""#));
        assert!(err_body.contains(r#"role="alert""#));
        let csrf = csrf_from(&err_body);

        // Valid enrollment code (with space inserted to verify space stripping)
        let spaced_enroll = format!("{} {}", &enroll_code[..3], &enroll_code[3..]);
        let res = browser
            .post_form(
                "/account/mfa/totp/verify",
                &format!(
                    "csrf_token={csrf}&enrollment_id={enrollment_id}&code={}",
                    crate::views::percent_encode(&spaced_enroll)
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let rec_loc = location(&res);
        assert!(rec_loc.starts_with("/account/mfa/recovery?id="));

        // 4. Step 3 of 3: Recovery codes displayed once
        let res = browser.get(&rec_loc).await;
        assert_eq!(res.status(), StatusCode::OK);
        let rec_body = body_text(res).await;
        assert!(rec_body.contains("Step 3 of 3"));
        assert!(rec_body.contains("Download as .txt"));
        assert!(rec_body.contains("Copy all"));
        assert!(rec_body.contains("I saved these codes"));
        let csrf = csrf_from(&rec_body);
        let view_id = hidden_val(&rec_body, "view_id").unwrap();
        let recovery_codes: Vec<String> = rec_body
            .split("<li>")
            .skip(1)
            .filter_map(|chunk| chunk.split("</li>").next().map(str::to_string))
            .collect();
        assert_eq!(recovery_codes.len(), 10);

        // Confirm saved checkbox consumes one-time view
        let res = browser
            .post_form(
                "/account/mfa/recovery/confirm",
                &format!("csrf_token={csrf}&view_id={view_id}&saved=1"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(body_text(res)
            .await
            .contains("Two-step verification is on."));

        // No plaintext TOTP seed or recovery codes anywhere in SQLite!
        let db_raw = std::fs::read(&db_path).unwrap();
        let db_lossy = String::from_utf8_lossy(&db_raw);
        assert!(
            !db_lossy.contains(&raw_b32),
            "plaintext base32 TOTP secret must never appear in keystone.db"
        );
        for rc in &recovery_codes {
            assert!(
                !db_lossy.contains(rc.as_str()),
                "plaintext recovery code must never appear in keystone.db"
            );
        }

        // 5. Fresh browser OIDC login with TOTP enabled
        let mut oidc_browser = Browser::new(&state);
        let uid = oidc_browser.start(AUTH).await;
        let csrf = oidc_browser.login_page(&uid).await;
        let res = oidc_browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let mfa_loc = location(&res);
        assert_eq!(mfa_loc, format!("/interaction/{uid}/mfa"));
        assert!(
            !oidc_browser.jar.contains_key("ks_session"),
            "no session cookie before MFA completes"
        );

        let res = oidc_browser.get(&mfa_loc).await;
        assert_eq!(res.status(), StatusCode::OK);
        let mfa_body = body_text(res).await;
        assert!(mfa_body.contains("Two-step verification"));
        assert!(mfa_body.contains(r#"autocomplete="one-time-code""#));
        assert!(mfa_body.contains("Use a recovery code instead"));
        let csrf = csrf_from(&mfa_body);

        // Replaying the enrollment code (step_prev) must be rejected!
        let res = oidc_browser
            .post_form(
                &mfa_loc,
                &format!("csrf_token={csrf}&mode=totp&code={enroll_code}"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let csrf = csrf_from(&body_text(res).await);

        // Valid current-step code succeeds and issues ID token with amr/acr
        let curr_code = crate::mfa::totp_code_at(&secret_bytes, step_curr).unwrap();
        let res = oidc_browser
            .post_form(
                &mfa_loc,
                &format!("csrf_token={csrf}&mode=totp&code={curr_code}"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cb = location(&res);
        assert!(cb.starts_with("http://localhost:8080/callback?code="));
        let auth_code = extract_between(&cb, "code=", "&").unwrap();

        let app = crate::http::app(state.clone());
        let basic =
            base64::engine::general_purpose::STANDARD.encode("keystone-demo:ci-test-client-secret");
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={auth_code}&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json = body_json(tok_res).await;
        let id_claims = decode_jwt_payload(tok_json["id_token"].as_str().unwrap());
        assert_eq!(id_claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));
        assert_eq!(id_claims["acr"], serde_json::json!("urn:keystone:acr:mfa"));

        // 6. Single-use recovery code works once via HTTP challenge, then fails on reuse
        let mut rec_browser = Browser::new(&state);
        let uid2 = rec_browser.start(AUTH).await;
        let csrf2 = rec_browser.login_page(&uid2).await;
        let res = rec_browser.submit(&uid2, &csrf2, "alice", PASSWORD).await;
        let mfa_loc2 = location(&res);
        let res = rec_browser.get(&format!("{mfa_loc2}?mode=recovery")).await;
        assert_eq!(res.status(), StatusCode::OK);
        let rec_page = body_text(res).await;
        assert!(rec_page.contains(r#"autocomplete="off""#));
        assert!(rec_page.contains("xxxx-xxxx"));
        let csrf2 = csrf_from(&rec_page);

        let res = rec_browser
            .post_form(
                &mfa_loc2,
                &format!(
                    "csrf_token={csrf2}&mode=recovery&code={}",
                    recovery_codes[0]
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cb2 = location(&res);
        let auth_code2 = extract_between(&cb2, "code=", "&").unwrap();
        let tok_res2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={auth_code2}&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let tok_json2 = body_json(tok_res2).await;
        let id_claims2 = decode_jwt_payload(tok_json2["id_token"].as_str().unwrap());
        assert_eq!(id_claims2["amr"], serde_json::json!(["pwd", "mfa"]));
        assert_eq!(id_claims2["acr"], serde_json::json!("urn:keystone:acr:mfa"));

        // Reusing the exact same recovery code fails!
        assert!(!state
            .verify_recovery_code_for_user("usr_alice", &recovery_codes[0])
            .unwrap());
        assert_eq!(state.recovery_code_count("usr_alice").unwrap(), 9);

        // 7. Disable MFA via HTTP with password + next-step TOTP code
        let res = browser.get("/account/mfa/disable").await;
        assert_eq!(res.status(), StatusCode::OK);
        let dis_body = body_text(res).await;
        assert!(dis_body.contains("Turn off two-step verification"));
        let csrf = csrf_from(&dis_body);

        let next_code = crate::mfa::totp_code_at(&secret_bytes, step_next).unwrap();
        let res = browser
            .post_form(
                "/account/mfa/disable",
                &format!("csrf_token={csrf}&password={PASSWORD}&code={next_code}"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&res), "/account/mfa");
        assert!(!state.user_has_mfa("usr_alice").unwrap());
        assert_eq!(state.recovery_code_count("usr_alice").unwrap(), 0);
    }

    #[tokio::test]
    async fn mfa_verify_is_throttled_like_password() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_in(
            dir.path(),
            StateDb::open(&dir.path().join("keystone.db")).unwrap(),
        );
        let sess = state.replace_session(None, "usr_alice").unwrap();
        let enroll = state.start_totp_enrollment(&sess.id, "usr_alice").unwrap();
        let secret = state
            .decrypt_totp_secret("usr_alice", &enroll.secret_enc)
            .unwrap();
        let step = (crate::keys::now_unix_secs() / 30) as i64 - 1;
        let code = crate::mfa::totp_code_at(&secret, step).unwrap();
        state
            .complete_totp_enrollment(&sess.id, "usr_alice", &enroll.id, &code)
            .unwrap()
            .unwrap();

        let mut browser = Browser::new(&state);
        let uid = browser.start(AUTH).await;
        let csrf = browser.login_page(&uid).await;
        let res = browser.submit(&uid, &csrf, "alice", PASSWORD).await;
        let mfa_loc = location(&res);

        let res = browser.get(&mfa_loc).await;
        let mut csrf = csrf_from(&body_text(res).await);
        let mut got_429 = false;
        for _ in 0..6 {
            let res = browser
                .post_form(
                    &mfa_loc,
                    &format!("csrf_token={csrf}&mode=totp&code=999999"),
                )
                .await;
            if res.status() == StatusCode::TOO_MANY_REQUESTS {
                assert!(res.headers().contains_key(header::RETRY_AFTER));
                got_429 = true;
                break;
            }
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            csrf = csrf_from(&body_text(res).await);
        }
        assert!(
            got_429,
            "expected 429 Too Many Requests after 5 wrong TOTP codes"
        );
    }

    fn cbor_test_uint(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            out.push(m | (n as u8));
        } else if n < 256 {
            out.push(m | 24);
            out.push(n as u8);
        } else {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }

    fn cbor_test_bstr(out: &mut Vec<u8>, b: &[u8]) {
        cbor_test_uint(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }

    fn cbor_test_tstr(out: &mut Vec<u8>, s: &str) {
        cbor_test_uint(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn cbor_test_neg(out: &mut Vec<u8>, neg: i64) {
        cbor_test_uint(out, 1, (-1 - neg) as u64);
    }

    fn build_es256_attestation(
        rp_id: &str,
        cred_id: &[u8],
        sign_count: u32,
    ) -> (openssl::pkey::PKey<openssl::pkey::Private>, String) {
        use openssl::bn::{BigNum, BigNumContext};
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::{hash, MessageDigest};
        use openssl::nid::Nid;
        use openssl::pkey::PKey;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let mut x = BigNum::new().unwrap();
        let mut y = BigNum::new().unwrap();
        ec.public_key()
            .affine_coordinates(&group, &mut x, &mut y, &mut ctx)
            .unwrap();
        let x_bytes = x.to_vec_padded(32).unwrap();
        let y_bytes = y.to_vec_padded(32).unwrap();

        let mut cose = Vec::new();
        cbor_test_uint(&mut cose, 5, 5);
        cbor_test_uint(&mut cose, 0, 1);
        cbor_test_uint(&mut cose, 0, 2);
        cbor_test_uint(&mut cose, 0, 3);
        cbor_test_neg(&mut cose, -7);
        cbor_test_neg(&mut cose, -1);
        cbor_test_uint(&mut cose, 0, 1);
        cbor_test_neg(&mut cose, -2);
        cbor_test_bstr(&mut cose, &x_bytes);
        cbor_test_neg(&mut cose, -3);
        cbor_test_bstr(&mut cose, &y_bytes);

        let rp_hash = hash(MessageDigest::sha256(), rp_id.as_bytes()).unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x41); // UP | AT
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        let mut att = Vec::new();
        cbor_test_uint(&mut att, 5, 3);
        cbor_test_tstr(&mut att, "fmt");
        cbor_test_tstr(&mut att, "none");
        cbor_test_tstr(&mut att, "authData");
        cbor_test_bstr(&mut att, &auth_data);
        cbor_test_tstr(&mut att, "attStmt");
        cbor_test_uint(&mut att, 5, 0);

        (
            PKey::from_ec_key(ec).unwrap(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&att),
        )
    }

    fn build_es256_assertion(
        priv_key: &openssl::pkey::PKey<openssl::pkey::Private>,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
    ) -> (String, String, String) {
        use openssl::hash::{hash, MessageDigest};
        use openssl::sign::Signer;

        let cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        })
        .to_string();
        let cd_hash = hash(MessageDigest::sha256(), cd.as_bytes()).unwrap();
        let rp_hash = hash(MessageDigest::sha256(), rp_id.as_bytes()).unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x01); // UP
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let mut signer = Signer::new(MessageDigest::sha256(), priv_key).unwrap();
        signer.update(&auth_data).unwrap();
        signer.update(&cd_hash).unwrap();
        let sig = signer.sign_to_vec().unwrap();

        (
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cd.as_bytes()),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&auth_data),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sig),
        )
    }

    #[tokio::test]
    async fn webauthn_register_authenticate_amr_replay_mismatch_and_backup_restore() {
        let dir = tempfile::tempdir().unwrap();
        let state = state_in(
            dir.path(),
            StateDb::open(&dir.path().join("keystone.db")).unwrap(),
        );
        let rp = state.relying_party().unwrap();
        assert_eq!(rp.id, "127.0.0.1");
        assert_eq!(rp.origin, "http://127.0.0.1:3000");

        // 1. Sign in to /account/mfa
        let mut browser = Browser::new(&state);
        let res = browser.get("/account/login").await;
        let csrf = csrf_from(&body_text(res).await);
        let res = browser
            .post_form(
                "/account/login",
                &format!("csrf_token={csrf}&username=alice&password={PASSWORD}"),
            )
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);

        let res = browser.get("/account/mfa").await;
        assert_eq!(res.status(), StatusCode::OK);
        let acct_body = body_text(res).await;
        assert!(acct_body.contains("Add security key or passkey"));
        let csrf = csrf_from(&acct_body);

        // 2. Request registration options
        let res = browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri("/account/mfa/webauthn/register/options")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &csrf),
                Body::from(serde_json::json!({ "csrf_token": csrf }).to_string()),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        let opts = body_json(res).await;
        let ch_id = opts["challenge_id"].as_str().unwrap().to_string();
        let challenge = opts["challenge"].as_str().unwrap().to_string();
        assert_eq!(opts["rp"]["id"], rp.id);

        // 3. Complete registration ceremony
        let cred_id_raw = b"test-yubikey-cred-1";
        let cred_id_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_id_raw);
        let (priv_key, att_b64) = build_es256_attestation(&rp.id, cred_id_raw, 1);
        let reg_cd = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": rp.origin,
            })
            .to_string()
            .as_bytes(),
        );
        let res = browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri("/account/mfa/webauthn/register/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &csrf),
                Body::from(
                    serde_json::json!({
                        "csrf_token": csrf,
                        "challenge_id": ch_id,
                        "label": "YubiKey 5",
                        "client_data_json": reg_cd,
                        "attestation_object": att_b64,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(state.user_has_webauthn("usr_alice").unwrap());

        // Replaying the consumed registration challenge fails!
        let res = browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri("/account/mfa/webauthn/register/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &csrf),
                Body::from(
                    serde_json::json!({
                        "csrf_token": csrf,
                        "challenge_id": ch_id,
                        "label": "Replay",
                        "client_data_json": reg_cd,
                        "attestation_object": att_b64,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // 4. OIDC login shows WebAuthn-first primary button above TOTP/recovery form
        let mut oidc_browser = Browser::new(&state);
        let uid = oidc_browser.start(AUTH).await;
        let csrf_login = oidc_browser.login_page(&uid).await;
        let res = oidc_browser
            .submit(&uid, &csrf_login, "alice", PASSWORD)
            .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let mfa_loc = location(&res);
        let res = oidc_browser.get(&mfa_loc).await;
        assert_eq!(res.status(), StatusCode::OK);
        let mfa_html = body_text(res).await;
        let wa_btn_pos = mfa_html
            .find("Use security key or passkey")
            .expect("WebAuthn primary button");
        let code_input_pos = mfa_html
            .find(r#"autocomplete="one-time-code""#)
            .expect("TOTP fallback input");
        assert!(
            wa_btn_pos < code_input_pos,
            "WebAuthn button must appear above the TOTP fallback form"
        );
        let mfa_csrf = csrf_from(&mfa_html);

        // 5. Request WebAuthn authentication options
        let res = oidc_browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri(format!("{mfa_loc}/webauthn/options"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &mfa_csrf),
                Body::from(serde_json::json!({ "csrf_token": mfa_csrf }).to_string()),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        let auth_opts = body_json(res).await;
        let auth_ch_id = auth_opts["challenge_id"].as_str().unwrap().to_string();
        let auth_challenge = auth_opts["challenge"].as_str().unwrap().to_string();

        // Origin mismatch rejected
        let (bad_cd, bad_ad, bad_sig) = build_es256_assertion(
            &priv_key,
            &rp.id,
            "https://evil.example.com",
            &auth_challenge,
            2,
        );
        let res = oidc_browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri(format!("{mfa_loc}/webauthn/verify"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &mfa_csrf),
                Body::from(
                    serde_json::json!({
                        "csrf_token": mfa_csrf,
                        "challenge_id": auth_ch_id,
                        "credential_id": cred_id_b64,
                        "client_data_json": bad_cd,
                        "authenticator_data": bad_ad,
                        "signature": bad_sig,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Fresh options + valid assertion (sign_count = 2) succeeds -> amr: ["pwd", "hwk", "mfa"]
        let res = oidc_browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri(format!("{mfa_loc}/webauthn/options"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &mfa_csrf),
                Body::from(serde_json::json!({ "csrf_token": mfa_csrf }).to_string()),
            )
            .await;
        let auth_opts2 = body_json(res).await;
        let auth_ch_id2 = auth_opts2["challenge_id"].as_str().unwrap().to_string();
        let auth_challenge2 = auth_opts2["challenge"].as_str().unwrap().to_string();
        let (cd, ad, sig) =
            build_es256_assertion(&priv_key, &rp.id, &rp.origin, &auth_challenge2, 2);
        let res = oidc_browser
            .send(
                Request::builder()
                    .method("POST")
                    .uri(format!("{mfa_loc}/webauthn/verify"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-csrf-token", &mfa_csrf),
                Body::from(
                    serde_json::json!({
                        "csrf_token": mfa_csrf,
                        "challenge_id": auth_ch_id2,
                        "credential_id": cred_id_b64,
                        "client_data_json": cd,
                        "authenticator_data": ad,
                        "signature": sig,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        let verify_json = body_json(res).await;
        let cb = verify_json["redirect"].as_str().unwrap();
        assert!(cb.starts_with("http://localhost:8080/callback?code="));
        let auth_code = extract_between(cb, "code=", "&").unwrap();

        let app = crate::http::app(state.clone());
        let basic =
            base64::engine::general_purpose::STANDARD.encode("keystone-demo:ci-test-client-secret");
        let tok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header(header::AUTHORIZATION, format!("Basic {basic}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "grant_type=authorization_code&code={auth_code}&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tok_res.status(), StatusCode::OK);
        let tok_json = body_json(tok_res).await;
        let id_claims = decode_jwt_payload(tok_json["id_token"].as_str().unwrap());
        assert_eq!(id_claims["amr"], serde_json::json!(["pwd", "hwk", "mfa"]));
        assert_eq!(id_claims["acr"], serde_json::json!("urn:keystone:acr:mfa"));

        // 6. Backup & restore preserves WebAuthn credentials and sign_count = 2
        let backup_dir = dir.path().join("webauthn-backup");
        crate::backup_cli::backup_data_dir(dir.path(), &dir.path().join("users.json"), &backup_dir)
            .unwrap();
        let dir_restored = tempfile::tempdir().unwrap();
        crate::backup_cli::restore_data_dir(
            &backup_dir,
            dir_restored.path(),
            &dir_restored.path().join("users.json"),
            false,
        )
        .unwrap();
        let restored_db = StateDb::open(&dir_restored.path().join("keystone.db")).unwrap();
        let restored_creds = restored_db.webauthn_list_for_account("usr_alice").unwrap();
        assert_eq!(restored_creds.len(), 1);
        assert_eq!(restored_creds[0].label, "YubiKey 5");
        assert_eq!(restored_creds[0].sign_count, 2);
    }
}
