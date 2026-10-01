//! In-memory OIDC runtime. Secrets stay off HTTP `Config` Debug surface.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use josekit::jwk::Jwk;
use josekit::jws::JwsHeader;
use josekit::jws::RS256;
use josekit::jwt::{self, JwtPayload};
use josekit::Value as JoseValue;
use rand::RngCore;
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::keys::{public_jwks_document, KeyMaterial};
use crate::throttle::Throttle;
use crate::users::UserStore;

pub const TTL_ACCESS: u64 = 3600;
pub const TTL_ID: u64 = 3600;
pub const TTL_CODE: u64 = 600;
pub const TTL_INTERACTION: u64 = 3600;
pub const TTL_SESSION: u64 = 14 * 24 * 60 * 60;

#[derive(Clone)]
pub struct ClientConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub post_logout_uri: String,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("redirect_uri", &self.redirect_uri)
            .field("post_logout_uri", &self.post_logout_uri)
            .finish()
    }
}

impl ClientConfig {
    /// Display name on the sign-out success page (JS `client_name`).
    pub fn client_name(&self) -> &str {
        "Keystone Demo App"
    }

    pub fn from_env() -> Self {
        Self {
            client_id: std::env::var("DEMO_CLIENT_ID").unwrap_or_else(|_| "keystone-demo".into()),
            client_secret: std::env::var("DEMO_CLIENT_SECRET").unwrap_or_default(),
            redirect_uri: std::env::var("DEMO_REDIRECT_URI")
                .unwrap_or_else(|_| "http://localhost:8080/callback".into()),
            post_logout_uri: std::env::var("DEMO_POST_LOGOUT_URI")
                .unwrap_or_else(|_| "http://localhost:8080/".into()),
        }
    }

    pub fn secret_matches(&self, provided: &str) -> bool {
        let a = self.client_secret.as_bytes();
        let b = provided.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.ct_eq(b))
    }
}

#[derive(Clone)]
pub struct Interaction {
    pub uid: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// Random value also set as a cookie on the browser that started `/auth`.
    /// Knowing the uid alone is not enough to finish someone else's sign-in.
    pub binding: String,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct AuthCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub account_id: String,
    pub scope: String,
    pub nonce: Option<String>,
    /// IdP session the code was issued under; logout revokes by it.
    pub session_id: String,
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct AccessTokenRecord {
    pub token: String,
    pub account_id: String,
    pub client_id: String,
    pub scope: String,
    pub session_id: String,
    pub expires_at: Instant,
}

/// Signed-in browser at the IdP (oidc-provider `Session`). The id is a random
/// 256-bit value held only in an HttpOnly cookie and this map.
#[derive(Clone)]
pub struct Session {
    pub id: String,
    pub account_id: String,
    pub expires_at: Instant,
    /// Pending RP-initiated logout awaiting confirmation.
    pub logout: Option<LogoutRequest>,
}

#[derive(Clone)]
pub struct LogoutRequest {
    /// Anti-forgery value echoed by the confirm form (oidc-provider `xsrf`).
    pub secret: String,
    pub client_id: Option<String>,
    pub state: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
}

struct Store {
    interactions: HashMap<String, Interaction>,
    codes: HashMap<String, AuthCode>,
    access_tokens: HashMap<String, AccessTokenRecord>,
    sessions: HashMap<String, Session>,
}

pub struct OidcRuntime {
    pub config: Config,
    pub client: ClientConfig,
    pub users: UserStore,
    signing_jwk: Jwk,
    public_jwks: serde_json::Value,
    store: Mutex<Store>,
    pub throttle: Mutex<Throttle>,
}

impl std::fmt::Debug for OidcRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcRuntime")
            .field("issuer", &self.config.issuer)
            .field("client", &self.client)
            .field("users", &self.users)
            .finish_non_exhaustive()
    }
}

pub type AppState = Arc<OidcRuntime>;

impl OidcRuntime {
    pub fn new(
        config: Config,
        keys: KeyMaterial,
        users: UserStore,
        client: ClientConfig,
    ) -> Result<Self, String> {
        let private_val = keys
            .jwks
            .keys
            .first()
            .cloned()
            .ok_or_else(|| "JWKS has no keys".to_string())?;
        let signing_jwk =
            Jwk::from_bytes(serde_json::to_vec(&private_val).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let public_jwks = public_jwks_document(&keys.jwks).map_err(|e| e.to_string())?;
        Ok(Self {
            config,
            client,
            users,
            signing_jwk,
            public_jwks,
            store: Mutex::new(Store {
                interactions: HashMap::new(),
                codes: HashMap::new(),
                access_tokens: HashMap::new(),
                sessions: HashMap::new(),
            }),
            throttle: Mutex::new(Throttle::default()),
        })
    }

    /// Secure cookies only under HTTPS: a browser drops a Secure cookie on
    /// plain HTTP, which would break the loopback profile (JS parity).
    pub fn secure_cookies(&self) -> bool {
        self.config.issuer.starts_with("https:")
    }

    pub fn public_jwks(&self) -> &serde_json::Value {
        &self.public_jwks
    }

    pub fn put_interaction(&self, interaction: Interaction) {
        let mut store = self.store.lock().expect("store lock");
        store
            .interactions
            .insert(interaction.uid.clone(), interaction);
    }

    pub fn take_interaction(&self, uid: &str) -> Option<Interaction> {
        let mut store = self.store.lock().expect("store lock");
        let item = store.interactions.remove(uid)?;
        if item.expires_at < Instant::now() {
            return None;
        }
        Some(item)
    }

    pub fn get_interaction(&self, uid: &str) -> Option<Interaction> {
        let store = self.store.lock().expect("store lock");
        let item = store.interactions.get(uid)?.clone();
        if item.expires_at < Instant::now() {
            return None;
        }
        Some(item)
    }

    pub fn put_code(&self, code: AuthCode) {
        let mut store = self.store.lock().expect("store lock");
        store.codes.insert(code.code.clone(), code);
    }

    pub fn take_code(&self, code: &str) -> Option<AuthCode> {
        let mut store = self.store.lock().expect("store lock");
        let item = store.codes.remove(code)?;
        if item.expires_at < Instant::now() {
            return None;
        }
        Some(item)
    }

    /// Store an access token only if its IdP session still exists, under the
    /// same lock logout revokes with. A logout racing the token exchange makes
    /// this return false instead of minting a token for a dead session.
    pub fn issue_access_token(&self, token: AccessTokenRecord) -> bool {
        let mut store = self.store.lock().expect("store lock");
        if !store.sessions.contains_key(&token.session_id) {
            return false;
        }
        store.access_tokens.insert(token.token.clone(), token);
        true
    }

    pub fn get_access_token(&self, token: &str) -> Option<AccessTokenRecord> {
        let store = self.store.lock().expect("store lock");
        let item = store.access_tokens.get(token)?.clone();
        if item.expires_at < Instant::now() {
            return None;
        }
        Some(item)
    }

    /// Start a fresh IdP session (never reuse an id across logins: no fixation).
    pub fn create_session(&self, account_id: &str) -> Session {
        let session = Session {
            id: random_token(),
            account_id: account_id.to_string(),
            expires_at: expires_in(TTL_SESSION),
            logout: None,
        };
        let mut store = self.store.lock().expect("store lock");
        store.prune(Instant::now());
        store.sessions.insert(session.id.clone(), session.clone());
        session
    }

    /// Live session whose account still exists.
    pub fn get_session(&self, id: &str) -> Option<Session> {
        if id.is_empty() {
            return None;
        }
        let store = self.store.lock().expect("store lock");
        let session = store.sessions.get(id)?.clone();
        if session.expires_at < Instant::now()
            || self.users.find_by_id(&session.account_id).is_none()
        {
            return None;
        }
        Some(session)
    }

    /// Sign-in: a fresh session replaces whatever this browser had, in one
    /// step. Re-authenticating as the same account keeps its codes and tokens,
    /// now under the new session so a later logout still revokes them;
    /// signing in as someone else revokes the previous account's.
    pub fn replace_session(&self, previous: Option<&Session>, account_id: &str) -> Session {
        let session = Session {
            id: random_token(),
            account_id: account_id.to_string(),
            expires_at: expires_in(TTL_SESSION),
            logout: None,
        };
        let mut store = self.store.lock().expect("store lock");
        store.prune(Instant::now());
        store.sessions.insert(session.id.clone(), session.clone());
        if let Some(old) = previous {
            if old.account_id == account_id {
                store.reassign_grants(&old.id, &session.id);
            } else {
                store.revoke_grants(&old.id, None);
            }
            store.sessions.remove(&old.id);
        }
        session
    }

    pub fn destroy_session(&self, id: &str) {
        self.store.lock().expect("store lock").sessions.remove(id);
    }

    pub fn set_logout_request(&self, session_id: &str, request: LogoutRequest) {
        let mut store = self.store.lock().expect("store lock");
        if let Some(session) = store.sessions.get_mut(session_id) {
            session.logout = Some(request);
        }
    }

    /// One-shot: a confirm form can be submitted once.
    pub fn take_logout_request(&self, session_id: &str) -> Option<LogoutRequest> {
        let mut store = self.store.lock().expect("store lock");
        store.sessions.get_mut(session_id)?.logout.take()
    }

    /// Give a session a new id, keeping its sign-in (oidc-provider
    /// `resetIdentifier` after a single-client logout).
    pub fn rotate_session_id(&self, old_id: &str) -> Option<Session> {
        let mut store = self.store.lock().expect("store lock");
        let mut session = store.sessions.remove(old_id)?;
        session.id = random_token();
        store.sessions.insert(session.id.clone(), session.clone());
        // Other clients' codes and tokens follow the session to its new id.
        store.reassign_grants(old_id, &session.id);
        Some(session)
    }

    /// Revoke codes and access tokens issued under a session, for one client
    /// or (None) all of them.
    pub fn revoke_session_grants(&self, session_id: &str, client_id: Option<&str>) {
        self.store
            .lock()
            .expect("store lock")
            .revoke_grants(session_id, client_id);
    }

    /// RFC 7009: drop the token if it belongs to `client_id`; silent otherwise.
    pub fn revoke_access_token(&self, token: &str, client_id: &str) {
        let mut store = self.store.lock().expect("store lock");
        if store
            .access_tokens
            .get(token)
            .is_some_and(|t| t.client_id == client_id)
        {
            store.access_tokens.remove(token);
        }
    }

    /// Audience of an ID token we signed. Expiry is not checked: a logout hint
    /// is commonly an expired ID token (oidc-provider accepts those too).
    pub fn id_token_hint_audience(&self, hint: &str) -> Result<String, &'static str> {
        jwt::decode_header(hint).map_err(|_| "could not decode id_token_hint")?;
        let jwk_value = self
            .public_jwks
            .get("keys")
            .and_then(|k| k.get(0))
            .ok_or("could not validate id_token_hint")?;
        let jwk = Jwk::from_bytes(
            serde_json::to_vec(jwk_value).map_err(|_| "could not validate id_token_hint")?,
        )
        .map_err(|_| "could not validate id_token_hint")?;
        let verifier = RS256
            .verifier_from_jwk(&jwk)
            .map_err(|_| "could not validate id_token_hint")?;
        let (payload, _) = jwt::decode_with_verifier(hint, &verifier)
            .map_err(|_| "could not validate id_token_hint")?;
        if payload.issuer() != Some(self.config.issuer.as_str()) {
            return Err("could not validate id_token_hint");
        }
        payload
            .audience()
            .and_then(|aud| aud.first().map(|a| a.to_string()))
            .ok_or("could not validate id_token_hint")
    }

    pub fn mint_id_token(
        &self,
        account_id: &str,
        client_id: &str,
        nonce: Option<&str>,
    ) -> Result<String, String> {
        let user = self
            .users
            .find_by_id(account_id)
            .ok_or_else(|| "unknown account".to_string())?;
        let claims = user.claims();

        let mut payload = JwtPayload::new();
        payload.set_issuer(&self.config.issuer);
        payload.set_subject(&claims.sub);
        payload.set_audience(vec![client_id]);
        let now = SystemTime::now();
        let exp = now + Duration::from_secs(TTL_ID);
        payload.set_issued_at(&now);
        payload.set_expires_at(&exp);
        let _ = UNIX_EPOCH; // keep import used if needed
        if let Some(n) = nonce {
            payload
                .set_claim("nonce", Some(JoseValue::String(n.to_string())))
                .map_err(|e| e.to_string())?;
        }
        payload
            .set_claim("name", Some(JoseValue::String(claims.name.clone())))
            .map_err(|e| e.to_string())?;
        payload
            .set_claim(
                "preferred_username",
                Some(JoseValue::String(claims.preferred_username.clone())),
            )
            .map_err(|e| e.to_string())?;
        if let Some(email) = claims.email {
            payload
                .set_claim("email", Some(JoseValue::String(email)))
                .map_err(|e| e.to_string())?;
        }
        payload
            .set_claim(
                "email_verified",
                Some(JoseValue::Bool(claims.email_verified)),
            )
            .map_err(|e| e.to_string())?;

        let mut header = JwsHeader::new();
        header.set_token_type("JWT");
        if let Some(kid) = self.signing_jwk.key_id() {
            header.set_key_id(kid);
        }

        let signer = RS256
            .signer_from_jwk(&self.signing_jwk)
            .map_err(|e| e.to_string())?;
        jwt::encode_with_signer(&payload, &header, &signer).map_err(|e| e.to_string())
    }
}

impl Store {
    fn revoke_grants(&mut self, session_id: &str, client_id: Option<&str>) {
        let matches =
            |sid: &str, cid: &str| sid == session_id && client_id.is_none_or(|c| c == cid);
        self.codes
            .retain(|_, c| !matches(&c.session_id, &c.client_id));
        self.access_tokens
            .retain(|_, t| !matches(&t.session_id, &t.client_id));
    }

    fn reassign_grants(&mut self, from: &str, to: &str) {
        for c in self.codes.values_mut().filter(|c| c.session_id == from) {
            c.session_id = to.to_string();
        }
        for t in self
            .access_tokens
            .values_mut()
            .filter(|t| t.session_id == from)
        {
            t.session_id = to.to_string();
        }
    }

    /// Drop expired entries so long-running processes do not grow unbounded.
    fn prune(&mut self, now: Instant) {
        self.interactions.retain(|_, i| i.expires_at >= now);
        self.codes.retain(|_, c| c.expires_at >= now);
        self.access_tokens.retain(|_, t| t.expires_at >= now);
        self.sessions.retain(|_, s| s.expires_at >= now);
    }
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn expires_in(secs: u64) -> Instant {
    Instant::now() + Duration::from_secs(secs)
}
