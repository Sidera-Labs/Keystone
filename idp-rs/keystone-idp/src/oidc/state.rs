//! In-memory OIDC runtime. Secrets stay off HTTP `Config` Debug surface.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use josekit::jwk::Jwk;
use josekit::jws::RS256;
use josekit::jws::JwsHeader;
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
    pub fn from_env() -> Self {
        Self {
            client_id: std::env::var("DEMO_CLIENT_ID")
                .unwrap_or_else(|_| "keystone-demo".into()),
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
    pub expires_at: Instant,
}

#[derive(Clone)]
pub struct AccessTokenRecord {
    pub token: String,
    pub account_id: String,
    pub client_id: String,
    pub scope: String,
    pub expires_at: Instant,
}

struct Store {
    interactions: HashMap<String, Interaction>,
    codes: HashMap<String, AuthCode>,
    access_tokens: HashMap<String, AccessTokenRecord>,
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

    pub fn put_access_token(&self, token: AccessTokenRecord) {
        let mut store = self.store.lock().expect("store lock");
        store.access_tokens.insert(token.token.clone(), token);
    }

    pub fn get_access_token(&self, token: &str) -> Option<AccessTokenRecord> {
        let store = self.store.lock().expect("store lock");
        let item = store.access_tokens.get(token)?.clone();
        if item.expires_at < Instant::now() {
            return None;
        }
        Some(item)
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

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn expires_in(secs: u64) -> Instant {
    Instant::now() + Duration::from_secs(secs)
}
