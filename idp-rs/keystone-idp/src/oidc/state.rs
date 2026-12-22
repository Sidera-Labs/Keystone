//! OIDC runtime: config, keys, users, and provider state (persisted through
//! `store::StateDb`). Secrets stay off HTTP `Config` Debug surface.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use josekit::jwk::Jwk;
use josekit::jws::JwsHeader;
use josekit::jws::RS256;
use josekit::jwt::{self, JwtPayload};
use josekit::Value as JoseValue;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::store::{now_ms, Kind, StateDb, StoreResult};

use crate::audit;
use crate::config::Config;
use crate::keys::{
    now_unix_secs, public_jwks_document_at, write_signing_jwks_atomic, JwksDocument, KeyMaterial,
    RotationOutcome,
};
use crate::throttle::Throttle;
use crate::users::{UserClaims, UserStore};

pub const TTL_ACCESS: u64 = 3600;
pub const TTL_ID: u64 = 3600;
pub const TTL_CODE: u64 = 600;
/// Client IPs tracked by the `/auth` rate limit at once.
pub const AUTH_RATE_MAX_IPS: usize = 10_000;
pub const TTL_SESSION: u64 = 14 * 24 * 60 * 60;
/// Minimum interval between DB writes when updating a session's `last_active_at`.
pub const SESSION_TOUCH_INTERVAL_MS: u64 = 60_000;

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

#[derive(Clone, Serialize, Deserialize)]
pub struct Interaction {
    pub uid: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// PKCE S256 challenge from `/auth`; the code minted for this request is bound to it.
    #[serde(default)]
    pub code_challenge: String,
    /// Random value also set as a cookie on the browser that started `/auth`.
    /// Knowing the uid alone is not enough to finish someone else's sign-in.
    pub binding: String,
    /// Epoch milliseconds.
    pub expires_at: u64,
    /// Set after password verification when the user has MFA enabled and must
    /// complete `/interaction/{uid}/mfa` before a session/code is issued (#2).
    #[serde(default)]
    pub pending_account_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub account_id: String,
    pub scope: String,
    pub nonce: Option<String>,
    /// PKCE S256 challenge copied from the interaction. Empty (a code stored
    /// before PKCE was enforced) never verifies.
    #[serde(default)]
    pub code_challenge: String,
    /// IdP session the code was issued under; logout revokes by it.
    pub session_id: String,
    /// Authentication Methods References (RFC 8176) from the authenticating session.
    #[serde(default)]
    pub amr: Vec<String>,
    /// Authentication Context Class Reference when MFA was completed.
    #[serde(default)]
    pub acr: Option<String>,
    /// Epoch milliseconds.
    pub expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccessTokenRecord {
    pub token: String,
    pub account_id: String,
    pub client_id: String,
    pub scope: String,
    pub session_id: String,
    /// Epoch milliseconds.
    pub expires_at: u64,
}

/// Signed-in browser at the IdP (oidc-provider `Session`). The id is a random
/// 256-bit value held only in an HttpOnly cookie and this map.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub account_id: String,
    /// Absolute expiry (epoch milliseconds). Never extended by activity.
    pub expires_at: u64,
    /// Last activity time (epoch milliseconds) for idle timeout (#9).
    #[serde(default)]
    pub last_active_at: u64,
    /// Pending RP-initiated logout awaiting confirmation.
    pub logout: Option<LogoutRequest>,
    /// Authentication Methods References (RFC 8176) used to establish this session.
    #[serde(default)]
    pub amr: Vec<String>,
    /// Authentication Context Class Reference when MFA was completed.
    #[serde(default)]
    pub acr: Option<String>,
}

/// Short-lived pending TOTP enrollment bound to an active session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingTotpEnrollment {
    pub id: String,
    pub account_id: String,
    pub session_id: String,
    /// AES-256-GCM encrypted TOTP secret (never plaintext).
    pub secret_enc: String,
    pub expires_at: u64,
}

/// Short-lived one-time recovery-code display record bound to an active session.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingRecoveryView {
    pub id: String,
    pub account_id: String,
    pub session_id: String,
    /// AES-256-GCM encrypted JSON array of plaintext recovery codes.
    pub codes_enc: String,
    pub is_regeneration: bool,
    pub expires_at: u64,
}

/// Short-lived pending MFA challenge for direct `/account/login` sign-in.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingAccountMfa {
    pub id: String,
    pub account_id: String,
    pub binding: String,
    pub expires_at: u64,
}

/// Short-lived single-use WebAuthn ceremony challenge (#2).
#[derive(Clone, Serialize, Deserialize)]
pub struct WebAuthnChallengeRecord {
    pub id: String,
    pub challenge: String,
    pub account_id: String,
    /// Bound to session_id (registration) or interaction_uid/account_mfa_id (auth).
    pub scope_id: String,
    /// `"register"` or `"auth"`.
    pub purpose: String,
    pub expires_at: u64,
}

/// Result of looking up an IdP session by cookie value (#9).
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum SessionLookup {
    /// No session cookie or unknown session id.
    None,
    /// Active session within both idle timeout and absolute 14-day lifetime.
    Active(Session),
    /// Session existed but exceeded idle timeout or absolute lifetime; its row
    /// has been deleted and callers should clear `ks_session`.
    Expired,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LogoutRequest {
    /// Anti-forgery value echoed by the confirm form (oidc-provider `xsrf`).
    pub secret: String,
    pub client_id: Option<String>,
    pub state: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
}

struct SigningKeys {
    jwks: JwksDocument,
    signing_jwk: Jwk,
}

pub struct OidcRuntime {
    pub config: Config,
    pub client: ClientConfig,
    users: RwLock<UserStore>,
    /// One-time code for first-run setup; `Some` only while there are no users.
    setup_code: Mutex<Option<String>>,
    /// Client addresses that count as "this machine" for first-run setup and
    /// local-only admin endpoints.
    local_ips: Vec<IpAddr>,
    jwks_path: PathBuf,
    signing: RwLock<SigningKeys>,
    store: Mutex<StateDb>,
    /// In-flight reservations; tallies live in `store`. Lock order: this,
    /// then `store`.
    throttle: Mutex<Throttle>,
    /// Per-IP `/auth` rate limit, in memory (#105).
    auth_rate: Mutex<crate::auth_rate::AuthRateLimit>,
    /// Per-install 32-byte key for encrypting TOTP secrets and hashing recovery codes (#2).
    mfa_key: [u8; 32],
}

impl std::fmt::Debug for OidcRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcRuntime")
            .field("issuer", &self.config.issuer)
            .field("client", &self.client)
            .field("users", &self.users)
            .field("local_ips", &self.local_ips)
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
        store: StateDb,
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
        // Validate public JWKS conversion at boot.
        let _ = public_jwks_document_at(&keys.jwks, now_unix_secs()).map_err(|e| e.to_string())?;
        let jwks_path = keys.jwks_path;
        let signing = RwLock::new(SigningKeys {
            jwks: keys.jwks,
            signing_jwk,
        });
        let setup_code = users.is_empty().then(new_setup_code);
        let local_ips = local_addresses(config.setup_trust_gateway);
        let auth_rate = crate::auth_rate::AuthRateLimit::new(
            config.auth_rate_limit,
            config.auth_rate_window_secs,
            AUTH_RATE_MAX_IPS,
        );
        let throttle = Throttle::with_secret(keys.throttle_key);
        if let Err(err) = throttle.migrate_plaintext(&store) {
            tracing::warn!(%err, "failed to migrate plaintext login_throttle rows");
        }
        Ok(Self {
            config,
            client,
            users: RwLock::new(users),
            setup_code: Mutex::new(setup_code),
            local_ips,
            jwks_path,
            signing,
            store: Mutex::new(store),
            throttle: Mutex::new(throttle),
            auth_rate: Mutex::new(auth_rate),
            mfa_key: keys.mfa_key,
        })
    }

    /// Secure cookies only under HTTPS: a browser drops a Secure cookie on
    /// plain HTTP, which would break the loopback profile (JS parity).
    pub fn secure_cookies(&self) -> bool {
        self.config.issuer_is_https()
    }

    /// Public JWKS document (active key + non-expired overlap keys, private
    /// material stripped).
    pub fn public_jwks(&self) -> serde_json::Value {
        self.public_jwks_at(now_unix_secs())
    }

    pub fn public_jwks_at(&self, now_secs: u64) -> serde_json::Value {
        let guard = self.signing.read().expect("signing lock");
        public_jwks_document_at(&guard.jwks, now_secs)
            .unwrap_or_else(|_| serde_json::json!({ "keys": [] }))
    }

    /// Rotate the active RS256 signing key in place and persist `jwks.json`
    /// atomically with mode `0600` (#3).
    pub fn rotate_signing_key(
        &self,
        overlap_secs: Option<u64>,
        source: &str,
    ) -> Result<RotationOutcome, String> {
        let overlap = overlap_secs.unwrap_or(self.config.key_overlap_secs);
        let now_secs = now_unix_secs();
        let mut guard = self.signing.write().expect("signing lock");
        let mut next_jwks = guard.jwks.clone();
        let outcome = next_jwks
            .rotate(overlap, now_secs)
            .map_err(|e| e.to_string())?;
        let new_private = next_jwks
            .keys
            .first()
            .ok_or_else(|| "rotated JWKS has no active key".to_string())?;
        let new_signing_jwk =
            Jwk::from_bytes(serde_json::to_vec(new_private).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        write_signing_jwks_atomic(&self.jwks_path, &next_jwks).map_err(|e| e.to_string())?;
        guard.jwks = next_jwks;
        guard.signing_jwk = new_signing_jwk;
        drop(guard);

        audit::emit_key_rotated(
            outcome.old_kid.as_deref(),
            &outcome.new_kid,
            overlap,
            source,
        );
        tracing::info!(
            old_kid = outcome.old_kid.as_deref().unwrap_or("none"),
            new_kid = %outcome.new_kid,
            overlap_secs = overlap,
            "rotated RS256 signing key"
        );
        Ok(outcome)
    }

    /// Prune retired keys from memory and `jwks.json`.
    pub fn prune_retired_keys(&self) -> usize {
        let now_secs = now_unix_secs();
        let mut guard = self.signing.write().expect("signing lock");
        let removed = guard.jwks.prune_retired(now_secs);
        if !removed.is_empty() {
            if let Err(err) = write_signing_jwks_atomic(&self.jwks_path, &guard.jwks) {
                tracing::warn!(%err, "failed to persist pruned jwks.json");
            } else {
                tracing::info!(
                    count = removed.len(),
                    "retired signing key(s) pruned from JWKS"
                );
            }
        }
        removed.len()
    }

    #[cfg(test)]
    pub fn set_key_retire_at_for_test(&self, kid: &str, retire_at: u64) {
        let mut guard = self.signing.write().expect("signing lock");
        for key in &mut guard.jwks.keys {
            if key.get("kid").and_then(|v| v.as_str()) == Some(kid) {
                if let Some(obj) = key.as_object_mut() {
                    obj.insert(
                        crate::keys::RETIRE_AT_FIELD.into(),
                        serde_json::Value::from(retire_at),
                    );
                }
            }
        }
    }

    fn users(&self) -> std::sync::RwLockReadGuard<'_, UserStore> {
        self.users.read().expect("users lock")
    }

    pub fn user_claims(&self, account_id: &str) -> Option<UserClaims> {
        self.users().find_by_id(account_id).map(|u| u.claims())
    }

    /// Account id for a username/password pair. CPU-bound (bcrypt): call from
    /// a blocking task.
    pub fn verify_user(&self, username: &str, password: &str) -> Option<String> {
        self.users()
            .verify_user(username, password)
            .map(|u| u.id.clone())
    }

    /// False until the first user exists (first-run setup, #6/#7).
    pub fn is_configured(&self) -> bool {
        !self.users().is_empty()
    }

    pub fn users_path(&self) -> PathBuf {
        self.users().source_path.clone()
    }

    /// The live setup code, for the boot banner. None once configured.
    pub fn setup_code(&self) -> Option<String> {
        self.setup_code.lock().expect("setup lock").clone()
    }

    /// Constant-time check; spaces, dashes and case are ignored.
    pub fn setup_code_matches(&self, provided: &str) -> bool {
        let guard = self.setup_code.lock().expect("setup lock");
        let Some(code) = guard.as_deref() else {
            return false;
        };
        crate::cookies::tokens_match(&normalize_setup_code(code), &normalize_setup_code(provided))
    }

    /// Take the code if `provided` matches: only one submission can commit.
    pub fn claim_setup_code(&self, provided: &str) -> Option<String> {
        let mut guard = self.setup_code.lock().expect("setup lock");
        let matches = guard.as_deref().is_some_and(|code| {
            crate::cookies::tokens_match(
                &normalize_setup_code(code),
                &normalize_setup_code(provided),
            )
        });
        if matches {
            guard.take()
        } else {
            None
        }
    }

    /// Put a claimed code back after a failed write, so setup can be retried.
    pub fn restore_setup_code(&self, code: String) {
        let mut guard = self.setup_code.lock().expect("setup lock");
        if guard.is_none() && !self.is_configured() {
            *guard = Some(code);
        }
    }

    /// Swap in the newly written users and retire the setup code for good.
    pub fn finish_setup(&self, users: UserStore) {
        *self.users.write().expect("users lock") = users;
        *self.setup_code.lock().expect("setup lock") = None;
    }

    /// Whether a client address counts as this machine (loopback, plus the
    /// container's gateway when `KEYSTONE_SETUP_TRUST_GATEWAY` is set).
    /// `/setup` passes the TCP peer here, never a forwarded header.
    pub fn is_local(&self, ip: Option<IpAddr>) -> bool {
        ip.map(crate::proxy::normalize)
            .is_some_and(|ip| ip.is_loopback() || self.local_ips.contains(&ip))
    }

    /// Extra `/setup` allowlist entries (the default gateway when that flag
    /// is on). Test-only: production callers use [`Self::is_local`].
    #[cfg(test)]
    pub fn local_setup_ips(&self) -> &[IpAddr] {
        &self.local_ips
    }

    fn db(&self) -> std::sync::MutexGuard<'_, StateDb> {
        self.store.lock().expect("store lock")
    }

    pub fn put_interaction(&self, i: Interaction) -> StoreResult<()> {
        self.db().put(
            Kind::Interaction,
            &i.uid,
            &i,
            None,
            Some(&i.client_id),
            i.expires_at,
        )
    }

    pub fn take_interaction(&self, uid: &str) -> StoreResult<Option<Interaction>> {
        self.db().take(Kind::Interaction, uid)
    }

    #[cfg(test)]
    pub fn set_interaction_expiry_for_test(&self, expires_at: u64) {
        self.db().set_interaction_expiry_for_test(expires_at)
    }

    #[cfg(test)]
    pub fn count_interactions_for_test(&self) -> usize {
        self.db().count_kind(crate::oidc::store::Kind::Interaction)
    }

    pub fn get_interaction(&self, uid: &str) -> Option<Interaction> {
        self.db().get(Kind::Interaction, uid)
    }

    pub fn put_code(&self, c: AuthCode) -> StoreResult<()> {
        self.db().put(
            Kind::Code,
            &c.code,
            &c,
            Some(&c.session_id),
            Some(&c.client_id),
            c.expires_at,
        )
    }

    pub fn take_code(&self, code: &str) -> StoreResult<Option<AuthCode>> {
        self.db().take(Kind::Code, code)
    }

    /// Store an access token only if its IdP session still exists, under the
    /// same lock logout revokes with. A logout racing the token exchange makes
    /// this return false instead of minting a token for a dead session.
    pub fn issue_access_token(&self, t: AccessTokenRecord) -> StoreResult<bool> {
        let db = self.db();
        if db.get::<Session>(Kind::Session, &t.session_id).is_none() {
            return Ok(false);
        }
        db.put(
            Kind::AccessToken,
            &t.token,
            &t,
            Some(&t.session_id),
            Some(&t.client_id),
            t.expires_at,
        )?;
        Ok(true)
    }

    pub fn get_access_token(&self, token: &str) -> Option<AccessTokenRecord> {
        self.db().get(Kind::AccessToken, token)
    }

    /// Start a fresh IdP session (never reuse an id across logins: no fixation).
    pub fn create_session(&self, account_id: &str) -> StoreResult<Session> {
        self.replace_session(None, account_id)
    }

    /// Live session whose account still exists (not idle- or absolute-expired).
    pub fn get_session(&self, id: &str) -> Option<Session> {
        match self.lookup_session(id) {
            SessionLookup::Active(session) => Some(session),
            SessionLookup::None | SessionLookup::Expired => None,
        }
    }

    /// Look up a session at the current wall-clock time, deleting expired rows (#9).
    pub fn lookup_session(&self, id: &str) -> SessionLookup {
        self.lookup_session_at(id, now_ms())
    }

    /// Look up a session at `now` (epoch ms). If it exceeded either the idle
    /// timeout (`KEYSTONE_SESSION_IDLE_SECS`) or the 14-day absolute cap,
    /// delete its row (leaving already-issued access tokens to their own
    /// expiry) and return `SessionLookup::Expired`.
    pub fn lookup_session_at(&self, id: &str, now: u64) -> SessionLookup {
        if id.is_empty() {
            return SessionLookup::None;
        }
        let db = self.db();
        let Some(session) = db.get_raw::<Session>(Kind::Session, id) else {
            return SessionLookup::None;
        };
        let idle_ms = self.config.session_idle_secs.saturating_mul(1000);
        let last_active = if session.last_active_at == 0 {
            session.expires_at.saturating_sub(TTL_SESSION * 1000)
        } else {
            session.last_active_at
        };
        if now >= session.expires_at || now.saturating_sub(last_active) > idle_ms {
            let _ = db.delete(Kind::Session, &session.id);
            return SessionLookup::Expired;
        }
        drop(db);
        if self.user_claims(&session.account_id).is_none() {
            return SessionLookup::None;
        }
        SessionLookup::Active(session)
    }

    /// Record session activity (sliding idle clock), writing to the DB at most
    /// once per minute per session and never extending `expires_at` (#9).
    /// Returns `true` if a DB write was performed.
    pub fn touch_session(&self, session: &mut Session) -> bool {
        self.touch_session_at(session, now_ms())
    }

    pub fn touch_session_at(&self, session: &mut Session, now: u64) -> bool {
        if now >= session.expires_at {
            return false;
        }
        if session.last_active_at != 0
            && now.saturating_sub(session.last_active_at) < SESSION_TOUCH_INTERVAL_MS
        {
            return false;
        }
        session.last_active_at = now;
        self.db()
            .put(
                Kind::Session,
                &session.id,
                session,
                None,
                None,
                session.expires_at,
            )
            .is_ok()
    }

    /// Sign-in: a fresh session replaces whatever this browser had, in one
    /// transaction. Re-authenticating as the same account keeps its codes and
    /// tokens, now under the new session so a later logout still revokes
    /// them; signing in as someone else revokes the previous account's.
    pub fn replace_session(
        &self,
        previous: Option<&Session>,
        account_id: &str,
    ) -> StoreResult<Session> {
        self.replace_session_with_auth(previous, account_id, vec!["pwd".to_string()], None)
    }

    pub fn replace_session_with_auth(
        &self,
        previous: Option<&Session>,
        account_id: &str,
        amr: Vec<String>,
        acr: Option<String>,
    ) -> StoreResult<Session> {
        let now = now_ms();
        let session = Session {
            id: random_token(),
            account_id: account_id.to_string(),
            expires_at: now + TTL_SESSION * 1000,
            last_active_at: now,
            logout: None,
            amr,
            acr,
        };
        let db = self.db();
        db.prune();
        db.atomic(|db| {
            db.put(
                Kind::Session,
                &session.id,
                &session,
                None,
                None,
                session.expires_at,
            )?;
            if let Some(old) = previous {
                if old.account_id == account_id {
                    db.reassign_grants(&old.id, &session.id)?;
                } else {
                    db.revoke_grants(&old.id, None)?;
                }
                db.delete(Kind::Session, &old.id)?;
            }
            Ok(())
        })?;
        Ok(session)
    }

    /// Full logout: the session and every code and token issued under it go
    /// together, or nothing changes.
    pub fn end_session(&self, id: &str) -> StoreResult<()> {
        self.db().atomic(|db| {
            db.revoke_grants(id, None)?;
            db.delete(Kind::Session, id)
        })
    }

    pub fn destroy_session(&self, id: &str) -> StoreResult<()> {
        self.db().delete(Kind::Session, id)
    }

    /// Ok(false) when the session is gone.
    pub fn set_logout_request(
        &self,
        session_id: &str,
        request: LogoutRequest,
    ) -> StoreResult<bool> {
        let db = self.db();
        let Some(mut session) = db.get::<Session>(Kind::Session, session_id) else {
            return Ok(false);
        };
        session.logout = Some(request);
        db.put(
            Kind::Session,
            session_id,
            &session,
            None,
            None,
            session.expires_at,
        )?;
        Ok(true)
    }

    /// One-shot: a confirm form can be submitted once.
    pub fn take_logout_request(&self, session_id: &str) -> StoreResult<Option<LogoutRequest>> {
        let db = self.db();
        let Some(mut session) = db.get::<Session>(Kind::Session, session_id) else {
            return Ok(None);
        };
        let Some(request) = session.logout.take() else {
            return Ok(None);
        };
        db.put(
            Kind::Session,
            session_id,
            &session,
            None,
            None,
            session.expires_at,
        )?;
        Ok(Some(request))
    }

    /// Give a session a new id, keeping its sign-in (oidc-provider
    /// `resetIdentifier` after a single-client logout).
    pub fn rotate_session_id(&self, old_id: &str) -> StoreResult<Option<Session>> {
        let db = self.db();
        let Some(mut session) = db.get::<Session>(Kind::Session, old_id) else {
            return Ok(None);
        };
        session.id = random_token();
        db.atomic(|db| {
            db.rekey(Kind::Session, old_id, &session.id, &session)?;
            // Other clients' codes and tokens follow the session to its new id.
            db.reassign_grants(old_id, &session.id)
        })?;
        Ok(Some(session))
    }

    /// Revoke codes and access tokens issued under a session, for one client
    /// or (None) all of them.
    pub fn revoke_session_grants(
        &self,
        session_id: &str,
        client_id: Option<&str>,
    ) -> StoreResult<()> {
        self.db().revoke_grants(session_id, client_id)
    }

    /// RFC 7009: drop the token if it belongs to `client_id`; silent otherwise.
    pub fn revoke_access_token(&self, token: &str, client_id: &str) -> StoreResult<()> {
        let db = self.db();
        if db
            .get::<AccessTokenRecord>(Kind::AccessToken, token)
            .is_some_and(|t| t.client_id == client_id)
        {
            db.delete(Kind::AccessToken, token)?;
        }
        Ok(())
    }

    /// Tests: make every later state write fail (full or read-only disk).
    #[cfg(test)]
    pub fn refuse_writes(&self) {
        self.db().refuse_writes();
    }

    /// Tests: fill the login throttle with `n` live locks.
    #[cfg(test)]
    pub fn fill_throttle_with_locks(&self, n: usize) {
        let db = self.db();
        let until = Some(now_ms() + 15 * 60_000);
        db.atomic(|db| {
            (0..n).try_for_each(|i| {
                db.throttle_put(
                    &format!("user:flood-{i}"),
                    crate::oidc::store::ThrottleRow {
                        failures: 0,
                        updated_at: now_ms(),
                        locked_until: until,
                    },
                )
            })
        })
        .unwrap();
    }

    #[cfg(test)]
    pub fn save_session_for_test(&self, session: &Session) {
        self.db()
            .put(
                Kind::Session,
                &session.id,
                session,
                None,
                None,
                session.expires_at,
            )
            .unwrap();
    }

    /// Tests: fail writes to one table only (see `StateDb::refuse_table_writes`).
    #[cfg(test)]
    pub fn refuse_table_writes(&self, table: &str) {
        self.db().refuse_table_writes(table);
    }

    /// Drop expired state and retired signing keys. Safe to call on a timer.
    pub fn prune_expired(&self) -> usize {
        let throttle = self.throttle.lock().expect("throttle lock");
        let db = self.db();
        let rows = db.prune() + throttle.prune(&db, now_ms()).unwrap_or(0);
        drop(db);
        drop(throttle);
        rows + self.prune_retired_keys()
    }

    /// Reserve a login attempt before the password check (see
    /// [`Throttle::begin`]). `Err(retry_after_secs)` when throttled, or when
    /// the throttle store is unavailable (fails closed).
    pub fn throttle_begin(&self, keys: &[String]) -> Result<(), u64> {
        let mut throttle = self.throttle.lock().expect("throttle lock");
        throttle.begin(&self.db(), keys, now_ms())
    }

    /// Release a reservation and record its outcome. Returns
    /// `Some(lockout_secs)` if this failure triggered a new lockout/cooldown.
    pub fn throttle_finish(&self, keys: &[String], succeeded: bool) -> Option<u64> {
        let mut throttle = self.throttle.lock().expect("throttle lock");
        throttle.finish(&self.db(), keys, now_ms(), succeeded)
    }

    /// Whether any key is locked; `Err(retry_after_secs)` if so.
    pub fn throttle_check(&self, keys: &[String]) -> Result<(), u64> {
        let throttle = self.throttle.lock().expect("throttle lock");
        throttle.check(&self.db(), keys, now_ms())
    }

    /// Count a failure. A store error is logged and closes the throttle for a
    /// while (fail closed). Returns `Some(lockout_secs)` if a lock was triggered.
    pub fn throttle_record_failure(&self, keys: &[String]) -> Option<u64> {
        let mut throttle = self.throttle.lock().expect("throttle lock");
        throttle
            .record_failure(&self.db(), keys, now_ms())
            .ok()
            .flatten()
    }

    /// Current active signing `kid`.
    pub fn signing_kid(&self) -> String {
        let guard = self.signing.read().expect("signing lock");
        guard.signing_jwk.key_id().unwrap_or("unknown").to_string()
    }

    /// Clear unlocked tallies after a success.
    pub fn throttle_reset(&self, keys: &[String]) {
        let throttle = self.throttle.lock().expect("throttle lock");
        let _ = throttle.reset(&self.db(), keys, now_ms());
    }

    /// Audience of an ID token we signed (checks active and non-retired overlap
    /// keys by `kid`). Expiry is not checked: a logout hint is commonly an
    /// expired ID token (oidc-provider accepts those too).
    pub fn id_token_hint_audience(&self, hint: &str) -> Result<String, &'static str> {
        let header = jwt::decode_header(hint).map_err(|_| "could not decode id_token_hint")?;
        let hint_kid = header.claim("kid").and_then(|v| v.as_str());
        let jwks = self.public_jwks();
        let keys = jwks
            .get("keys")
            .and_then(|k| k.as_array())
            .ok_or("could not validate id_token_hint")?;
        let jwk_value = match hint_kid {
            Some(kid) => keys
                .iter()
                .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid))
                .ok_or("could not validate id_token_hint")?,
            None => keys.first().ok_or("could not validate id_token_hint")?,
        };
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
        self.mint_id_token_with_auth(account_id, client_id, nonce, &[], None)
    }

    pub fn mint_id_token_with_auth(
        &self,
        account_id: &str,
        client_id: &str,
        nonce: Option<&str>,
        amr: &[String],
        acr: Option<&str>,
    ) -> Result<String, String> {
        let claims = self
            .user_claims(account_id)
            .ok_or_else(|| "unknown account".to_string())?;

        let mut payload = JwtPayload::new();
        payload.set_issuer(&self.config.issuer);
        payload.set_subject(&claims.sub);
        payload.set_audience(vec![client_id]);
        let now = SystemTime::now();
        let exp = now + Duration::from_secs(TTL_ID);
        payload.set_issued_at(&now);
        payload.set_expires_at(&exp);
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
        if !amr.is_empty() {
            let amr_vals: Vec<JoseValue> =
                amr.iter().map(|m| JoseValue::String(m.clone())).collect();
            payload
                .set_claim("amr", Some(JoseValue::Array(amr_vals)))
                .map_err(|e| e.to_string())?;
        }
        if let Some(acr_val) = acr {
            payload
                .set_claim("acr", Some(JoseValue::String(acr_val.to_string())))
                .map_err(|e| e.to_string())?;
        }

        let signing_jwk = {
            let guard = self.signing.read().expect("signing lock");
            guard.signing_jwk.clone()
        };
        let mut header = JwsHeader::new();
        header.set_token_type("JWT");
        if let Some(kid) = signing_jwk.key_id() {
            header.set_key_id(kid);
        }

        let signer = RS256
            .signer_from_jwk(&signing_jwk)
            .map_err(|e| e.to_string())?;
        jwt::encode_with_signer(&payload, &header, &signer).map_err(|e| e.to_string())
    }
    // --- MFA (TOTP + recovery codes, #2) ---

    pub fn user_has_totp(&self, account_id: &str) -> StoreResult<bool> {
        self.db().mfa_totp_is_enabled(account_id)
    }

    pub fn user_has_webauthn(&self, account_id: &str) -> StoreResult<bool> {
        self.db().webauthn_has_any(account_id)
    }

    pub fn user_has_mfa(&self, account_id: &str) -> StoreResult<bool> {
        let db = self.db();
        Ok(db.mfa_totp_is_enabled(account_id)? || db.webauthn_has_any(account_id)?)
    }

    pub fn relying_party(&self) -> Result<crate::webauthn::RelyingParty, String> {
        crate::webauthn::RelyingParty::from_issuer(&self.config.issuer)
    }

    pub fn webauthn_credentials(
        &self,
        account_id: &str,
    ) -> StoreResult<Vec<crate::webauthn::WebAuthnCredential>> {
        self.db().webauthn_list_for_account(account_id)
    }

    pub fn webauthn_create_challenge(
        &self,
        account_id: &str,
        scope_id: &str,
        purpose: &str,
    ) -> StoreResult<WebAuthnChallengeRecord> {
        let record = WebAuthnChallengeRecord {
            id: random_token(),
            challenge: random_token(),
            account_id: account_id.to_string(),
            scope_id: scope_id.to_string(),
            purpose: purpose.to_string(),
            expires_at: expires_in(300),
        };
        self.db().put(
            Kind::WebAuthnChallenge,
            &record.id,
            &record,
            None,
            None,
            record.expires_at,
        )?;
        Ok(record)
    }

    pub fn webauthn_take_challenge(
        &self,
        id: &str,
    ) -> StoreResult<Option<WebAuthnChallengeRecord>> {
        self.db().take(Kind::WebAuthnChallenge, id)
    }

    pub fn webauthn_register_credential(
        &self,
        account_id: &str,
        label: &str,
        verified: crate::webauthn::VerifiedRegistration,
    ) -> StoreResult<crate::webauthn::WebAuthnCredential> {
        let clean_label = label.trim();
        let label = if clean_label.is_empty() {
            "Security key".to_string()
        } else {
            clean_label.chars().take(64).collect()
        };
        let cred = crate::webauthn::WebAuthnCredential {
            credential_id: verified.credential_id,
            account_id: account_id.to_string(),
            label,
            alg: verified.alg,
            public_key_der: verified.public_key_der,
            sign_count: verified.sign_count,
            created_at: now_ms(),
            last_used_at: None,
        };
        self.db().webauthn_insert(&cred)?;
        Ok(cred)
    }

    pub fn webauthn_verify_assertion(
        &self,
        account_id: &str,
        credential_id: &str,
        expected_challenge: &str,
        client_data_b64url: &str,
        authenticator_data_b64url: &str,
        signature_b64url: &str,
    ) -> Result<bool, String> {
        let rp = self.relying_party()?;
        let db = self.db();
        let Some(cred) = db
            .webauthn_get(account_id, credential_id)
            .map_err(|e| e.to_string())?
        else {
            return Ok(false);
        };
        let new_sign_count = match crate::webauthn::verify_authentication(
            &rp,
            expected_challenge,
            &cred,
            client_data_b64url,
            authenticator_data_b64url,
            signature_b64url,
        ) {
            Ok(cnt) => cnt,
            Err(_) => return Ok(false),
        };
        db.webauthn_update_sign_count(account_id, credential_id, new_sign_count, now_ms())
            .map_err(|e| e.to_string())
    }

    pub fn webauthn_delete_credential(
        &self,
        account_id: &str,
        credential_id: &str,
    ) -> StoreResult<bool> {
        self.db().webauthn_delete(account_id, credential_id)
    }

    pub fn verify_totp_for_user(&self, account_id: &str, code: &str) -> StoreResult<bool> {
        let db = self.db();
        let Some((secret_enc, last_used_step)) = db.mfa_totp_get(account_id)? else {
            return Ok(false);
        };
        let Ok(secret) = crate::mfa::decrypt_secret(&self.mfa_key, account_id, &secret_enc) else {
            return Ok(false);
        };
        let Some(matched_step) =
            crate::mfa::verify_totp_at(&secret, code, now_unix_secs(), last_used_step)
        else {
            return Ok(false);
        };
        db.mfa_totp_mark_step(account_id, matched_step)
    }

    pub fn verify_recovery_code_for_user(&self, account_id: &str, code: &str) -> StoreResult<bool> {
        let hash = crate::mfa::hash_recovery_code(&self.mfa_key, account_id, code);
        self.db().mfa_recovery_consume(account_id, &hash)
    }

    pub fn start_totp_enrollment(
        &self,
        session_id: &str,
        account_id: &str,
    ) -> StoreResult<PendingTotpEnrollment> {
        let secret = crate::mfa::generate_totp_secret();
        let secret_enc = crate::mfa::encrypt_secret(&self.mfa_key, account_id, &secret)
            .map_err(super::store::StoreError)?;
        let enrollment = PendingTotpEnrollment {
            id: random_token(),
            account_id: account_id.to_string(),
            session_id: session_id.to_string(),
            secret_enc,
            expires_at: expires_in(600),
        };
        self.db().put(
            Kind::MfaEnrollment,
            &enrollment.id,
            &enrollment,
            Some(session_id),
            None,
            enrollment.expires_at,
        )?;
        Ok(enrollment)
    }

    pub fn get_totp_enrollment(&self, id: &str) -> Option<PendingTotpEnrollment> {
        self.db().get(Kind::MfaEnrollment, id)
    }

    pub fn decrypt_totp_secret(
        &self,
        account_id: &str,
        secret_enc: &str,
    ) -> Result<Vec<u8>, String> {
        crate::mfa::decrypt_secret(&self.mfa_key, account_id, secret_enc)
    }

    /// Verify the user's first TOTP code against a pending enrollment, enable
    /// TOTP atomically with `last_used_step` set (preventing replay of the
    /// enrollment code), and generate 10 hashed single-use recovery codes.
    pub fn complete_totp_enrollment(
        &self,
        session_id: &str,
        account_id: &str,
        enrollment_id: &str,
        code: &str,
    ) -> StoreResult<Option<PendingRecoveryView>> {
        let db = self.db();
        let Some(enrollment) = db.get::<PendingTotpEnrollment>(Kind::MfaEnrollment, enrollment_id)
        else {
            return Ok(None);
        };
        if enrollment.session_id != session_id || enrollment.account_id != account_id {
            return Ok(None);
        }
        let Ok(secret) =
            crate::mfa::decrypt_secret(&self.mfa_key, account_id, &enrollment.secret_enc)
        else {
            return Ok(None);
        };
        let Some(step) = crate::mfa::verify_totp_at(&secret, code, now_unix_secs(), None) else {
            return Ok(None);
        };

        let recovery_codes = crate::mfa::generate_recovery_codes();
        let hashes: Vec<String> = recovery_codes
            .iter()
            .map(|c| crate::mfa::hash_recovery_code(&self.mfa_key, account_id, c))
            .collect();
        let codes_json = serde_json::to_vec(&recovery_codes)
            .map_err(|e| super::store::StoreError(e.to_string()))?;
        let codes_enc = crate::mfa::encrypt_secret(&self.mfa_key, account_id, &codes_json)
            .map_err(super::store::StoreError)?;
        let view = PendingRecoveryView {
            id: random_token(),
            account_id: account_id.to_string(),
            session_id: session_id.to_string(),
            codes_enc,
            is_regeneration: false,
            expires_at: expires_in(300),
        };
        let now = now_ms();
        db.mfa_totp_set(account_id, &enrollment.secret_enc, Some(step), now)?;
        db.mfa_recovery_replace(account_id, &hashes, now)?;
        db.delete(Kind::MfaEnrollment, enrollment_id)?;
        db.put(
            Kind::MfaRecoveryView,
            &view.id,
            &view,
            Some(session_id),
            None,
            view.expires_at,
        )?;
        Ok(Some(view))
    }

    pub fn regenerate_recovery_codes(
        &self,
        session_id: &str,
        account_id: &str,
    ) -> StoreResult<PendingRecoveryView> {
        let recovery_codes = crate::mfa::generate_recovery_codes();
        let hashes: Vec<String> = recovery_codes
            .iter()
            .map(|c| crate::mfa::hash_recovery_code(&self.mfa_key, account_id, c))
            .collect();
        let codes_json = serde_json::to_vec(&recovery_codes)
            .map_err(|e| super::store::StoreError(e.to_string()))?;
        let codes_enc = crate::mfa::encrypt_secret(&self.mfa_key, account_id, &codes_json)
            .map_err(super::store::StoreError)?;
        let view = PendingRecoveryView {
            id: random_token(),
            account_id: account_id.to_string(),
            session_id: session_id.to_string(),
            codes_enc,
            is_regeneration: true,
            expires_at: expires_in(300),
        };
        let db = self.db();
        db.mfa_recovery_replace(account_id, &hashes, now_ms())?;
        db.put(
            Kind::MfaRecoveryView,
            &view.id,
            &view,
            Some(session_id),
            None,
            view.expires_at,
        )?;
        Ok(view)
    }

    pub fn get_recovery_view(&self, id: &str) -> Option<PendingRecoveryView> {
        self.db().get(Kind::MfaRecoveryView, id)
    }

    pub fn take_recovery_view(&self, id: &str) -> StoreResult<Option<PendingRecoveryView>> {
        self.db().take(Kind::MfaRecoveryView, id)
    }

    pub fn decrypt_recovery_codes(
        &self,
        account_id: &str,
        codes_enc: &str,
    ) -> Result<Vec<String>, String> {
        let raw = crate::mfa::decrypt_secret(&self.mfa_key, account_id, codes_enc)?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    pub fn disable_totp_for_user(&self, account_id: &str) -> StoreResult<()> {
        let db = self.db();
        db.mfa_totp_delete(account_id)?;
        db.mfa_recovery_delete_all(account_id)?;
        Ok(())
    }

    pub fn recovery_code_count(&self, account_id: &str) -> StoreResult<usize> {
        self.db().mfa_recovery_count(account_id)
    }

    pub fn put_account_mfa(&self, pending: PendingAccountMfa) -> StoreResult<()> {
        let id = pending.id.clone();
        let exp = pending.expires_at;
        self.db()
            .put(Kind::AccountMfa, &id, &pending, None, None, exp)
    }

    pub fn get_account_mfa(&self, id: &str) -> Option<PendingAccountMfa> {
        self.db().get(Kind::AccountMfa, id)
    }

    pub fn take_account_mfa(&self, id: &str) -> StoreResult<Option<PendingAccountMfa>> {
        self.db().take(Kind::AccountMfa, id)
    }
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    crate::security::fill_random(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 12 characters from an alphabet without look-alikes (no 0/O, 1/I/L),
/// shown as XXXX-XXXX-XXXX: about 60 bits, behind a throttle.
fn new_setup_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let chars: Vec<char> = (0..12)
        .map(|_| {
            let mut word = [0u8; 4];
            crate::security::fill_random(&mut word);
            ALPHABET[(u32::from_le_bytes(word) as usize) % ALPHABET.len()] as char
        })
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn normalize_setup_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Inside a container, traffic through a published port arrives from the
/// network's gateway, never from 127.0.0.1. Compose publishes on the host's
/// loopback only, so it opts in to treating that gateway as local.
fn local_addresses(trust_gateway: bool) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if trust_gateway {
        if let Some(gw) = default_gateway() {
            tracing::info!(%gw, "first-run setup also accepts the container gateway");
            ips.push(IpAddr::V4(gw));
        }
    }
    ips
}

#[cfg(target_os = "linux")]
fn default_gateway() -> Option<std::net::Ipv4Addr> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_default_gateway(&routes)
}

#[cfg(not(target_os = "linux"))]
fn default_gateway() -> Option<std::net::Ipv4Addr> {
    None
}

/// `/proc/net/route`: the row with destination 00000000; gateway is
/// little-endian hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_default_gateway(routes: &str) -> Option<std::net::Ipv4Addr> {
    routes.lines().skip(1).find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.get(1) != Some(&"00000000") {
            return None;
        }
        let raw = u32::from_str_radix(cols.get(2)?, 16).ok()?;
        Some(std::net::Ipv4Addr::from(raw.to_le_bytes()))
    })
}

/// Expiry `secs` from now, in epoch milliseconds.
pub fn expires_in(secs: u64) -> u64 {
    now_ms() + secs * 1000
}

/// Outcome of storing a new pending sign-in from `/auth`.
pub enum NewInteraction {
    Stored,
    /// The global cap on live pending rows is reached.
    Full,
    StoreFailed,
}

impl OidcRuntime {
    /// Count one `/auth` request from client `ip` against the per-IP rate
    /// limit. `Err(retry_after_secs)` when over it.
    pub fn auth_rate_check(&self, ip: &str) -> Result<(), u64> {
        let mut limiter = self.auth_rate.lock().expect("auth rate lock");
        limiter.check(ip, now_ms())
    }

    /// Store a new pending sign-in unless `max_live` live ones already exist.
    /// Expired rows are pruned first. Nothing is ever evicted to make room,
    /// so a sign-in in progress is never dropped (#105).
    pub fn put_new_interaction(&self, i: Interaction, max_live: usize) -> NewInteraction {
        let db = self.db();
        let saved = db.atomic(|db| {
            let now = now_ms();
            db.prune_expired_interactions(now)?;
            if db.live_interactions(now)? >= max_live {
                return Ok(false);
            }
            db.put(
                Kind::Interaction,
                &i.uid,
                &i,
                None,
                Some(&i.client_id),
                i.expires_at,
            )?;
            Ok(true)
        });
        match saved {
            Ok(true) => NewInteraction::Stored,
            Ok(false) => NewInteraction::Full,
            Err(_) => NewInteraction::StoreFailed,
        }
    }
}

#[cfg(test)]
mod setup_tests {
    use super::*;

    #[test]
    fn setup_codes_are_grouped_and_unambiguous() {
        let code = new_setup_code();
        assert_eq!(code.len(), 14);
        assert_eq!(code.matches('-').count(), 2);
        assert!(!code.contains(['0', 'O', '1', 'I', 'L']));
        assert_ne!(code, new_setup_code());
        assert_eq!(normalize_setup_code(" abcd-efgh jkmn "), "ABCDEFGHJKMN");
    }

    #[test]
    fn default_gateway_parses_proc_net_route() {
        let routes = "Iface\tDestination\tGateway \tFlags\n\
eth0\t00000000\t010012AC\t0003\n\
eth0\t000012AC\t00000000\t0001\n";
        assert_eq!(
            parse_default_gateway(routes),
            Some(std::net::Ipv4Addr::new(172, 18, 0, 1))
        );
        assert_eq!(parse_default_gateway("Iface\tDestination\n"), None);
    }
}
