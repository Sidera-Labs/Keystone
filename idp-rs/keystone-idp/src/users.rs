//! Local users store — parity with JS `idp/src/users.js`.
//!
//! Loads JSON users, overlays demo bcrypt hash when `password_hash` absent.
//! Password plaintext is never stored on HTTP `Config` / axum `State`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::security::{assert_demo_password, is_denied_password, SecurityError, PASSWORD_DENYLIST};

/// Error loading or verifying users.
#[derive(Debug)]
pub struct UsersError(String);

impl UsersError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for UsersError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsersError {}

impl From<std::io::Error> for UsersError {
    fn from(err: std::io::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<serde_json::Error> for UsersError {
    fn from(err: serde_json::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<SecurityError> for UsersError {
    fn from(err: SecurityError) -> Self {
        Self(err.message().to_string())
    }
}

impl From<bcrypt::BcryptError> for UsersError {
    fn from(err: bcrypt::BcryptError) -> Self {
        Self(err.to_string())
    }
}

#[derive(Debug, Clone, Deserialize)]
struct UserRecord {
    id: String,
    username: String,
    email: Option<String>,
    name: Option<String>,
    email_verified: Option<bool>,
    password_hash: Option<String>,
}

/// In-memory user after load (hash only — no plaintext password).
#[derive(Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub name: String,
    pub email_verified: bool,
    password_hash: String,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("name", &self.name)
            .field("email_verified", &self.email_verified)
            .field("password_hash", &"[redacted]")
            .finish()
    }
}

/// OIDC-ish claims for a user (`sub`, `name`, `preferred_username`, `email`, `email_verified`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UserClaims {
    pub sub: String,
    pub name: String,
    pub preferred_username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub email_verified: bool,
}

impl User {
    pub fn claims(&self) -> UserClaims {
        UserClaims {
            sub: self.id.clone(),
            name: self.name.clone(),
            preferred_username: self.username.clone(),
            email: self.email.clone(),
            email_verified: self.email_verified,
        }
    }
}

/// Loaded user directory. Not for axum `State` until a later slice needs it without secrets.
#[derive(Clone)]
pub struct UserStore {
    users: Vec<User>,
    pub source_path: PathBuf,
}

impl std::fmt::Debug for UserStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserStore")
            .field("source_path", &self.source_path)
            .field("user_count", &self.users.len())
            .finish_non_exhaustive()
    }
}

/// Default users file path (`USERS_FILE` or `config/users.json`).
pub fn users_file_path() -> PathBuf {
    std::env::var("USERS_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("config/users.json"))
}

/// Load users from JSON.
///
/// A missing file or `[]` means "not configured yet": an empty store, and the
/// IdP serves first-run setup instead of refusing to boot (#6). Malformed
/// files and records without id/username still fail.
///
/// `demo_password` is optional. When set it must not be a placeholder; it is
/// only used (bcrypt cost 10) for the one user allowed without a
/// `password_hash`, and that user needs it.
pub fn load_users(file_path: &Path, demo_password: &str) -> Result<UserStore, UsersError> {
    if !demo_password.is_empty() {
        assert_demo_password(demo_password)?;
    }
    let empty = || UserStore {
        users: Vec::new(),
        source_path: file_path.to_path_buf(),
    };

    let raw = match fs::read_to_string(file_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(empty()),
        Err(err) => {
            return Err(UsersError(format!(
                "Could not read {}: {err}",
                file_path.display()
            )))
        }
    };
    let records: Vec<UserRecord> = serde_json::from_str(&raw)?;
    if records.is_empty() {
        return Ok(empty());
    }

    // Users without a hash fall back to KEYSTONE_DEMO_PASSWORD; more than one
    // would silently share it (JS parity: refuse to boot).
    let sharing: Vec<&str> = records
        .iter()
        .filter(|r| r.password_hash.as_deref().is_none_or(str::is_empty))
        .map(|r| {
            if r.username.is_empty() {
                "(unnamed)"
            } else {
                r.username.as_str()
            }
        })
        .collect();
    if sharing.len() > 1 {
        return Err(UsersError(format!(
            "{} users have no password_hash and would all share KEYSTONE_DEMO_PASSWORD ({}). \
Give each user its own bcrypt password_hash.",
            sharing.len(),
            sharing.join(", ")
        )));
    }

    if let (Some(name), true) = (sharing.first(), demo_password.is_empty()) {
        return Err(UsersError(format!(
            "User {name} has no password_hash and KEYSTONE_DEMO_PASSWORD is unset. \
Give it a password with `keystone-idp user passwd {name}`, or set KEYSTONE_DEMO_PASSWORD."
        )));
    }

    let demo_hash = if sharing.is_empty() {
        String::new()
    } else {
        bcrypt::hash(demo_password, 10)?
    };
    let mut users = Vec::with_capacity(records.len());
    for record in records {
        if record.id.is_empty() || record.username.is_empty() {
            return Err(UsersError("Each user needs id and username".into()));
        }
        assert_no_denylisted_hash(&record.username, record.password_hash.as_deref())?;
        let name = record
            .name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| record.username.clone());
        let password_hash = record
            .password_hash
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| demo_hash.clone());
        users.push(User {
            id: record.id,
            username: record.username,
            email: record.email,
            name,
            email_verified: record.email_verified.unwrap_or(false),
            password_hash,
        });
    }

    Ok(UserStore {
        users,
        source_path: file_path.to_path_buf(),
    })
}

/// A user may carry its own bcrypt hash, which the boot-time password check
/// never sees. Refuse to start rather than let a placeholder in that way.
fn assert_no_denylisted_hash(username: &str, hash: Option<&str>) -> Result<(), UsersError> {
    let Some(hash) = hash.filter(|h| !h.is_empty()) else {
        return Ok(());
    };
    for denied in PASSWORD_DENYLIST {
        if bcrypt::verify(denied, hash).unwrap_or(false) {
            return Err(UsersError(format!(
                "User {username} has a password_hash for a denylisted password ({denied}). \
Pick a password that is not a shipped placeholder."
            )));
        }
    }
    Ok(())
}

impl UserStore {
    /// No users yet: the IdP is in first-run setup.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    pub fn find_by_id(&self, id: &str) -> Option<&User> {
        self.users.iter().find(|u| u.id == id)
    }

    pub fn find_by_username(&self, username: &str) -> Option<&User> {
        self.users.iter().find(|u| u.username == username)
    }

    /// Verify username/password. Denylisted passwords always fail (JS parity).
    pub fn verify_user(&self, username: &str, password: &str) -> Option<&User> {
        if is_denied_password(password) {
            return None;
        }
        let user = self.find_by_username(username);
        // bcrypt compares only the first 72 bytes, so a longer password could
        // sign in with a different tail. Refuse it, but still spend one bcrypt
        // verify against the same hash a wrong password would use, so the
        // timing and the failure look like any invalid credentials (#103).
        if crate::security::password_too_long(password) {
            let hash = match user {
                Some(u) => u.password_hash.as_str(),
                None => absent_user_hash(),
            };
            let _ = bcrypt::verify("", hash);
            return None;
        }
        // Always spend the bcrypt work, even on a miss, so response time does not
        // reveal whether the username exists (JS `ABSENT_USER_HASH`).
        let hash = match user {
            Some(u) => u.password_hash.as_str(),
            None => absent_user_hash(),
        };
        match bcrypt::verify(password, hash) {
            Ok(true) => user,
            _ => None,
        }
    }
}

/// Same cost as real hashes; the input is random, so nothing can match it.
fn absent_user_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        let mut secret = [0u8; 32];
        crate::security::fill_random(&mut secret);
        bcrypt::hash(secret, 10).expect("bcrypt hash of random bytes")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_users(dir: &Path, json: &str) -> PathBuf {
        let path = dir.join("users.json");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(json.as_bytes()).unwrap();
        path
    }

    #[test]
    fn good_password_verifies_wrong_and_denylist_fail() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_users(
            dir.path(),
            r#"[{"id":"u1","username":"alice","email":"a@x","name":"Alice","email_verified":true}]"#,
        );
        let store = load_users(&path, "correct-horse-lab-only").unwrap();
        let ok = store
            .verify_user("alice", "correct-horse-lab-only")
            .unwrap();
        assert_eq!(ok.id, "u1");
        assert_eq!(
            ok.claims(),
            UserClaims {
                sub: "u1".into(),
                name: "Alice".into(),
                preferred_username: "alice".into(),
                email: Some("a@x".into()),
                email_verified: true,
            }
        );
        assert!(store.verify_user("alice", "wrong-password").is_none());
        assert!(store.verify_user("alice", "changeme").is_none());
        assert!(store
            .verify_user("missing", "correct-horse-lab-only")
            .is_none());
    }

    #[test]
    fn unknown_user_still_pays_for_a_real_cost_bcrypt() {
        let hash = absent_user_hash();
        assert!(
            hash.starts_with("$2b$10$"),
            "dummy must match real cost: {hash}"
        );
        assert!(!bcrypt::verify("", hash).unwrap());
    }

    #[test]
    fn missing_or_empty_users_file_is_first_run_not_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.json");
        assert!(load_users(&missing, "").unwrap().is_empty());

        let empty = write_users(dir.path(), "[]");
        assert!(load_users(&empty, "").unwrap().is_empty());

        let broken = write_users(dir.path(), "{not json");
        assert!(
            load_users(&broken, "").is_err(),
            "a broken file is not 'empty'"
        );
    }

    #[test]
    fn demo_password_is_optional_unless_a_user_needs_it() {
        let dir = tempfile::tempdir().unwrap();
        let hash = bcrypt::hash("own-password-123", 4).unwrap();
        let own = write_users(
            dir.path(),
            &format!(r#"[{{"id":"u1","username":"alice","password_hash":"{hash}"}}]"#),
        );
        let store = load_users(&own, "").unwrap();
        assert!(store.verify_user("alice", "own-password-123").is_some());

        let needs = write_users(dir.path(), r#"[{"id":"u1","username":"alice"}]"#);
        let err = load_users(&needs, "").unwrap_err();
        assert!(
            err.message().contains("user passwd alice"),
            "{}",
            err.message()
        );
        assert!(
            load_users(&needs, "changeme").is_err(),
            "a placeholder is still refused"
        );
    }

    #[test]
    fn several_users_sharing_the_demo_password_refuse_to_boot() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_users(
            dir.path(),
            r#"[{"id":"u1","username":"alice"},{"id":"u2","username":"bob"}]"#,
        );
        let err = load_users(&path, "correct-horse-lab-only").unwrap_err();
        assert!(err.message().contains("alice, bob"), "{}", err.message());
    }

    #[test]
    fn a_hash_of_a_denylisted_password_refuses_to_boot() {
        let dir = tempfile::tempdir().unwrap();
        let hash = bcrypt::hash("changeme", 4).unwrap();
        let path = write_users(
            dir.path(),
            &format!(r#"[{{"id":"u1","username":"alice","password_hash":"{hash}"}}]"#),
        );
        let err = load_users(&path, "correct-horse-lab-only").unwrap_err();
        assert!(err.message().contains("denylisted"), "{}", err.message());
    }

    #[test]
    fn requires_id_and_username() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_users(dir.path(), r#"[{"id":"","username":"x"}]"#);
        assert!(load_users(&path, "correct-horse-lab-only").is_err());
    }

    #[test]
    fn debug_redacts_password_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_users(dir.path(), r#"[{"id":"u1","username":"alice"}]"#);
        let store = load_users(&path, "correct-horse-lab-only").unwrap();
        let debug = format!("{store:?}");
        assert!(
            !debug.contains("$2"),
            "bcrypt hash must not appear in Debug"
        );
        let user_debug = format!("{:?}", store.find_by_id("u1").unwrap());
        assert!(user_debug.contains("[redacted]"));
    }
}
