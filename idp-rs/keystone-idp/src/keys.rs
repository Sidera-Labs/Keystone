//! Signing JWKS and cookie keys — parity with JS `idp/src/keys.js`.
//!
//! Load-or-create under `DATA_DIR` with mode `0o600`. Key material must not ride
//! on HTTP `Config` / axum `State` (assert/load then keep off Clone+Debug request state).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use josekit::jwk::Jwk;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STABLE_KID: &str = "keystone-v1";
const RSA_BITS: u32 = 2048;
/// Default overlap window when rotating RS256 signing keys (24 hours).
pub const DEFAULT_OVERLAP_SECS: u64 = 86_400;
/// Internal metadata field on previous keys in `jwks.json`; stripped from
/// `GET /jwks` just like private RSA parameters.
pub const RETIRE_AT_FIELD: &str = "ks_retire_at";

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Result of a signing-key rotation (safe to log and return over local admin HTTP).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RotationOutcome {
    pub old_kid: Option<String>,
    pub new_kid: String,
    pub overlap_secs: u64,
    pub active_kids: Vec<String>,
}

/// Error loading or persisting key material.
#[derive(Debug)]
pub struct KeysError(String);

impl KeysError {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for KeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeysError {}

impl From<std::io::Error> for KeysError {
    fn from(err: std::io::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<serde_json::Error> for KeysError {
    fn from(err: serde_json::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<josekit::JoseError> for KeysError {
    fn from(err: josekit::JoseError) -> Self {
        Self(err.to_string())
    }
}

/// Durable signing JWKS document (`{ keys: [...] }`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JwksDocument {
    pub keys: Vec<Value>,
}

impl JwksDocument {
    pub fn signing_kid(&self) -> Option<&str> {
        self.keys
            .first()
            .and_then(|k| k.get("kid"))
            .and_then(|v| v.as_str())
    }

    /// Next monotonic `kid` (`keystone-v1` -> `keystone-v2` -> ...).
    pub fn next_kid(&self) -> String {
        let max_v = self
            .keys
            .iter()
            .filter_map(|k| k.get("kid").and_then(Value::as_str))
            .filter_map(|kid| kid.strip_prefix("keystone-v"))
            .filter_map(|num| num.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        format!("keystone-v{}", max_v.saturating_add(1))
    }

    /// Rotate in a fresh RS256 signing key at index 0. Existing keys stay for
    /// `overlap_secs` (or are retired immediately when `overlap_secs == 0`).
    pub fn rotate(
        &mut self,
        overlap_secs: u64,
        now_secs: u64,
    ) -> Result<RotationOutcome, KeysError> {
        let old_kid = self.signing_kid().map(ToString::to_string);
        let new_kid = self.next_kid();

        let mut new_jwk = Jwk::generate_rsa_key(RSA_BITS)?;
        new_jwk.set_key_use("sig");
        new_jwk.set_algorithm("RS256");
        new_jwk.set_key_id(&new_kid);
        let new_val = serde_json::to_value(&new_jwk)?;

        let retire_at = now_secs.saturating_add(overlap_secs);
        let mut retained = Vec::with_capacity(self.keys.len() + 1);
        retained.push(new_val);

        for (idx, mut key) in std::mem::take(&mut self.keys).into_iter().enumerate() {
            if idx == 0 {
                if overlap_secs == 0 {
                    continue;
                }
                if let Some(obj) = key.as_object_mut() {
                    obj.insert(RETIRE_AT_FIELD.into(), Value::from(retire_at));
                }
                retained.push(key);
            } else {
                let keep = key
                    .get(RETIRE_AT_FIELD)
                    .and_then(Value::as_u64)
                    .is_none_or(|ts| ts > now_secs);
                if keep {
                    retained.push(key);
                }
            }
        }

        self.keys = retained;
        let active_kids = self
            .keys
            .iter()
            .filter_map(|k| {
                k.get("kid")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .collect();

        Ok(RotationOutcome {
            old_kid,
            new_kid,
            overlap_secs,
            active_kids,
        })
    }

    /// Remove any non-active keys whose `ks_retire_at <= now_secs`. Never drops
    /// the active signing key at index 0. Returns the removed `kid`s.
    pub fn prune_retired(&mut self, now_secs: u64) -> Vec<String> {
        if self.keys.len() <= 1 {
            return Vec::new();
        }
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.keys.len());
        for (idx, key) in std::mem::take(&mut self.keys).into_iter().enumerate() {
            if idx == 0 {
                kept.push(key);
                continue;
            }
            let expired = key
                .get(RETIRE_AT_FIELD)
                .and_then(Value::as_u64)
                .is_some_and(|ts| ts <= now_secs);
            if expired {
                if let Some(kid) = key.get("kid").and_then(Value::as_str) {
                    removed.push(kid.to_string());
                }
            } else {
                kept.push(key);
            }
        }
        self.keys = kept;
        removed
    }
}

/// Loaded key material for the IdP process. Not for axum `State`.
///
/// `Debug` redacts private material.
pub struct KeyMaterial {
    pub jwks: JwksDocument,
    pub cookie_keys: Vec<String>,
    pub throttle_key: [u8; 32],
    pub mfa_key: [u8; 32],
    pub jwks_path: PathBuf,
    pub cookie_keys_path: PathBuf,
    pub throttle_key_path: PathBuf,
    pub mfa_key_path: PathBuf,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("jwks_path", &self.jwks_path)
            .field("cookie_keys_path", &self.cookie_keys_path)
            .field("throttle_key_path", &self.throttle_key_path)
            .field("mfa_key_path", &self.mfa_key_path)
            .field("signing_kid", &self.jwks.signing_kid())
            .field("cookie_key_count", &self.cookie_keys.len())
            .finish_non_exhaustive()
    }
}

/// Resolve data directory (`DATA_DIR` or `./data`) — compose uses `/data`.
pub fn data_dir() -> PathBuf {
    std::env::var("DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data"))
}

/// Load JWKS + cookie keys for a data directory (tests + boot).
pub fn load_key_material(data_dir: &Path) -> Result<KeyMaterial, KeysError> {
    fs::create_dir_all(data_dir)?;
    let jwks_path = data_dir.join("jwks.json");
    let cookie_keys_path = data_dir.join("cookie-keys.txt");
    let throttle_key_path = data_dir.join("throttle-key.txt");
    let mfa_key_path = data_dir.join("mfa-key.txt");
    let jwks = load_or_create_signing_jwks(&jwks_path)?;
    let cookie_keys = load_or_create_cookie_keys(&cookie_keys_path)?;
    let throttle_key = load_or_create_throttle_key(&throttle_key_path)?;
    let mfa_key = load_or_create_mfa_key(&mfa_key_path)?;
    Ok(KeyMaterial {
        jwks,
        cookie_keys,
        throttle_key,
        mfa_key,
        jwks_path,
        cookie_keys_path,
        throttle_key_path,
        mfa_key_path,
    })
}

/// Load-or-create RS256 JWKS (`jwks.json`), stable `kid` = `keystone-v1`.
pub fn load_or_create_signing_jwks(file_path: &Path) -> Result<JwksDocument, KeysError> {
    if let Ok(raw) = fs::read_to_string(file_path) {
        if let Ok(parsed) = serde_json::from_str::<JwksDocument>(&raw) {
            if !parsed.keys.is_empty() {
                return Ok(parsed);
            }
        }
    }

    let mut jwk = Jwk::generate_rsa_key(RSA_BITS)?;
    jwk.set_key_use("sig");
    jwk.set_algorithm("RS256");
    jwk.set_key_id(STABLE_KID);

    let jwk_value = serde_json::to_value(&jwk)?;
    let jwks = JwksDocument {
        keys: vec![jwk_value],
    };

    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_file(
        file_path,
        &format!("{}\n", serde_json::to_string_pretty(&jwks)?),
    )?;
    Ok(jwks)
}

/// Load-or-create cookie keys (`cookie-keys.txt`), or `COOKIE_KEYS` env (comma-separated).
pub fn load_or_create_cookie_keys(file_path: &Path) -> Result<Vec<String>, KeysError> {
    if let Ok(from_env) = std::env::var("COOKIE_KEYS") {
        let keys: Vec<String> = from_env
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        if keys.is_empty() {
            return Err(KeysError("COOKIE_KEYS was set but empty".into()));
        }
        return Ok(keys);
    }

    if let Ok(raw) = fs::read_to_string(file_path) {
        let keys: Vec<String> = raw
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        if !keys.is_empty() {
            return Ok(keys);
        }
    }

    let mut bytes = [0u8; 32];
    crate::security::fill_random(&mut bytes);
    let keys = vec![hex_encode(&bytes)];

    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_file(file_path, &format!("{}\n", keys.join(",")))?;
    Ok(keys)
}

/// Load-or-create the 32-byte per-install AES-256-GCM / HMAC secret for MFA
/// at-rest encryption and recovery-code hashing (`mfa-key.txt`, mode 0600) (#2).
pub fn load_or_create_mfa_key(file_path: &Path) -> Result<[u8; 32], KeysError> {
    load_or_create_32byte_key(file_path)
}

/// Load-or-create the 32-byte per-install HMAC secret for login-throttle keys
/// (`throttle-key.txt`, mode 0600). Kept off Config/State logs (#6).
pub fn load_or_create_throttle_key(file_path: &Path) -> Result<[u8; 32], KeysError> {
    load_or_create_32byte_key(file_path)
}

fn load_or_create_32byte_key(file_path: &Path) -> Result<[u8; 32], KeysError> {
    if let Ok(raw) = fs::read_to_string(file_path) {
        if let Some(decoded) = hex_decode_32(raw.trim()) {
            return Ok(decoded);
        }
    }

    let mut bytes = [0u8; 32];
    crate::security::fill_random(&mut bytes);
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_file(file_path, &format!("{}\n", hex_encode(&bytes)))?;
    Ok(bytes)
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Public JWKS document (strips private RSA fields and internal rotation
/// metadata, and omits keys retired at or before `now_secs`) for `GET /jwks`.
pub fn public_jwks_document_at(
    jwks: &JwksDocument,
    now_secs: u64,
) -> Result<serde_json::Value, KeysError> {
    let mut keys = Vec::with_capacity(jwks.keys.len());
    for (idx, key) in jwks.keys.iter().enumerate() {
        if idx > 0
            && key
                .get(RETIRE_AT_FIELD)
                .and_then(Value::as_u64)
                .is_some_and(|ts| ts <= now_secs)
        {
            continue;
        }
        let mut map = key
            .as_object()
            .cloned()
            .ok_or_else(|| KeysError("JWKS key is not an object".into()))?;
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth", RETIRE_AT_FIELD] {
            map.remove(private);
        }
        keys.push(serde_json::Value::Object(map));
    }
    Ok(serde_json::json!({ "keys": keys }))
}

/// Public JWKS document at the current wall-clock time.
pub fn public_jwks_document(jwks: &JwksDocument) -> Result<serde_json::Value, KeysError> {
    public_jwks_document_at(jwks, now_unix_secs())
}

/// Write `jwks.json` atomically (temp file + rename) with mode `0o600`.
pub fn write_signing_jwks_atomic(file_path: &Path, jwks: &JwksDocument) -> Result<(), KeysError> {
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut temp = file_path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    write_private_file(&temp, &format!("{}\n", serde_json::to_string_pretty(jwks)?))?;
    fs::rename(&temp, file_path)?;
    Ok(())
}

/// Rotate the signing key in `file_path` atomically (mode `0o600`).
pub fn rotate_signing_jwks(
    file_path: &Path,
    overlap_secs: u64,
    now_secs: u64,
) -> Result<(JwksDocument, RotationOutcome), KeysError> {
    let mut jwks = load_or_create_signing_jwks(file_path)?;
    let outcome = jwks.rotate(overlap_secs, now_secs)?;
    write_signing_jwks_atomic(file_path, &jwks)?;
    Ok((jwks, outcome))
}

/// Prune retired keys from `file_path` atomically (mode `0o600`).
pub fn prune_signing_jwks(
    file_path: &Path,
    now_secs: u64,
) -> Result<(JwksDocument, Vec<String>), KeysError> {
    let mut jwks = load_or_create_signing_jwks(file_path)?;
    let removed = jwks.prune_retired(now_secs);
    if !removed.is_empty() {
        write_signing_jwks_atomic(file_path, &jwks)?;
    }
    Ok((jwks, removed))
}

fn write_private_file(path: &Path, contents: &str) -> Result<(), KeysError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Tests: serializes every test that touches `COOKIE_KEYS`, here and in the
/// OIDC tests, since the process environment is shared across test threads.
#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::TEST_ENV_LOCK as ENV_LOCK;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn second_load_reuses_same_signing_kid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        let first = load_or_create_signing_jwks(&path).unwrap();
        let second = load_or_create_signing_jwks(&path).unwrap();
        assert_eq!(first.signing_kid(), Some(STABLE_KID));
        assert_eq!(first, second);
        assert_eq!(first.keys[0]["alg"], "RS256");
        assert_eq!(first.keys[0]["use"], "sig");
        assert!(first.keys[0].get("n").is_some());
        assert!(
            first.keys[0].get("d").is_some(),
            "private key persisted for signing"
        );
    }

    #[test]
    fn jwks_file_mode_is_restrictive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        load_or_create_signing_jwks(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "jwks.json mode={mode:#o}");
    }

    #[test]
    fn cookie_keys_persist_and_mode_600() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cookie-keys.txt");
        let first = {
            std::env::remove_var("COOKIE_KEYS");
            load_or_create_cookie_keys(&path).unwrap()
        };
        let second = load_or_create_cookie_keys(&path).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].len(), 64);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn cookie_keys_env_override() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("COOKIE_KEYS", "aaa, bbb");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cookie-keys.txt");
        let keys = load_or_create_cookie_keys(&path).unwrap();
        std::env::remove_var("COOKIE_KEYS");
        assert_eq!(keys, vec!["aaa".to_string(), "bbb".to_string()]);
        assert!(!path.exists(), "env override must not write the file");
    }

    #[test]
    fn key_material_debug_redacts_secrets() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::env::remove_var("COOKIE_KEYS");
        let keys = load_key_material(dir.path()).unwrap();
        let debug = format!("{keys:?}");
        assert!(
            !debug.contains("\"d\""),
            "private JWK must not appear in Debug"
        );
        assert!(!debug.contains(&keys.cookie_keys[0]));
        assert!(!debug.contains(&hex_encode(&keys.throttle_key)));
        assert!(debug.contains("keystone-v1"));
    }

    #[test]
    fn throttle_key_persists_and_mode_600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("throttle-key.txt");
        let first = load_or_create_throttle_key(&path).unwrap();
        let second = load_or_create_throttle_key(&path).unwrap();
        assert_eq!(first, second);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn rotate_keeps_old_key_during_overlap_then_retires_with_mode_600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        let initial = load_or_create_signing_jwks(&path).unwrap();
        assert_eq!(initial.signing_kid(), Some("keystone-v1"));

        let t0 = 1_700_000_000;
        let (rotated, outcome) = rotate_signing_jwks(&path, 3600, t0).unwrap();
        assert_eq!(outcome.old_kid.as_deref(), Some("keystone-v1"));
        assert_eq!(outcome.new_kid, "keystone-v2");
        assert_eq!(outcome.active_kids, vec!["keystone-v2", "keystone-v1"]);
        assert_eq!(rotated.signing_kid(), Some("keystone-v2"));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // During overlap: both keys exposed publicly, zero private or metadata fields.
        let pub_during = public_jwks_document_at(&rotated, t0 + 1800).unwrap();
        let pub_keys = pub_during["keys"].as_array().unwrap();
        assert_eq!(pub_keys.len(), 2);
        assert_eq!(pub_keys[0]["kid"], "keystone-v2");
        assert_eq!(pub_keys[1]["kid"], "keystone-v1");
        for k in pub_keys {
            for forbidden in ["d", "p", "q", "dp", "dq", "qi", "oth", RETIRE_AT_FIELD] {
                assert!(
                    k.get(forbidden).is_none(),
                    "leaked {forbidden} in public JWKS"
                );
            }
        }

        // After overlap ends: old key omitted from public JWKS and pruned from disk.
        let pub_after = public_jwks_document_at(&rotated, t0 + 3600).unwrap();
        let after_keys = pub_after["keys"].as_array().unwrap();
        assert_eq!(after_keys.len(), 1);
        assert_eq!(after_keys[0]["kid"], "keystone-v2");

        let (pruned, removed) = prune_signing_jwks(&path, t0 + 3600).unwrap();
        assert_eq!(removed, vec!["keystone-v1"]);
        assert_eq!(pruned.keys.len(), 1);
        assert_eq!(pruned.signing_kid(), Some("keystone-v2"));
        let mode_after = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after, 0o600);
    }

    #[test]
    fn zero_overlap_retires_previous_key_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        load_or_create_signing_jwks(&path).unwrap();
        let (rotated, outcome) = rotate_signing_jwks(&path, 0, 1_700_000_000).unwrap();
        assert_eq!(outcome.old_kid.as_deref(), Some("keystone-v1"));
        assert_eq!(outcome.new_kid, "keystone-v2");
        assert_eq!(outcome.active_kids, vec!["keystone-v2"]);
        assert_eq!(rotated.keys.len(), 1);
    }
}
