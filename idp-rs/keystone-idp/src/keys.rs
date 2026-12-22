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
}

/// Loaded key material for the IdP process. Not for axum `State`.
///
/// `Debug` redacts private material.
pub struct KeyMaterial {
    pub jwks: JwksDocument,
    pub cookie_keys: Vec<String>,
    pub throttle_key: [u8; 32],
    pub jwks_path: PathBuf,
    pub cookie_keys_path: PathBuf,
    pub throttle_key_path: PathBuf,
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("jwks_path", &self.jwks_path)
            .field("cookie_keys_path", &self.cookie_keys_path)
            .field("throttle_key_path", &self.throttle_key_path)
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
    let jwks = load_or_create_signing_jwks(&jwks_path)?;
    let cookie_keys = load_or_create_cookie_keys(&cookie_keys_path)?;
    let throttle_key = load_or_create_throttle_key(&throttle_key_path)?;
    Ok(KeyMaterial {
        jwks,
        cookie_keys,
        throttle_key,
        jwks_path,
        cookie_keys_path,
        throttle_key_path,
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

/// Load-or-create the 32-byte per-install HMAC secret for login-throttle keys
/// (`throttle-key.txt`, mode 0600). Kept off Config/State logs (#6).
pub fn load_or_create_throttle_key(file_path: &Path) -> Result<[u8; 32], KeysError> {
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

/// Public JWKS document (strips private RSA fields) for `GET /jwks`.
pub fn public_jwks_document(jwks: &JwksDocument) -> Result<serde_json::Value, KeysError> {
    let mut keys = Vec::with_capacity(jwks.keys.len());
    for key in &jwks.keys {
        let mut map = key
            .as_object()
            .cloned()
            .ok_or_else(|| KeysError("JWKS key is not an object".into()))?;
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            map.remove(private);
        }
        keys.push(serde_json::Value::Object(map));
    }
    Ok(serde_json::json!({ "keys": keys }))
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
}
