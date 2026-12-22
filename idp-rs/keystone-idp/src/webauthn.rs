//! WebAuthn / Passkey MFA core (#2):
//! - Exact RP ID and origin derived from `KEYSTONE_ISSUER` (never from `Host`).
//! - Minimal, strict, bounds-checked CBOR decoder for `attestationObject` and `COSE_Key`.
//! - Registration (attestation) and authentication (assertion) verification using OpenSSL
//!   (ES256 / P-256 and RS256 / RSA-PKCS1v1.5).
//! - Sign-count clone/replay checks and constant-time RP ID / challenge verification.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::{hash, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Rsa;
use openssl::sign::Verifier;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// COSE algorithm identifier for ECDSA w/ SHA-256 on P-256.
pub const COSE_ALG_ES256: i64 = -7;
/// COSE algorithm identifier for RSASSA-PKCS1-v1_5 w/ SHA-256.
pub const COSE_ALG_RS256: i64 = -257;

/// Authenticator data flags (WebAuthn §6.1).
const FLAG_UP: u8 = 0x01; // User Present
const FLAG_AT: u8 = 0x40; // Attested Credential Data included

/// RP ID and exact origin derived from `KEYSTONE_ISSUER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    pub id: String,
    pub origin: String,
    pub name: String,
}

impl RelyingParty {
    /// Derive exact WebAuthn RP ID (host without port) and exact origin
    /// (`scheme://host[:port]`, default ports omitted) from `KEYSTONE_ISSUER`.
    pub fn from_issuer(issuer: &str) -> Result<Self, String> {
        let trimmed = issuer.trim();
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| "issuer missing scheme".to_string())?;
        let scheme_lower = scheme.to_ascii_lowercase();
        if scheme_lower != "https" && scheme_lower != "http" {
            return Err("issuer scheme must be http or https".to_string());
        }
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("issuer authority invalid".to_string());
        }

        let (host, port) = if authority.starts_with('[') {
            let end = authority
                .find(']')
                .ok_or_else(|| "unterminated IPv6 host in issuer".to_string())?;
            let host = &authority[..=end];
            let port = authority[end + 1..].strip_prefix(':');
            (host.to_ascii_lowercase(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            (h.to_ascii_lowercase(), Some(p))
        } else {
            (authority.to_ascii_lowercase(), None)
        };

        if host.is_empty() {
            return Err("issuer host empty".to_string());
        }
        let port_str = match (scheme_lower.as_str(), port) {
            ("https", Some("443")) | ("http", Some("80")) | (_, None) => String::new(),
            (_, Some(p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid issuer port".to_string());
                }
                format!(":{p}")
            }
        };
        let origin = format!("{scheme_lower}://{host}{port_str}");
        let rp_id = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Ok(Self {
            id: rp_id,
            origin,
            name: "Keystone".to_string(),
        })
    }
}

/// Persisted WebAuthn credential record (no secrets — public key only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub credential_id: String,
    pub account_id: String,
    pub label: String,
    pub alg: i64,
    /// SubjectPublicKeyInfo DER bytes (base64url-encoded when serialized).
    pub public_key_der: Vec<u8>,
    pub sign_count: u32,
    pub created_at: u64,
    pub last_used_at: Option<u64>,
}

/// Verified registration output ready to persist.
#[derive(Debug, Clone)]
pub struct VerifiedRegistration {
    pub credential_id: String,
    pub alg: i64,
    pub public_key_der: Vec<u8>,
    pub sign_count: u32,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
}

fn verify_client_data(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge_b64url: &str,
    expected_origin: &str,
) -> Result<[u8; 32], String> {
    let parsed: ClientData = serde_json::from_slice(client_data_json)
        .map_err(|_| "invalid clientDataJSON".to_string())?;
    if parsed.typ != expected_type {
        return Err("clientDataJSON type mismatch".to_string());
    }
    let a = parsed.challenge.as_bytes();
    let b = expected_challenge_b64url.as_bytes();
    if a.len() != b.len() || !bool::from(a.ct_eq(b)) {
        return Err("clientDataJSON challenge mismatch".to_string());
    }
    if parsed.origin != expected_origin {
        return Err("clientDataJSON origin mismatch".to_string());
    }
    let digest =
        hash(MessageDigest::sha256(), client_data_json).map_err(|e| format!("sha256: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn verify_rp_id_hash(auth_data: &[u8], rp_id: &str) -> Result<(), String> {
    if auth_data.len() < 37 {
        return Err("authenticatorData too short".to_string());
    }
    let expected =
        hash(MessageDigest::sha256(), rp_id.as_bytes()).map_err(|e| format!("sha256: {e}"))?;
    if !bool::from(auth_data[..32].ct_eq(&expected)) {
        return Err("rpIdHash mismatch".to_string());
    }
    Ok(())
}

/// Verify a WebAuthn registration ceremony (`navigator.credentials.create`).
pub fn verify_registration(
    rp: &RelyingParty,
    expected_challenge_b64url: &str,
    client_data_b64url: &str,
    attestation_object_b64url: &str,
) -> Result<VerifiedRegistration, String> {
    let client_data_bytes = URL_SAFE_NO_PAD
        .decode(client_data_b64url.trim_end_matches('='))
        .map_err(|_| "invalid clientDataJSON base64url".to_string())?;
    let _client_data_hash = verify_client_data(
        &client_data_bytes,
        "webauthn.create",
        expected_challenge_b64url,
        &rp.origin,
    )?;

    let att_bytes = URL_SAFE_NO_PAD
        .decode(attestation_object_b64url.trim_end_matches('='))
        .map_err(|_| "invalid attestationObject base64url".to_string())?;
    if att_bytes.len() > 65_536 {
        return Err("attestationObject too large".to_string());
    }
    let (att_val, _) = cbor_decode(&att_bytes, 0)?;
    let auth_data = att_val
        .map_get_text("authData")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| "attestationObject missing authData".to_string())?;

    verify_rp_id_hash(auth_data, &rp.id)?;
    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err("user presence flag (UP) not set".to_string());
    }
    if (flags & FLAG_AT) == 0 {
        return Err("attested credential data flag (AT) not set".to_string());
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

    // Attested credential data starts at offset 37:
    // 16 bytes AAGUID + 2 bytes credentialIdLength + credentialId + COSE public key
    if auth_data.len() < 37 + 18 {
        return Err("attested credential data truncated".to_string());
    }
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if cred_len == 0 || cred_len > 1023 || auth_data.len() < 55 + cred_len + 1 {
        return Err("invalid credential ID length".to_string());
    }
    let cred_id_bytes = &auth_data[55..55 + cred_len];
    let cose_slice = &auth_data[55 + cred_len..];
    let (cose_val, _) = cbor_decode(cose_slice, 0)?;
    let (alg, pkey) = cose_key_to_pkey(&cose_val)?;
    let public_key_der = pkey
        .public_key_to_der()
        .map_err(|e| format!("spki der encode: {e}"))?;

    Ok(VerifiedRegistration {
        credential_id: URL_SAFE_NO_PAD.encode(cred_id_bytes),
        alg,
        public_key_der,
        sign_count,
    })
}

/// Verify a WebAuthn authentication assertion (`navigator.credentials.get`).
/// Returns the new `sign_count` to persist atomically.
pub fn verify_authentication(
    rp: &RelyingParty,
    expected_challenge_b64url: &str,
    cred: &WebAuthnCredential,
    client_data_b64url: &str,
    authenticator_data_b64url: &str,
    signature_b64url: &str,
) -> Result<u32, String> {
    let client_data_bytes = URL_SAFE_NO_PAD
        .decode(client_data_b64url.trim_end_matches('='))
        .map_err(|_| "invalid clientDataJSON base64url".to_string())?;
    let client_data_hash = verify_client_data(
        &client_data_bytes,
        "webauthn.get",
        expected_challenge_b64url,
        &rp.origin,
    )?;

    let auth_data = URL_SAFE_NO_PAD
        .decode(authenticator_data_b64url.trim_end_matches('='))
        .map_err(|_| "invalid authenticatorData base64url".to_string())?;
    verify_rp_id_hash(&auth_data, &rp.id)?;
    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err("user presence flag (UP) not set".to_string());
    }
    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    // WebAuthn §7.2 step 21: if either counter is non-zero, new must strictly exceed stored.
    if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
        return Err("sign count rollback or replay detected".to_string());
    }

    let sig = URL_SAFE_NO_PAD
        .decode(signature_b64url.trim_end_matches('='))
        .map_err(|_| "invalid signature base64url".to_string())?;

    let pkey = PKey::public_key_from_der(&cred.public_key_der)
        .map_err(|_| "stored public key invalid".to_string())?;
    let mut verifier = match cred.alg {
        COSE_ALG_ES256 | COSE_ALG_RS256 => Verifier::new(MessageDigest::sha256(), &pkey)
            .map_err(|e| format!("verifier init: {e}"))?,
        _ => return Err("unsupported credential algorithm".to_string()),
    };
    verifier
        .update(&auth_data)
        .map_err(|e| format!("verify update authData: {e}"))?;
    verifier
        .update(&client_data_hash)
        .map_err(|e| format!("verify update clientDataHash: {e}"))?;
    let valid = verifier
        .verify(&sig)
        .map_err(|_| "signature verification error".to_string())?;
    if !valid {
        return Err("assertion signature invalid".to_string());
    }
    Ok(new_sign_count)
}

fn cose_key_to_pkey(cose: &CborValue) -> Result<(i64, PKey<Public>), String> {
    let kty = cose
        .map_get_int(1)
        .and_then(CborValue::as_int)
        .ok_or_else(|| "COSE key missing kty".to_string())?;
    let alg = cose
        .map_get_int(3)
        .and_then(CborValue::as_int)
        .ok_or_else(|| "COSE key missing alg".to_string())?;

    match (kty, alg) {
        // EC2 P-256 (ES256)
        (2, COSE_ALG_ES256) => {
            let crv = cose
                .map_get_int(-1)
                .and_then(CborValue::as_int)
                .ok_or_else(|| "COSE EC2 key missing crv".to_string())?;
            if crv != 1 {
                return Err("unsupported EC curve (only P-256 supported)".to_string());
            }
            let x = cose
                .map_get_int(-2)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| "COSE EC2 key missing x".to_string())?;
            let y = cose
                .map_get_int(-3)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| "COSE EC2 key missing y".to_string())?;
            if x.len() != 32 || y.len() != 32 {
                return Err("invalid P-256 coordinate length".to_string());
            }
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
                .map_err(|e| format!("p256 group: {e}"))?;
            let x_bn = BigNum::from_slice(x).map_err(|e| format!("bn x: {e}"))?;
            let y_bn = BigNum::from_slice(y).map_err(|e| format!("bn y: {e}"))?;
            let ec_key = EcKey::from_public_key_affine_coordinates(&group, &x_bn, &y_bn)
                .map_err(|_| "invalid P-256 public key point".to_string())?;
            ec_key
                .check_key()
                .map_err(|_| "P-256 public key check failed".to_string())?;
            let pkey = PKey::from_ec_key(ec_key).map_err(|e| format!("pkey ec: {e}"))?;
            Ok((COSE_ALG_ES256, pkey))
        }
        // RSA (RS256)
        (3, COSE_ALG_RS256) => {
            let n = cose
                .map_get_int(-1)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| "COSE RSA key missing n".to_string())?;
            let e = cose
                .map_get_int(-2)
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| "COSE RSA key missing e".to_string())?;
            if n.len() < 256 || e.is_empty() {
                return Err("RSA key too small or invalid".to_string());
            }
            let n_bn = BigNum::from_slice(n).map_err(|err| format!("bn n: {err}"))?;
            let e_bn = BigNum::from_slice(e).map_err(|err| format!("bn e: {err}"))?;
            let rsa = Rsa::from_public_components(n_bn, e_bn)
                .map_err(|_| "invalid RSA public key".to_string())?;
            let pkey = PKey::from_rsa(rsa).map_err(|err| format!("pkey rsa: {err}"))?;
            Ok((COSE_ALG_RS256, pkey))
        }
        _ => Err(format!("unsupported COSE key type/alg ({kty}/{alg})")),
    }
}

// ---------------------------------------------------------------------------
// Minimal, strict, depth-bounded CBOR decoder (RFC 8949) for WebAuthn payloads
// ---------------------------------------------------------------------------

const MAX_CBOR_DEPTH: usize = 8;

#[derive(Debug, Clone)]
enum CborValue {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array,
    Map(Vec<(CborValue, CborValue)>),
    Simple,
}

impl CborValue {
    fn as_int(&self) -> Option<i64> {
        match self {
            CborValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn map_get_text(&self, key: &str) -> Option<&CborValue> {
        let CborValue::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            CborValue::Text(s) if s == key => Some(v),
            _ => None,
        })
    }

    fn map_get_int(&self, key: i64) -> Option<&CborValue> {
        let CborValue::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            CborValue::Int(i) if *i == key => Some(v),
            _ => None,
        })
    }
}

fn cbor_read_arg(data: &[u8], pos: usize, additional: u8) -> Result<(u64, usize), String> {
    match additional {
        0..=23 => Ok((u64::from(additional), pos)),
        24 => {
            if pos >= data.len() {
                return Err("cbor truncated u8".into());
            }
            Ok((u64::from(data[pos]), pos + 1))
        }
        25 => {
            if pos + 2 > data.len() {
                return Err("cbor truncated u16".into());
            }
            Ok((
                u64::from(u16::from_be_bytes([data[pos], data[pos + 1]])),
                pos + 2,
            ))
        }
        26 => {
            if pos + 4 > data.len() {
                return Err("cbor truncated u32".into());
            }
            Ok((
                u64::from(u32::from_be_bytes([
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                ])),
                pos + 4,
            ))
        }
        27 => {
            if pos + 8 > data.len() {
                return Err("cbor truncated u64".into());
            }
            Ok((
                u64::from_be_bytes([
                    data[pos],
                    data[pos + 1],
                    data[pos + 2],
                    data[pos + 3],
                    data[pos + 4],
                    data[pos + 5],
                    data[pos + 6],
                    data[pos + 7],
                ]),
                pos + 8,
            ))
        }
        _ => Err("unsupported cbor additional info".into()),
    }
}

fn cbor_decode(data: &[u8], depth: usize) -> Result<(CborValue, usize), String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("cbor nesting too deep".into());
    }
    if data.is_empty() {
        return Err("cbor empty".into());
    }
    let initial = data[0];
    let major = initial >> 5;
    let additional = initial & 0x1f;
    let (arg, mut pos) = cbor_read_arg(data, 1, additional)?;

    match major {
        0 => {
            let v = i64::try_from(arg).map_err(|_| "cbor uint overflow".to_string())?;
            Ok((CborValue::Int(v), pos))
        }
        1 => {
            let v = i64::try_from(arg).map_err(|_| "cbor negint overflow".to_string())?;
            let neg = -1i64
                .checked_add(v)
                .ok_or_else(|| "cbor negint overflow".to_string())?;
            Ok((CborValue::Int(neg), pos))
        }
        2 => {
            let len = usize::try_from(arg).map_err(|_| "cbor bstr len overflow".to_string())?;
            if pos.checked_add(len).is_none_or(|end| end > data.len()) {
                return Err("cbor bstr out of bounds".into());
            }
            let bytes = data[pos..pos + len].to_vec();
            Ok((CborValue::Bytes(bytes), pos + len))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| "cbor tstr len overflow".to_string())?;
            if pos.checked_add(len).is_none_or(|end| end > data.len()) {
                return Err("cbor tstr out of bounds".into());
            }
            let s = std::str::from_utf8(&data[pos..pos + len])
                .map_err(|_| "cbor invalid utf8".to_string())?
                .to_string();
            Ok((CborValue::Text(s), pos + len))
        }
        4 => {
            let len = usize::try_from(arg).map_err(|_| "cbor array len overflow".to_string())?;
            if len > 256 {
                return Err("cbor array too large".into());
            }
            for _ in 0..len {
                let (_, used) = cbor_decode(&data[pos..], depth + 1)?;
                pos += used;
            }
            Ok((CborValue::Array, pos))
        }
        5 => {
            let len = usize::try_from(arg).map_err(|_| "cbor map len overflow".to_string())?;
            if len > 256 {
                return Err("cbor map too large".into());
            }
            let mut entries = Vec::with_capacity(len);
            for _ in 0..len {
                let (k, k_used) = cbor_decode(&data[pos..], depth + 1)?;
                pos += k_used;
                let (v, v_used) = cbor_decode(&data[pos..], depth + 1)?;
                pos += v_used;
                entries.push((k, v));
            }
            Ok((CborValue::Map(entries), pos))
        }
        6 => {
            let (inner, used) = cbor_decode(&data[pos..], depth + 1)?;
            Ok((inner, pos + used))
        }
        7 => Ok((CborValue::Simple, pos)),
        _ => Err("invalid cbor major type".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::bn::BigNumContext;
    use openssl::sign::Signer;

    fn cbor_uint(out: &mut Vec<u8>, major: u8, n: u64) {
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

    fn cbor_bstr(out: &mut Vec<u8>, b: &[u8]) {
        cbor_uint(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }

    fn cbor_tstr(out: &mut Vec<u8>, s: &str) {
        cbor_uint(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn cbor_neg(out: &mut Vec<u8>, neg: i64) {
        cbor_uint(out, 1, (-1 - neg) as u64);
    }

    fn make_es256_attestation(
        rp_id: &str,
        cred_id: &[u8],
        sign_count: u32,
    ) -> (PKey<openssl::pkey::Private>, String) {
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

        // COSE_Key map: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        let mut cose = Vec::new();
        cbor_uint(&mut cose, 5, 5);
        cbor_uint(&mut cose, 0, 1);
        cbor_uint(&mut cose, 0, 2);
        cbor_uint(&mut cose, 0, 3);
        cbor_neg(&mut cose, -7);
        cbor_neg(&mut cose, -1);
        cbor_uint(&mut cose, 0, 1);
        cbor_neg(&mut cose, -2);
        cbor_bstr(&mut cose, &x_bytes);
        cbor_neg(&mut cose, -3);
        cbor_bstr(&mut cose, &y_bytes);

        let rp_hash = hash(MessageDigest::sha256(), rp_id.as_bytes()).unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(FLAG_UP | FLAG_AT);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        // attestationObject: {"fmt": "none", "authData": bstr, "attStmt": {}}
        let mut att = Vec::new();
        cbor_uint(&mut att, 5, 3);
        cbor_tstr(&mut att, "fmt");
        cbor_tstr(&mut att, "none");
        cbor_tstr(&mut att, "authData");
        cbor_bstr(&mut att, &auth_data);
        cbor_tstr(&mut att, "attStmt");
        cbor_uint(&mut att, 5, 0);

        (PKey::from_ec_key(ec).unwrap(), URL_SAFE_NO_PAD.encode(&att))
    }

    fn make_assertion(
        priv_key: &PKey<openssl::pkey::Private>,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
    ) -> (String, String, String) {
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        })
        .to_string();
        let cd_hash = hash(MessageDigest::sha256(), client_data.as_bytes()).unwrap();
        let rp_hash = hash(MessageDigest::sha256(), rp_id.as_bytes()).unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(FLAG_UP);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let mut signer = Signer::new(MessageDigest::sha256(), priv_key).unwrap();
        signer.update(&auth_data).unwrap();
        signer.update(&cd_hash).unwrap();
        let sig = signer.sign_to_vec().unwrap();

        (
            URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
            URL_SAFE_NO_PAD.encode(&auth_data),
            URL_SAFE_NO_PAD.encode(&sig),
        )
    }

    #[test]
    fn relying_party_derived_strictly_from_issuer() {
        let rp = RelyingParty::from_issuer("https://idp.example.com").unwrap();
        assert_eq!(rp.id, "idp.example.com");
        assert_eq!(rp.origin, "https://idp.example.com");

        let rp_port = RelyingParty::from_issuer("https://idp.example.com:443/path").unwrap();
        assert_eq!(rp_port.origin, "https://idp.example.com");

        let rp_local = RelyingParty::from_issuer("http://localhost:3000").unwrap();
        assert_eq!(rp_local.id, "localhost");
        assert_eq!(rp_local.origin, "http://localhost:3000");
    }

    #[test]
    fn es256_registration_assertion_mismatch_and_replay_checks() {
        let rp = RelyingParty::from_issuer("https://idp.example.com").unwrap();
        let challenge = URL_SAFE_NO_PAD.encode([0x5au8; 32]);
        let (priv_key, att_b64) = make_es256_attestation(&rp.id, b"cred-01", 1);

        let reg_cd = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": rp.origin,
        })
        .to_string();
        let reg_cd_b64 = URL_SAFE_NO_PAD.encode(reg_cd.as_bytes());
        let reg = verify_registration(&rp, &challenge, &reg_cd_b64, &att_b64).unwrap();
        assert_eq!(reg.alg, COSE_ALG_ES256);
        assert_eq!(reg.sign_count, 1);

        // Origin mismatch rejected
        let bad_origin_cd = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": "https://evil.example.com",
            })
            .to_string()
            .as_bytes(),
        );
        assert!(verify_registration(&rp, &challenge, &bad_origin_cd, &att_b64).is_err());

        // RP ID mismatch rejected
        let (_, bad_rp_att) = make_es256_attestation("evil.example.com", b"cred-02", 1);
        assert!(verify_registration(&rp, &challenge, &reg_cd_b64, &bad_rp_att).is_err());

        let mut cred = WebAuthnCredential {
            credential_id: reg.credential_id,
            account_id: "usr_alice".into(),
            label: "YubiKey".into(),
            alg: reg.alg,
            public_key_der: reg.public_key_der,
            sign_count: reg.sign_count,
            created_at: 0,
            last_used_at: None,
        };

        // Valid assertion with sign_count = 2 succeeds
        let auth_ch = URL_SAFE_NO_PAD.encode([0x77u8; 32]);
        let (cd, ad, sig) = make_assertion(&priv_key, &rp.id, &rp.origin, &auth_ch, 2);
        let new_cnt = verify_authentication(&rp, &auth_ch, &cred, &cd, &ad, &sig).unwrap();
        assert_eq!(new_cnt, 2);
        cred.sign_count = new_cnt;

        // Sign-count replay (same count = 2) rejected!
        let (cd2, ad2, sig2) = make_assertion(&priv_key, &rp.id, &rp.origin, &auth_ch, 2);
        assert!(verify_authentication(&rp, &auth_ch, &cred, &cd2, &ad2, &sig2).is_err());

        // Origin mismatch on assertion rejected!
        let (cd3, ad3, sig3) =
            make_assertion(&priv_key, &rp.id, "https://phish.example.com", &auth_ch, 3);
        assert!(verify_authentication(&rp, &auth_ch, &cred, &cd3, &ad3, &sig3).is_err());

        // Tampered signature rejected!
        let (cd4, ad4, sig4) = make_assertion(&priv_key, &rp.id, &rp.origin, &auth_ch, 3);
        let mut raw_sig = URL_SAFE_NO_PAD.decode(&sig4).unwrap();
        raw_sig[0] ^= 0xff;
        let bad_sig = URL_SAFE_NO_PAD.encode(&raw_sig);
        assert!(verify_authentication(&rp, &auth_ch, &cred, &cd4, &ad4, &bad_sig).is_err());
    }
}
