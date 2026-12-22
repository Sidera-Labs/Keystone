//! Multi-factor authentication core (#2): RFC 6238 TOTP, AES-256-GCM at-rest
//! secret encryption, single-use hashed recovery codes, and SVG QR rendering.
//!
//! No plaintext TOTP seeds or recovery codes are ever written to SQLite or logs.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{decrypt_aead, encrypt_aead, Cipher};
use qrcode::{render::svg, QrCode};
use subtle::ConstantTimeEq;

use crate::security::fill_random;
use crate::views::percent_encode;

/// RFC 6238 TOTP time-step in seconds.
pub const TOTP_PERIOD_SECS: u64 = 30;
/// RFC 6238 TOTP output length (6 decimal digits).
pub const TOTP_DIGITS: usize = 6;
/// Accepted clock-skew window in time steps (±1 step = ±30s).
pub const TOTP_WINDOW: i64 = 1;
/// Number of single-use recovery codes issued on enrollment or regeneration.
pub const RECOVERY_CODE_COUNT: usize = 10;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Unambiguous lowercase alphabet (no 0/o/1/l/i) for human-typed recovery codes.
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Generate a fresh 160-bit (20-byte) TOTP secret from the OS CSPRNG.
pub fn generate_totp_secret() -> [u8; 20] {
    let mut secret = [0u8; 20];
    fill_random(&mut secret);
    secret
}

/// Encode bytes as unpadded RFC 4648 uppercase Base32.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Decode RFC 4648 Base32 (case-insensitive, ignores spaces/hyphens and `=`).
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.bytes() {
        if matches!(ch, b' ' | b'-' | b'=' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(ch.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Group a Base32 secret in blocks of 4 characters for readable manual entry.
pub fn format_secret_groups(base32: &str) -> String {
    let mut out = String::with_capacity(base32.len() + base32.len() / 4);
    for (i, ch) in base32.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

/// Build an `otpauth://totp/...` URI for authenticator apps.
pub fn otpauth_uri(issuer_label: &str, username: &str, base32_secret: &str) -> String {
    let label = format!(
        "{}:{}",
        percent_encode(issuer_label),
        percent_encode(username)
    );
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={digits}&period={period}",
        secret = percent_encode(base32_secret),
        issuer = percent_encode(issuer_label),
        digits = TOTP_DIGITS,
        period = TOTP_PERIOD_SECS,
    )
}

/// Render an `otpauth://` URI as an inline `data:image/svg+xml;base64,...` QR image.
pub fn qr_data_uri_svg(uri: &str) -> Result<String, String> {
    let code = QrCode::new(uri.as_bytes()).map_err(|e| format!("qr encode: {e}"))?;
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#0f1419"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        STANDARD.encode(svg.as_bytes())
    ))
}

/// Encrypt a TOTP secret at rest using AES-256-GCM with a random 96-bit nonce
/// and AAD bound to `account_id`. Stored as `base64(nonce || tag || ciphertext)`.
pub fn encrypt_secret(key: &[u8; 32], account_id: &str, secret: &[u8]) -> Result<String, String> {
    let mut nonce = [0u8; 12];
    fill_random(&mut nonce);
    let aad = format!("keystone:totp:v1:{account_id}");
    let mut tag = [0u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        aad.as_bytes(),
        secret,
        &mut tag,
    )
    .map_err(|e| format!("totp encrypt failed: {e}"))?;

    let mut blob = Vec::with_capacity(12 + 16 + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&tag);
    blob.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(blob))
}

/// Decrypt an AES-256-GCM encrypted TOTP secret bound to `account_id`.
pub fn decrypt_secret(key: &[u8; 32], account_id: &str, encoded: &str) -> Result<Vec<u8>, String> {
    let blob = STANDARD
        .decode(encoded.trim())
        .map_err(|_| "invalid totp secret encoding".to_string())?;
    if blob.len() < 12 + 16 + 1 {
        return Err("truncated totp secret blob".to_string());
    }
    let nonce = &blob[..12];
    let tag = &blob[12..28];
    let ciphertext = &blob[28..];
    let aad = format!("keystone:totp:v1:{account_id}");
    decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(nonce),
        aad.as_bytes(),
        ciphertext,
        tag,
    )
    .map_err(|_| "totp secret decryption failed".to_string())
}

/// Compute the 6-digit RFC 6238 / RFC 4226 TOTP code for `secret` at `step`.
pub fn totp_code_at(secret: &[u8], step: i64) -> Result<String, String> {
    if step < 0 {
        return Err("negative totp time step".to_string());
    }
    let counter = (step as u64).to_be_bytes();
    let pkey = PKey::hmac(secret).map_err(|e| format!("totp hmac key: {e}"))?;
    let mut signer =
        Signer::new(MessageDigest::sha1(), &pkey).map_err(|e| format!("totp signer: {e}"))?;
    signer
        .update(&counter)
        .map_err(|e| format!("totp update: {e}"))?;
    let digest = signer
        .sign_to_vec()
        .map_err(|e| format!("totp sign: {e}"))?;
    if digest.len() < 20 {
        return Err("short hmac-sha1 digest".to_string());
    }
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let otp = binary % 1_000_000;
    Ok(format!("{otp:06}"))
}

/// Normalize a submitted TOTP code by stripping ASCII whitespace and checking
/// that it consists of exactly 6 ASCII digits.
pub fn normalize_totp_input(input: &str) -> Option<String> {
    let digits: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if digits.len() == TOTP_DIGITS && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits)
    } else {
        None
    }
}

/// Verify `input` against `secret` at `now_secs` within ±`TOTP_WINDOW` steps,
/// rejecting any step `<= last_used_step` (replay protection).
///
/// Returns `Some(matched_step)` on success.
pub fn verify_totp_at(
    secret: &[u8],
    input: &str,
    now_secs: u64,
    last_used_step: Option<i64>,
) -> Option<i64> {
    let normalized = normalize_totp_input(input)?;
    let current_step = (now_secs / TOTP_PERIOD_SECS) as i64;
    let mut matched: Option<i64> = None;

    for delta in -TOTP_WINDOW..=TOTP_WINDOW {
        let step = current_step + delta;
        if step < 0 {
            continue;
        }
        if let Ok(expected) = totp_code_at(secret, step) {
            if bool::from(expected.as_bytes().ct_eq(normalized.as_bytes())) {
                matched = Some(step);
            }
        }
    }

    let step = matched?;
    if let Some(prev) = last_used_step {
        if step <= prev {
            return None;
        }
    }
    Some(step)
}

/// Generate `RECOVERY_CODE_COUNT` single-use recovery codes in `xxxx-xxxx` format.
pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let limit = (256 / RECOVERY_ALPHABET.len()) * RECOVERY_ALPHABET.len();
    while codes.len() < RECOVERY_CODE_COUNT {
        let mut s = String::with_capacity(9);
        let mut picked = 0usize;
        while picked < 8 {
            let mut buf = [0u8; 16];
            fill_random(&mut buf);
            for b in buf {
                if usize::from(b) < limit {
                    if picked == 4 {
                        s.push('-');
                    }
                    s.push(RECOVERY_ALPHABET[usize::from(b) % RECOVERY_ALPHABET.len()] as char);
                    picked += 1;
                    if picked == 8 {
                        break;
                    }
                }
            }
        }
        if !codes.contains(&s) {
            codes.push(s);
        }
    }
    codes
}

/// Normalize a user-supplied recovery code (strip whitespace and hyphens, lowercase).
pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Compute a keyed HMAC-SHA256 hash of a recovery code bound to `account_id`.
/// Only hashes are persisted in SQLite; plaintext recovery codes are shown once.
pub fn hash_recovery_code(key: &[u8; 32], account_id: &str, code: &str) -> String {
    let normalized = normalize_recovery_code(code);
    let msg = format!("keystone:recovery:v1:{account_id}:{normalized}");
    let pkey = PKey::hmac(key).expect("hmac key");
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).expect("hmac sha256 signer");
    signer.update(msg.as_bytes()).expect("hmac update");
    let digest = signer.sign_to_vec().expect("hmac sign");
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vectors() {
        // RFC 6238 Appendix B SHA-1 seed: ASCII "12345678901234567890"
        let seed = b"12345678901234567890";
        // T = 59s -> step 1 -> 8-digit 94287082 -> 6-digit 287082
        assert_eq!(totp_code_at(seed, 59 / 30).unwrap(), "287082");
        // T = 1111111109s -> 8-digit 07081804 -> 6-digit 081804
        assert_eq!(totp_code_at(seed, 1_111_111_109 / 30).unwrap(), "081804");
        // T = 1234567890s -> 8-digit 89005924 -> 6-digit 005924
        assert_eq!(totp_code_at(seed, 1_234_567_890 / 30).unwrap(), "005924");
    }

    #[test]
    fn verify_window_spaces_and_replay_rejection() {
        let seed = generate_totp_secret();
        let now = 1_700_000_010u64;
        let step = (now / 30) as i64;

        let current = totp_code_at(&seed, step).unwrap();
        let spaced = format!("{} {}", &current[..3], &current[3..]);
        assert_eq!(verify_totp_at(&seed, &spaced, now, None), Some(step));

        // ±1 step window accepted
        let prev = totp_code_at(&seed, step - 1).unwrap();
        let next = totp_code_at(&seed, step + 1).unwrap();
        assert_eq!(verify_totp_at(&seed, &prev, now, None), Some(step - 1));
        assert_eq!(verify_totp_at(&seed, &next, now, None), Some(step + 1));

        // ±2 steps rejected
        let too_old = totp_code_at(&seed, step - 2).unwrap();
        let too_new = totp_code_at(&seed, step + 2).unwrap();
        assert_eq!(verify_totp_at(&seed, &too_old, now, None), None);
        assert_eq!(verify_totp_at(&seed, &too_new, now, None), None);

        // Replay of same or older step rejected
        assert_eq!(verify_totp_at(&seed, &current, now, Some(step)), None);
        assert_eq!(verify_totp_at(&seed, &prev, now, Some(step)), None);
        // Next step still accepted
        assert_eq!(
            verify_totp_at(&seed, &next, now, Some(step)),
            Some(step + 1)
        );
    }

    #[test]
    fn encrypt_decrypt_round_trip_and_aad_binding() {
        let key = [0x42u8; 32];
        let secret = generate_totp_secret();
        let enc = encrypt_secret(&key, "usr_alice", &secret).unwrap();
        assert!(!enc.contains(&base32_encode(&secret)));
        let dec = decrypt_secret(&key, "usr_alice", &enc).unwrap();
        assert_eq!(dec, secret);

        // Wrong account_id AAD fails
        assert!(decrypt_secret(&key, "usr_bob", &enc).is_err());
        // Wrong key fails
        let bad_key = [0x99u8; 32];
        assert!(decrypt_secret(&bad_key, "usr_alice", &enc).is_err());
    }

    #[test]
    fn base32_round_trip_and_formatting() {
        let secret = b"12345678901234567890";
        let encoded = base32_encode(secret);
        assert_eq!(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&encoded).unwrap(), secret);
        assert_eq!(format_secret_groups("ABCDEFGH"), "ABCD EFGH");
    }

    #[test]
    fn recovery_codes_format_and_hashing() {
        let key = [0x11u8; 32];
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for c in &codes {
            assert_eq!(c.len(), 9);
            assert_eq!(c.as_bytes()[4], b'-');
        }
        let h1 = hash_recovery_code(&key, "usr_alice", &codes[0]);
        let h2 = hash_recovery_code(
            &key,
            "usr_alice",
            &codes[0].to_uppercase().replace('-', " "),
        );
        assert_eq!(h1, h2);
        let h_other = hash_recovery_code(&key, "usr_bob", &codes[0]);
        assert_ne!(h1, h_other);
    }

    #[test]
    fn qr_data_uri_renders_svg() {
        let uri = otpauth_uri("Keystone", "alice", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(uri.starts_with("otpauth://totp/Keystone:alice?"));
        let data_uri = qr_data_uri_svg(&uri).unwrap();
        assert!(data_uri.starts_with("data:image/svg+xml;base64,"));
    }
}
