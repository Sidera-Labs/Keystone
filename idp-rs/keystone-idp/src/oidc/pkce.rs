//! PKCE (RFC 7636), S256 only. Every authorization-code flow must carry a
//! challenge at `/auth` and prove it with the verifier at `/token`.

use base64::Engine;
use subtle::ConstantTimeEq;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// A `code_challenge` for S256 is BASE64URL-NOPAD of a SHA-256 digest: exactly
/// 43 characters of the URL-safe alphabet that decode to 32 bytes.
pub(super) fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && matches!(B64.decode(challenge), Ok(d) if d.len() == 32)
}

/// RFC 7636 §4.1: 43–128 characters from the unreserved set.
pub(super) fn valid_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// True when `verifier` is well formed and BASE64URL-NOPAD(SHA256(verifier))
/// equals the stored `challenge`. The comparison is constant time.
pub(super) fn verifier_matches(verifier: &str, challenge: &str) -> bool {
    if !valid_verifier(verifier) || !valid_challenge(challenge) {
        return false;
    }
    let computed = B64.encode(openssl::sha::sha256(verifier.as_bytes()));
    bool::from(computed.as_bytes().ct_eq(challenge.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn rfc7636_appendix_b_vector() {
        assert!(verifier_matches(VERIFIER, CHALLENGE));
    }

    #[test]
    fn wrong_verifier_does_not_match() {
        let other = "A".repeat(43);
        assert!(!verifier_matches(&other, CHALLENGE));
    }

    #[test]
    fn verifier_length_and_alphabet() {
        assert!(valid_verifier(&"a".repeat(43)));
        assert!(valid_verifier(&"a".repeat(128)));
        assert!(valid_verifier(&format!("{}-._~", "a".repeat(40))));
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert!(!valid_verifier(&format!("{}!", "a".repeat(42))));
        assert!(!valid_verifier(&format!("{} ", "a".repeat(42))));
        assert!(!valid_verifier(&format!("{}é", "a".repeat(41))));
        assert!(!valid_verifier(""));
    }

    #[test]
    fn challenge_must_be_43_base64url_characters() {
        assert!(valid_challenge(CHALLENGE));
        assert!(!valid_challenge(&CHALLENGE[..42]));
        assert!(!valid_challenge(&format!("{CHALLENGE}=")));
        assert!(!valid_challenge(&format!("{CHALLENGE}A")));
        assert!(!valid_challenge(&CHALLENGE.replace('-', "+")));
        assert!(!valid_challenge(&CHALLENGE.replace('-', "=")));
        assert!(!valid_challenge(""));
        // An empty stored challenge (a code from before PKCE was enforced)
        // never matches anything.
        assert!(!verifier_matches(VERIFIER, ""));
    }
}
