//! Signing JWKS and cookie keys.
//!
//! Persistence and generation land in a follow-on issue. This module only
//! defines the boundary so the strangler layout stays stable.

#![allow(dead_code)]

/// Placeholder for JWKS load/create (not implemented in scaffold).
pub struct SigningKeys;

impl SigningKeys {
    pub fn stub() -> Self {
        Self
    }
}
