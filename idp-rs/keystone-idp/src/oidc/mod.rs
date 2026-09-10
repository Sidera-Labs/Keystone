//! OIDC provider surface (discovery, auth-code, JWKS, logout/revocation).
//!
//! Endpoints are intentionally empty in the scaffold — see epic follow-ons.

#![allow(dead_code)]

/// Marker so the module is linked; real provider state arrives later.
pub struct OidcSurface;
