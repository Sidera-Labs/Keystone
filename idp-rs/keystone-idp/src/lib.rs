//! Keystone IdP — Rust strangler crate.
//!
//! Module boundaries mirror the JS `idp/` surface so slices can move one at a time.
//! Out of scope for the scaffold: OIDC endpoints, login UI, user verify, key persistence.

pub mod config;
pub mod http;
pub mod keys;
pub mod oidc;
pub mod security;
pub mod users;
pub mod views;

pub use config::Config;
pub use http::app;
