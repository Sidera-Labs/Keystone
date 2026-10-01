# `idp-rs` — Rust Keystone IdP (strangler)

Scaffold for epic [#15](https://github.com/Sidera-Labs/Keystone/issues/15) / issue [#17](https://github.com/Sidera-Labs/Keystone/issues/17).

**Compose still defaults to JS `idp/`.** This workspace is additive only.

## Layout

| Module | Role |
|--------|------|
| `config` | Env-only config (`PORT`, `ISSUER`, `KEYSTONE_DEV`, `KEYSTONE_TRUST_PROXY`) — no secrets in source |
| `security` | Password / client-secret denylists (JS parity) |
| `keys` | Signing JWKS + cookie keys under `DATA_DIR` |
| `users` | `users.json` load + bcrypt verify (constant work on unknown users) |
| `oidc` | Discovery, auth-code flow, token, UserInfo, JWKS, interaction login |
| `csrf` / `cookies` | Double-submit CSRF (`ks_csrf`) and cookie helpers |
| `throttle` | Failed-login lockout per IP and per username (JS `throttle.js`) |
| `http` | axum router; `/healthz` |
| `views` | Login / error HTML (port of `views.js`) |

## `/healthz` parity

```json
{ "ok": true, "service": "keystone-idp", "issuer": "http://localhost:3000", "dev": true }
```

`dev` mirrors JS `KEYSTONE_DEV` (`1` / `true` / `yes`).

## Dependency proposal (security-first)

| Need | Crate | Why |
|------|-------|-----|
| HTTP | `axum` + `tokio` | Audited Tokio stack; no hand-rolled server |
| JSON | `serde` / `serde_json` | Standard |
| Password hashing (next) | `argon2` | Memory-hard; no plaintext / no bcrypt DIY |
| JWT / JWKS (next) | `jsonwebtoken` (or `josekit`) | Prefer well-audited JWT — **no DIY JWT crypto** |
| TLS (optional later) | `rustls` | Modern TLS without OpenSSL binding pain |

Slate: please bar-check this set before we pull crypto crates into `Cargo.toml`.

## Local

```bash
cd idp-rs
cargo test -p keystone-idp
cargo run -p keystone-idp
# GET http://localhost:3000/healthz
```

## CI path for Tess

Workflow job `rust-idp` in `.github/workflows/test.yml`:

- `working-directory: idp-rs`
- `dtolnay/rust-toolchain@stable`
- `cargo test -p keystone-idp`

Smoke: binary boots under test env with `ISSUER` + `KEYSTONE_DEV=1`; hit `/healthz`.
