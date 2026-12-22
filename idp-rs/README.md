# `idp-rs` — Keystone IdP (Rust)

The Keystone IdP (the JavaScript-to-Rust rewrite): boot gates, keys, users, the authorization-code flow, the login UI, IdP sessions, RP-initiated logout, token revocation and first-run setup. It is the one Keystone IdP; the original JavaScript implementation has been retired. The parenthetical "JS parity" / "port of …" notes below record where each piece came from.

## Layout

| Module | Role |
|--------|------|
| `config` | Env-only config (`PORT`, `ISSUER`, `KEYSTONE_DEV`, `KEYSTONE_TRUST_PROXY` + `KEYSTONE_TRUSTED_PROXIES`) — no secrets in source |
| `security` | Password / client-secret denylists (JS parity) |
| `keys` | Signing JWKS + cookie keys under `DATA_DIR` |
| `users` | `users.json` load + bcrypt verify (constant work on unknown users) |
| `oidc` | Discovery, auth-code flow (S256 PKCE required), token, UserInfo, JWKS, interaction login, IdP session (`ks_session`), `/session/end`, `/token/revocation` |
| `csrf` / `cookies` | Double-submit CSRF (`ks_csrf`) and cookie helpers |
| `oidc::store` | Interactions, codes, tokens and sessions in SQLite at `DATA_DIR/keystone.db` (0600, WAL; JS `adapter.js`) |
| `throttle` | Failed-login lockout per IP and per username (JS `throttle.js`); counters in `keystone.db`, so a lockout survives a restart |
| `oidc::setup` | First-run `/setup`: no users → create the first admin (this machine + setup code from the log) |
| `user_cli` | `keystone-idp user list\|add\|passwd\|remove` |
| `http` | axum router; `/healthz` |
| `views` | Login / error / sign-out HTML (port of `views.js`) |

## `/healthz` parity

```json
{ "ok": true, "service": "keystone-idp", "issuer": "http://localhost:3000", "dev": true }
```

`dev` is true only for exact `KEYSTONE_DEV=1` or `KEYSTONE_DEV=true`; any other value is production (see [CHANGELOG](../CHANGELOG.md)).

## Dependency proposal (security-first)

| Need | Crate | Why |
|------|-------|-----|
| HTTP | `axum` + `tokio` | Audited Tokio stack; no hand-rolled server |
| JSON | `serde` / `serde_json` | Standard |
| Password verify | `bcrypt` | Reads the JS `users.json` hashes; `argon2` for new hashes later |
| JWT / JWKS | `josekit` | Well-audited JOSE — **no DIY JWT crypto** |
| TLS (optional later) | `rustls` | Modern TLS without OpenSSL binding pain |

## Local

```bash
cd idp-rs
cargo test -p keystone-idp
cargo run -p keystone-idp
# GET http://localhost:3000/healthz
#
# A plain `cargo run` uses production defaults and refuses to boot without
# `DEMO_CLIENT_SECRET` (and refuses a plain-http `ISSUER`). For a local lab, use
# the "Run locally" commands under e2e scripts below, which set `KEYSTONE_DEV=1`.
```

## CI

`.github/workflows/test.yml`:

| Job | What it checks |
|-----|----------------|
| `rust-idp` | `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test`, negative boot gates |
| `e2e` | The black-box scripts against the IdP, with the real demo app in front |

`.github/workflows/security.yml` adds `rust (idp-rs)`: `cargo audit --deny warnings` (RustSec), next to gitleaks and `npm audit` for the demo app.

### e2e scripts

The `e2e` job starts the IdP on `localhost:3000` and the unmodified demo app on `localhost:8080` (wired like compose, `IDP_INTERNAL_URL` for the back channel), then runs:

| Script | Covers |
|--------|--------|
| `scripts/oidc-walkthrough.sh` | discovery → `/auth` (S256 PKCE) → CSRF-protected login → code → token (with `code_verifier`) → UserInfo |
| `scripts/demo-e2e.sh` | openid-client with PKCE: sign in, SSO on a second sign-in, logout with confirmation, IdP session gone |
| `scripts/check-first-run.sh` | no users → setup code in the log → `/setup` creates the admin → they sign in |
| `scripts/check-persistence.sh` | a signed-in session survives an IdP restart (own IdP on port 3100; `IDP_BIN` is the binary) |
| `scripts/check-throttle.sh` | brute-force lockout (429). With `IDP_BIN` it runs its own IdP on port 3101 and checks the lockout survives a restart; without, it hits the running IdP and runs last (it locks the runner's IP) |

The scripts only speak HTTP, so they stayed implementation-agnostic: they were the JS↔Rust parity harness while both shipped, and they are the regression suite now. Rust unit and HTTP tests in `cargo test` cover the detail black-box scripts can't reach (rejection paths, cookie attributes, races).


### Run locally

```bash
# terminal 1: the IdP
cd idp-rs && KEYSTONE_DEV=1 ISSUER=http://localhost:3000   KEYSTONE_DEMO_PASSWORD=test-password-ok DEMO_CLIENT_SECRET=ci-test-client-secret   USERS_FILE=../fixtures/users.json cargo run -p keystone-idp
# terminal 2: the demo app
cd demo-app && ISSUER=http://localhost:3000 IDP_INTERNAL_URL=http://127.0.0.1:3000   CLIENT_SECRET=ci-test-client-secret KEYSTONE_DEV=1 node src/index.js
# terminal 3
KEYSTONE_DEMO_PASSWORD=test-password-ok DEMO_CLIENT_SECRET=ci-test-client-secret bash scripts/demo-e2e.sh
```
