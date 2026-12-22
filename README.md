# Keystone

Self-hosted identity provider for your own SSO.

Keystone v1 is a local OpenID Connect (OIDC) authorization server, written in Rust ([`idp-rs/`](idp-rs/README.md)). It stores users on this machine, shows a login page, and issues tokens for a bundled demo app. It is not a toolkit for attacking or probing other identity providers.

SAML is not in v1. A later release can add SAML 2.0 for apps that cannot speak OIDC.

## What v1 does

- Local username/password users, stored on the data volume
- OIDC discovery, authorization-code flow, ID token, and UserInfo
- Signing keys generated at first boot and served as JWKS; JWT signing via [`josekit`](https://crates.io/crates/josekit) (no hand-rolled JWT crypto)
- Single sign-on across sign-ins, RP-initiated logout with confirmation, and token revocation
- Demo relying party that logs in, shows verified claims, and has **Log out** (RP session + IdP end-session)
- Brute-force throttle on the login form, CSRF-protected sign-in, and constant-time credential checks
- Durable state: sessions, codes and tokens in SQLite on the data volume, so a restart does not sign everyone out
- `keystone-idp user` CLI to add users and set passwords without hand-editing JSON
- Optional HTTPS profile behind Caddy

## Run with Docker Compose

Compose publishes **loopback only**: `127.0.0.1:3000` (IdP) and `127.0.0.1:8080` (demo app).

```bash
# Explicit LOCAL LAB opt-in (do not use this .env for production):
cp .env.example .env && docker compose up --build
```

The bare `docker-compose.yml` defaults to production and expects TLS: use the
TLS overlay, or the `.env` quick start above for a local lab.

Then open the demo app at http://localhost:8080/ and click **Log in**.

**First run.** With no users yet, the IdP sends you to a **Set up Keystone**
page to create the first admin (username, password, confirm). It asks for a
one-time setup code that the IdP prints when it starts:

```
docker compose logs idp
  Keystone has no users yet.
  Open http://localhost:3000/setup from this machine and enter setup code: ABCD-EFGH-JKMN
```

The page is only served to this machine, and the code changes on every
restart until the first admin exists; then `/setup` is gone for good. After
that you are back at the sign-in you started, and every later sign-in is just
username and password. The login page never pre-fills credentials.

**Password length.** Passwords are at least 12 characters and at most 72 bytes
in UTF-8 (fewer characters if the password has accents or emoji), because
bcrypt ignores everything past 72 bytes. `/setup`, `keystone-idp user add` and
`keystone-idp user passwd` refuse a longer password. At sign-in, a password
over 72 bytes fails like a wrong password. If a password was set longer than 72
bytes before this limit, it was stored as its first 72 bytes; reset it with
`keystone-idp user passwd`.

IdP discovery: http://localhost:3000/.well-known/openid-configuration

Development is **opt-in**: only exact `KEYSTONE_DEV=1` or `KEYSTONE_DEV=true`
enables the local lab. Unset, empty, `0`, `false`, or any other value means
production. `.env.example` explicitly opts into the loopback lab and its
`local-demo-secret`; base Compose has **no client-secret fallback** and defaults
to production. Do not copy the lab `.env` to a deployment.

Outside development, `ISSUER` must start with an exact lowercase `https://`
followed by a non-empty host, with no surrounding or inner whitespace, or the
IdP refuses to boot (#106): a plain-http `ISSUER` drops `Secure` cookies and HSTS. Dev mode
still allows `http://localhost` and `http://127.0.0.1`. The default
`docker-compose.yml` is production with `ISSUER=http://localhost:3000`, so for
the loopback lab copy `.env.example` (which sets `KEYSTONE_DEV=1`); for a real
deployment use the TLS overlay.

For production, remove the dev flag and supply `DEMO_CLIENT_SECRET` (also wired
to the demo app's `CLIENT_SECRET`). Generate it with `openssl rand -hex 32` and
store it securely, not in source. Boot rejects denylisted values and secrets
with fewer than 32 non-whitespace characters or 8 distinct characters. The same
production rule applies to an optional `KEYSTONE_DEMO_PASSWORD`; leave it empty
for first-run setup or use per-user password hashes instead. This heuristic is
not an entropy guarantee: use unique random secrets. Signing/cookie keys stay
on the `keystone-data` volume. The TLS overlay forces `KEYSTONE_DEV=0` in **both**
services even when the shell or `.env` requests dev; replace the lab secret
before using TLS. TLS also requires an explicit `IDP_INTERNAL_URL` pointing to
an HTTPS IdP origin reachable from the demo container with a trusted certificate.
The old private `http://idp:3000` hop is dev-only and is not silently allowed in
production; base Compose permits overriding it with `IDP_INTERNAL_URL` too.
The localhost/internal-CA Caddy example is **not** a real-domain production
configuration: arrange DNS, certificate trust and reachability before using it.
For that path — ACME, HSTS, public `ISSUER`, and proxy trust — see
[docs/deploy-tls.md](docs/deploy-tls.md).

Regression checks (Docker Compose v2 required; starts no containers):
`python3 scripts/check-compose-production.py`.

Stop with Ctrl+C, or `docker compose down`. Add `-v` only if you also want to wipe generated keys.

The containers run as unprivileged uid 1000 (`keystone` in the Rust IdP
image, `node` in the others), and `/data` is created owned by that user so the
`keystone-data` volume inherits it. A volume created by an older root-running
image keeps its old ownership and the IdP will fail to write its keys --
`docker compose down -v` once to recreate it.

**Upgrading from the JS IdP:** the Rust IdP takes over the existing
`keystone-data` volume. It reads the same `jwks.json` and `cookie-keys.txt`,
so the signing key, and every token signed with it, stays valid. It does not
read the JS `state.db`, so everyone signs in once more after the switch.
Users now live on the volume (`/data/users.json`) rather than in the image, so
the first start after upgrading opens first-run setup. To keep your existing
users instead, copy your old `users.json` onto the volume before the first
sign-in:

```bash
docker compose exec -T idp sh -c 'cat > /data/users.json && chmod 600 /data/users.json' < users.json
docker compose restart idp
```

Compose no longer maps `localhost` into the containers. The browser reaches the
IdP at the published `http://localhost:3000` while the demo app reaches it over
the compose network at `http://idp:3000` (`IDP_INTERNAL_URL`). The issuer that
tokens are validated against stays the public one either way, and ports stay
bound to loopback. The previous `extra_hosts: localhost:host-gateway` only
worked where the host gateway can reach a loopback-published port, which rules
out Linux.

## Managing users

Users live on the data volume (`/data/users.json` under compose). Edit the
file with the built-in CLI rather than by hand -- it generates the bcrypt
hash, rejects placeholder and short passwords, and writes atomically. The IdP
reads `users.json` at boot, so restart it after a change.

```bash
docker compose exec idp keystone-idp user list
docker compose exec idp keystone-idp user add ann --email ann@example.com --name "Ann Example" --email-verified
docker compose exec idp keystone-idp user passwd ann
docker compose exec idp keystone-idp user remove ann
docker compose restart idp
```

Without Docker, point `USERS_FILE` at the same file the IdP reads and run the
binary directly:

```bash
cd idp-rs
USERS_FILE=./data/users.json cargo run -q -p keystone-idp -- user list
```

The password is prompted for with echo off, or taken from
`KEYSTONE_NEW_PASSWORD` when stdin is not a terminal. It is never passed as an
argument, which would leave it in shell history and the process list.

A user with its own `password_hash` ignores `KEYSTONE_DEMO_PASSWORD`. Exactly
one user may go without a hash and fall back to that variable; a second one is
refused at boot rather than silently sharing a password.

## State and storage

Everything durable lives in `DATA_DIR` (the `keystone-data` volume under
compose), all at mode 0600:

| File | Contents |
| --- | --- |
| `jwks.json` | Signing key |
| `cookie-keys.txt` | Cookie signing keys |
| `keystone.db` (+ `-wal`, `-shm`) | Sessions, interactions, authorization codes, tokens, failed-login counters |
| `state.db` | Left by the old JS IdP on an upgraded volume; unused, safe to delete |

`keystone.db` is SQLite (bundled into the binary, so there is no system
library to match) in WAL mode. Expired rows are pruned every 10 minutes and
ignored on read.

Failed-login counters and lockouts are in `keystone.db` too, so restarting
the IdP does not lift a lockout. Idle counters are pruned and the table has a hard
ceiling of 10,000 keys: the oldest unlocked counters are evicted to make room,
but a live lockout never is. If the table is full of live lockouts, sign-ins
that would need a new counter get `429` until the earliest lockout ends. If
the IdP cannot read or save a counter (disk full or read-only), it refuses
sign-ins with `429` for a minute rather than allow unlimited guesses.

## Optional HTTPS

The default profile is plain HTTP on loopback so a first run needs no
certificate trust. To put Caddy in front with TLS:

```bash
docker compose -f docker-compose.yml -f docker-compose.tls.yml up --build
# once, to trust Caddy's local CA:
docker compose -f docker-compose.yml -f docker-compose.tls.yml exec caddy caddy trust
```

IdP moves to `https://localhost:3443` and the demo app to
`https://localhost:8443`; neither container publishes a port of its own any
more. The issuer becomes HTTPS, so session and CSRF cookies gain `Secure`.

The overlay sets `KEYSTONE_TRUST_PROXY=1` and `KEYSTONE_TRUSTED_PROXIES` to
Caddy's fixed address, so the login throttle keys on the client address
Caddy appends to `X-Forwarded-For` (the rightmost hop that is not a trusted
proxy), and only for requests that really come from Caddy. The flag without
the list refuses to boot. First-run `/setup` ignores forwarded headers and is
`403` behind Caddy, so finish setup on the default profile first (see
[First run](docs/deploy-tls.md#first-run-before-the-tls-overlay)). The IdP
reads `X-Forwarded-Proto` and `X-Forwarded-Host` only from an allowlisted
proxy, and only for its debug log; cookie `Secure` flags and HSTS follow the
`ISSUER` scheme, which the overlay sets to
`https://localhost:3443`.

That overlay is a localhost lab: Caddy's internal CA and loopback binds. It
already forces production mode and an HTTPS back-channel URL, but it is not
a real-domain configuration. For a public certificate, HSTS at the proxy,
production `ISSUER` settings, and the limits of proxy trust today, see
[Deploy with a real domain and TLS](docs/deploy-tls.md).

## Run without Docker

The IdP needs a Rust toolchain; the demo app needs Node.js 22+. See
[`idp-rs/README.md`](idp-rs/README.md#run-locally) for the IdP's own options.

```bash
export KEYSTONE_DEMO_PASSWORD='your-lab-password'
export DEMO_CLIENT_SECRET='your-lab-secret'   # or KEYSTONE_DEV=1 with local-demo-secret
export KEYSTONE_DEV=1   # local lab: production mode refuses a plain-http ISSUER

# terminal 1 -- the IdP
cd idp-rs
ISSUER=http://localhost:3000 cargo run -p keystone-idp

# terminal 2 -- the demo app
cd demo-app
npm install
npm start
```

With no users yet the IdP opens first-run setup (the setup code is printed to
its log); create the first admin, then sign in. Same URLs as above.

## Demo-app end-to-end

`scripts/demo-e2e.sh` signs in through the real demo app (authorization code,
PKCE, SSO, then RP-initiated logout). It talks to an already-running IdP and
demo app; it does not start them.

Required env (the script refuses to run without a real password):

- `KEYSTONE_DEMO_PASSWORD` — the user it signs in as (default username
  `alice`, override with `KEYSTONE_USERNAME`)
- `DEMO_CLIENT_SECRET` or `CLIENT_SECRET` — already required to start the
  demo app; the script does not need a separate copy if the app is up

Optional, with defaults: `ISSUER` (`http://localhost:3000`), `DEMO_URL`
(`http://localhost:8080`), `EXPECT_SUB` (`usr_alice`). `IDP_INTERNAL_URL` is
not required for this local loopback path.

```bash
export KEYSTONE_DEMO_PASSWORD='your-lab-password'
export DEMO_CLIENT_SECRET='your-lab-secret'   # already set if the app is running
# terminal 1: the IdP; terminal 2: cd demo-app && npm start
bash scripts/demo-e2e.sh
```

## OIDC curl walkthrough

With the IdP running, either run the helper (password from env, never a shipped default):

```bash
export KEYSTONE_DEMO_PASSWORD='your-lab-password'
bash scripts/oidc-walkthrough.sh
```

or step through the authorization-code flow by hand. Stay on one host for the
whole flow (`localhost`, the default `ISSUER`; the helper defaults to it too),
because the login page is tied to the browser by a host-only cookie and
switching between `localhost` and `127.0.0.1` loses it. Use the password you
set, not `changeme`.

### 1. Discovery

```bash
curl -sS http://127.0.0.1:3000/.well-known/openid-configuration
```

Note `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, and `jwks_uri`. Default paths are `/auth`, `/token`, `/me`, and `/jwks`.

### 2. Authorization request

PKCE with `S256` is mandatory on every authorization-code flow (RFC 7636). Make a
random `code_verifier` (43-128 characters from `A-Z a-z 0-9 - . _ ~`) and send
its `code_challenge`, the unpadded base64url SHA-256 of the verifier (43
characters).

```bash
CODE_VERIFIER=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | python3 -c 'import base64,hashlib,sys; print(base64.urlsafe_b64encode(hashlib.sha256(sys.stdin.buffer.read()).digest()).rstrip(b"=").decode())')
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  "http://127.0.0.1:3000/auth?client_id=keystone-demo&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&response_type=code&scope=openid%20profile%20email&state=walkthrough&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256"
```

A request without `code_challenge`, without `code_challenge_method`, with
`plain` or any method other than `S256`, or with a malformed challenge is
redirected to the registered `redirect_uri` with `error=invalid_request` and an
`error_description` (and your `state`). A bad `client_id` or `redirect_uri` is
refused with a 400 and never redirected. Discovery lists
`"code_challenge_methods_supported": ["S256"]`.

Follow the `Location` to `/interaction/<uid>` (the login page).

### 3. Login

Fetch the login page first. It sets a `SameSite=Strict` CSRF cookie and carries
the matching `csrf_token` field; the POST is refused with 403 without both.

```bash
curl -sS -c cookies.txt -b cookies.txt \
  'http://127.0.0.1:3000/interaction/<uid>' \
  | grep -o 'name="csrf_token" value="[^"]*"'
```

```bash
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  -X POST 'http://127.0.0.1:3000/interaction/<uid>/login' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'csrf_token=<csrf_token>' \
  --data-urlencode 'username=alice' \
  --data-urlencode "password=$KEYSTONE_DEMO_PASSWORD"
```

The token rotates on each re-render, so read a fresh one from the response if
a sign-in attempt fails. Five failed attempts for the same username or client
address earn a `429` with `Retry-After` for 15 minutes.

Follow redirects until the callback URL contains `code=`. The demo app then 303s to `/` so the code does not linger in the query string.

### 4. Token exchange

Use HTTP Basic via `Authorization` (not `curl -u`, which trips gitleaks `curl-auth-user`). The client secret stays in env; nothing is committed.

```bash
BASIC=$(printf '%s' "keystone-demo:${DEMO_CLIENT_SECRET}" | python3 -c 'import sys,base64; print(base64.b64encode(sys.stdin.buffer.read()).decode())')
curl -sS -H "Authorization: Basic ${BASIC}" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=<authorization-code>' \
  --data-urlencode 'redirect_uri=http://localhost:8080/callback' \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  http://127.0.0.1:3000/token
```

`code_verifier` is required. A missing, malformed or wrong verifier gets `400
invalid_grant`, and the code is used up by that attempt: retrying the same code
with the right verifier fails too. Start a new sign-in for a new code.

The JSON includes `id_token` and `access_token`. The IdP signs the ID token with the runtime JWKS key.

### 5. UserInfo

```bash
curl -sS -H 'Authorization: Bearer <access_token>' \
  http://127.0.0.1:3000/me
```

You should see `sub`, `name`, `preferred_username`, `email`, and `email_verified` for the local user.

## Demo client

| Field | Local-dev value |
| --- | --- |
| client_id | `keystone-demo` |
| client_secret | override `DEMO_CLIENT_SECRET`; `local-demo-secret` only with `KEYSTONE_DEV=1` |
| redirect_uri | `http://localhost:8080/callback` |
| grant | authorization_code |
| scopes | `openid profile email` |

Override with environment variables (`DEMO_CLIENT_ID`, `DEMO_CLIENT_SECRET`, `DEMO_REDIRECT_URI` on the IdP; matching `CLIENT_*` / `REDIRECT_URI` on the demo app). Do not commit a real `.env` or production secrets.

`IDP_INTERNAL_URL` (demo app, optional) is the address this process uses to
reach the IdP when it differs from the public `ISSUER` -- the compose network
hop. Only the back-channel calls (token, UserInfo, JWKS) move; the browser
still follows the public authorization and end-session URLs, and the issuer in
the ID token is unchanged. Plain HTTP to a non-loopback host needs
`KEYSTONE_DEV=1`.

After a successful login the demo app shows **Log out**. That clears the RP session cookie and sends you to the IdP `/session/end`. `/` then has no ID token claims.

## Layout

```
idp-rs/              OIDC provider (Rust: axum + josekit) and the `keystone-idp user` CLI
demo-app/            Relying party (express + openid-client)
fixtures/            Seed users.json the e2e scripts sign in against
scripts/             curl OIDC walkthrough, demo-app end-to-end, login-throttle check
docker-compose.yml       IdP on 127.0.0.1:3000, demo app on 127.0.0.1:8080
docker-compose.tls.yml   Optional Caddy TLS overlay (3443 / 8443)
Caddyfile                Reverse proxy config for that overlay
docs/audit-events.md     Structured JSON audit event schema and lockout alert rules
docs/backup-restore.md   Online SQLite backup, restore, and upgrade rollback runbook
docs/deploy-tls.md       Real-domain TLS, proxy trust, and production ISSUER
docs/key-rotation.md     RS256 signing-key rotation and overlap runbook
```

## Roadmap

- SAML 2.0 IdP (later)
- Multi-factor authentication (TOTP)
- Shared throttle store for multi-host deployments (counters and lockouts already persist in `keystone.db` across restarts; separate hosts do not share them)
- Extra first-party apps besides the demo RP

## Security posture

To report a vulnerability, see [SECURITY.md](SECURITY.md). Use GitHub's
private vulnerability reporting; do not open a public issue.

Keystone has no independent security audit and no OpenID Certified / OIDC
conformance certification. v1 is a single-instance, local-user provider.
The table below is what it does and does not defend against, so the gaps
are on the record:


| Control | Status |
| --- | --- |
| Password storage | bcrypt, cost 10 |
| Failed-login throttle | 5 attempts per username and per client address, then a 15-minute `429`; counters persist in `keystone.db` across restarts and fail closed |
| Username enumeration | Every attempt pays the same bcrypt cost, so a miss and a hit are indistinguishable by timing |
| Login CSRF | Double-submit token in a `SameSite=Strict` cookie, compared in constant time |
| Placeholder credentials | Refused at boot -- including a `password_hash` a user file supplies for a denylisted password |
| First-run setup | Served only to this machine (loopback, or the container gateway under compose) and only with the one-time code from the IdP log; wrong codes are throttled; closed once the first admin exists |
| Transport | Plain HTTP on loopback only; non-loopback HTTP needs the labelled dev profile |
| Container | Runs as unprivileged uid 1000; Rust built `--locked` from `Cargo.lock`, Node dependencies from a lockfile with `--ignore-scripts` |
| Provider state | SQLite on the data volume at mode 0600; survives a restart |
| Session idle timeout | `KEYSTONE_SESSION_IDLE_SECS` (default `28800`, 8 hours; `0` or invalid values refuse to boot). Activity on login or `/auth` SSO reuse slides the idle clock forward (written at most once per minute), never past the 14-day absolute lifetime. Expired sessions are deleted and `ks_session` is cleared; already-issued access tokens keep their own expiry. |
| Proxy headers | Ignored unless `KEYSTONE_TRUST_PROXY=1` and the TCP peer is in `KEYSTONE_TRUSTED_PROXIES`; then the client is the rightmost `X-Forwarded-For` hop that is not a trusted proxy. The flag without the list refuses to boot. `/setup` never reads them. See [docs/deploy-tls.md](docs/deploy-tls.md#proxy-trust). |

Not covered in v1: multi-factor authentication, account lockout notification,
a shared throttle store across hosts (counters and lockouts persist across
restarts in `keystone.db`, but separate hosts each keep their own), password
policy beyond a length floor and the placeholder denylist, and automatic
certificate management inside the IdP (the shipped HTTPS profile uses Caddy's
local CA). Real-domain TLS and proxy trust are documented in
[docs/deploy-tls.md](docs/deploy-tls.md); HSTS and ACME stay the operator's
responsibility at the reverse proxy.

## Security CI

Pushes to `main` and pull requests run [`.github/workflows/security.yml`](.github/workflows/security.yml). These jobs do not need GitHub Advanced Security.

1. **gitleaks** — scans the repo for committed secrets (keys, tokens, passwords). This job runs first.
2. **npm audit** — after gitleaks, runs in `demo-app/`, which commits a `package-lock.json`, so CI installs with `npm ci --ignore-scripts` and fails on **moderate** or worse (`npm audit --audit-level=moderate`).
3. **cargo audit** — checks `idp-rs` against the RustSec advisory database (`--deny warnings`).

Dependabot opens weekly update PRs for npm, cargo, Actions, and the base images.

This is SAST only: no DAST, exploit payloads, or live scanning. See the Actions tab for reports.

`.github/workflows/test.yml` runs alongside it:

1. **unit (demo-app)** — `node --test` for the relying party.
2. **rust-idp** — `cargo fmt --check`, `clippy -D warnings`, `cargo test`, and the negative-boot gates.
3. **e2e** — starts the Rust IdP with the real demo app in front and runs the black-box scripts: the OIDC walkthrough, demo-app sign-in / SSO / logout, a signed-in session surviving a restart, first-run setup, and the brute-force lockout.

## License

MIT. See [LICENSE](LICENSE).
