# Keystone

Self-hosted identity provider for your own SSO.

Keystone v1 is a local OpenID Connect (OIDC) authorization server, written in Rust ([`idp-rs/`](idp-rs/README.md)). The original JavaScript IdP in `idp/` is still in the repo as a fallback until it is retired. It stores users on this machine, shows a login page, and issues tokens for a bundled demo app. It is not a toolkit for attacking or probing other identity providers.

SAML is not in v1. A later release can add SAML 2.0 for apps that cannot speak OIDC.

## What v1 does

- Local username/password users (`idp/config/users.json`)
- OIDC discovery, authorization-code flow, ID token, and UserInfo
- Signing keys generated at first boot and served as JWKS; JWT signing via [`josekit`](https://crates.io/crates/josekit) (no hand-rolled JWT crypto)
- Single sign-on across sign-ins, RP-initiated logout with confirmation, and token revocation
- Demo relying party that logs in, shows verified claims, and has **Log out** (RP session + IdP end-session)
- Brute-force throttle on the login form, CSRF-protected sign-in, and constant-time credential checks
- Durable state: sessions, codes and tokens in SQLite on the data volume, so a restart does not sign everyone out
- `npm run user` (in `idp/`) to add users and set passwords without hand-editing JSON
- Optional HTTPS profile behind Caddy

## Run with Docker Compose

Compose publishes **loopback only**: `127.0.0.1:3000` (IdP) and `127.0.0.1:8080` (demo app).

```bash
cp .env.example .env
# optional: override DEMO_CLIENT_SECRET before anything other than this personal lab
docker compose up --build
```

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

IdP discovery: http://localhost:3000/.well-known/openid-configuration

`KEYSTONE_DEV=1` (default compose) is the labeled local-dev profile: it allows the shipped `local-demo-secret` client secret. Unset `KEYSTONE_DEV` and set a unique `DEMO_CLIENT_SECRET` before anything other than a personal lab. Secrets are not in git. Signing/cookie keys stay on the `keystone-data` volume.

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
the first start after upgrading opens first-run setup. To bring over an
existing `idp/config/users.json` instead, copy it in before the first sign-in:

```bash
docker compose exec -T idp sh -c 'cat > /data/users.json && chmod 600 /data/users.json' < idp/config/users.json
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

`idp/config/users.json` is the user list. Edit it with the CLI rather than by
hand -- it generates the bcrypt hash, rejects placeholder and short passwords,
and writes atomically.

```bash
cd idp-rs
export USERS_FILE=../idp/config/users.json
cargo run -q -p keystone-idp -- user list
cargo run -q -p keystone-idp -- user add ann --email ann@example.com --name "Ann Example" --email-verified
cargo run -q -p keystone-idp -- user passwd ann
cargo run -q -p keystone-idp -- user remove ann
docker compose restart idp   # the IdP reads users.json at boot
```

Under compose the users file is on the data volume, so run the CLI in the
container instead: `docker compose exec idp keystone-idp user add ann`, then
`docker compose restart idp`.

The same commands work as `npm run user ...` in `idp/` (the JS CLI) until it
is retired; both write the same file format and bcrypt hashes either IdP
accepts.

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
| `keystone.db` (+ `-wal`, `-shm`) | Sessions, interactions, authorization codes, tokens |
| `state.db` | The JS IdP's state, if it ever ran on this volume; unused by Rust |

`keystone.db` is SQLite (bundled into the binary, so there is no system
library to match) in WAL mode. Expired rows are pruned every 10 minutes and
ignored on read.

Login-throttle counters are still per-process and are not in `keystone.db`,
so a restart forgives them and a second instance would not share them.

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

`KEYSTONE_TRUST_PROXY=1` (set by the overlay) tells the IdP to read the scheme
and client address from `X-Forwarded-*`. Only set it when something really is
in front: otherwise a client can spoof its own address and hand itself a fresh
login-throttle bucket per request.

## JS IdP (fallback)

The previous JavaScript IdP stays runnable beside the Rust one until it is
retired:

```bash
docker compose --profile js up --build
```

| | Rust (default) | JS (`js` profile) |
| --- | --- | --- |
| IdP | http://localhost:3000 | http://127.0.0.1:3001 |
| Demo app | http://localhost:8080 | http://127.0.0.1:8081 |

The JS stack uses `127.0.0.1` on purpose: browsers scope cookies by host, not
by port, so the two stacks' sign-ins stay apart. It uses the same `.env`
secrets and boot gates and keeps its own `keystone-js-data` volume, so the two
never write one data dir at once. A `keystone-rs-data` volume left over from
the earlier `rust` preview profile is no longer used; `docker volume rm` it.

## Run without Docker

This runs the JS IdP; for the Rust one, see [`idp-rs/README.md`](idp-rs/README.md#run-locally). Needs Node.js 22+.

```bash
export KEYSTONE_DEMO_PASSWORD='your-lab-password'
export DEMO_CLIENT_SECRET='your-lab-secret'   # or KEYSTONE_DEV=1 with local-demo-secret

# terminal 1
cd idp
npm install
ISSUER=http://localhost:3000 npm start

# terminal 2
cd demo-app
npm install
npm start
```

Same URLs and demo user as above.

## OIDC curl walkthrough

With the IdP running, either run the helper (password from env, never a shipped default):

```bash
export KEYSTONE_DEMO_PASSWORD='your-lab-password'
bash scripts/oidc-walkthrough.sh
```

or step through the authorization-code flow by hand. Use `127.0.0.1` and the password you set — not `changeme`.

### 1. Discovery

```bash
curl -sS http://127.0.0.1:3000/.well-known/openid-configuration
```

Note `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, and `jwks_uri`. Default paths are `/auth`, `/token`, `/me`, and `/jwks`.

### 2. Authorization request

```bash
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  'http://127.0.0.1:3000/auth?client_id=keystone-demo&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&response_type=code&scope=openid%20profile%20email&state=walkthrough'
```

Follow the `Location` to `/interaction/<uid>` (the login page). Confidential demo client does not require PKCE; the demo app still uses PKCE.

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
  --data-urlencode 'username=michael' \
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
  http://127.0.0.1:3000/token
```

The JSON includes `id_token` and `access_token`. oidc-provider signs the ID token with the runtime JWKS key.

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
idp-rs/              OIDC provider (Rust: axum + josekit), the compose default
idp/                 Previous JS IdP (express + oidc-provider), compose profile `js`
idp/bin/             User-management CLI
demo-app/            Relying party (express + openid-client)
scripts/             curl OIDC walkthrough, demo-app end-to-end, login-throttle check
docker-compose.yml       IdP on 127.0.0.1:3000, demo app on 127.0.0.1:8080
                         (profile `js`: JS IdP on 3001, its demo on 8081)
docker-compose.tls.yml   Optional Caddy TLS overlay (3443 / 8443)
Caddyfile                Reverse proxy config for that overlay
```

## Roadmap

- SAML 2.0 IdP (later)
- Multi-factor authentication (TOTP)
- Shared throttle store so counters hold across instances
- Extra first-party apps besides the demo RP

## Security posture

What v1 does and does not defend against, so the gaps are on the record:

| Control | Status |
| --- | --- |
| Password storage | bcrypt, cost 10 |
| Failed-login throttle | 5 attempts per username and per client address, then a 15-minute `429` |
| Username enumeration | Every attempt pays the same bcrypt cost, so a miss and a hit are indistinguishable by timing |
| Login CSRF | Double-submit token in a `SameSite=Strict` cookie, compared in constant time |
| Placeholder credentials | Refused at boot -- including a `password_hash` a user file supplies for a denylisted password |
| First-run setup | Served only to this machine (loopback, or the container gateway under compose) and only with the one-time code from the IdP log; wrong codes are throttled; closed once the first admin exists |
| Transport | Plain HTTP on loopback only; non-loopback HTTP needs the labelled dev profile |
| Container | Runs as unprivileged uid 1000; Rust built `--locked` from `Cargo.lock`, Node dependencies from a lockfile with `--ignore-scripts` |
| Provider state | SQLite on the data volume at mode 0600; survives a restart |
| Proxy headers | Ignored unless `KEYSTONE_TRUST_PROXY=1` |

Not covered in v1: multi-factor authentication, account lockout notification,
a shared throttle store (counters are per-process, so a multi-instance
deployment needs one), password policy beyond a length floor and the
placeholder denylist, and automatic certificate management for a real domain
(the HTTPS profile uses Caddy's local CA).

## Security CI

Pushes to `main` and pull requests run [`.github/workflows/security.yml`](.github/workflows/security.yml). These jobs do not need GitHub Advanced Security.

1. **gitleaks** — scans the repo for committed secrets (keys, tokens, passwords). This job runs first.
2. **npm audit** — after gitleaks, runs in `idp/` and `demo-app/`. Both packages commit a `package-lock.json`, so CI installs with `npm ci --ignore-scripts` and fails on **moderate** or worse (`npm audit --audit-level=moderate`). Dependabot opens weekly update PRs for npm, Actions, and the base images.

This is SAST only: no DAST, exploit payloads, or live scanning. See the Actions tab for reports.

`.github/workflows/test.yml` runs alongside it:

1. **unit** — `node --test` in each package.
2. **integration** — boots the IdP and runs `scripts/oidc-walkthrough.sh` (discovery, authorization code, CSRF login, token exchange, UserInfo) plus `scripts/check-throttle.sh`, which fails the build if a brute-force run is not locked out.

## License

MIT. See [LICENSE](LICENSE).
