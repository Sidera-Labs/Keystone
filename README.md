# Keystone

Self-hosted identity provider for your own SSO.

Keystone v1 is a local OpenID Connect (OIDC) authorization server. It stores users on this machine, shows a login page, and issues tokens for a bundled demo app. It is not a toolkit for attacking or probing other identity providers.

SAML is not in v1. A later release can add SAML 2.0 for apps that cannot speak OIDC.

## What v1 does

- Local username/password users (`idp/config/users.json`)
- OIDC discovery, authorization-code flow, ID token, and UserInfo
- Signing keys generated at runtime with [`jose`](https://github.com/panva/jose) and served as JWKS
- Protocol implementation via [`oidc-provider`](https://github.com/panva/node-oidc-provider) (no hand-rolled JWT crypto)
- Demo relying party that logs in, shows verified claims, and has **Log out** (RP session + IdP end-session)

## Run with Docker Compose

Compose publishes **loopback only**: `127.0.0.1:3000` (IdP) and `127.0.0.1:8080` (demo app).

```bash
cp .env.example .env
# set KEYSTONE_DEMO_PASSWORD to something that is not changeme/password/admin
# optional: override DEMO_CLIENT_SECRET before anything other than this personal lab
docker compose up --build
```

Then open:

- IdP discovery: http://127.0.0.1:3000/.well-known/openid-configuration
- Demo app: http://127.0.0.1:8080/

Sign in as username `michael` with the password you set in `KEYSTONE_DEMO_PASSWORD`. The IdP **will not boot** (and will not issue codes) if that value is missing or on the denylist (`changeme`, `password`, `admin`, …). The login page does not pre-fill a password.

`KEYSTONE_DEV=1` (default compose) is the labeled local-dev profile: it allows the shipped `local-demo-secret` client secret. Unset `KEYSTONE_DEV` and set a unique `DEMO_CLIENT_SECRET` before anything other than a personal lab. Secrets are not in git. Signing/cookie keys stay on the `keystone-data` volume.

Stop with Ctrl+C, or `docker compose down`. Add `-v` only if you also want to wipe generated keys.

## Run without Docker

Needs Node.js 22+.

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

```bash
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  -X POST 'http://127.0.0.1:3000/interaction/<uid>/login' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'username=michael' \
  --data-urlencode "password=$KEYSTONE_DEMO_PASSWORD"
```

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

After a successful login the demo app shows **Log out**. That clears the RP session cookie and sends you to the IdP `/session/end`. `/` then has no ID token claims.

## Layout

```
idp/                 OIDC provider (express + oidc-provider)
demo-app/            Relying party (express + openid-client)
scripts/             curl OIDC walkthrough
docker-compose.yml   IdP on 127.0.0.1:3000, demo app on 127.0.0.1:8080
```

## Roadmap

- SAML 2.0 IdP (later)
- Durable user store beyond a JSON file
- Extra first-party apps besides the demo RP

## Security CI

Pushes to `main` and pull requests run [`.github/workflows/security.yml`](.github/workflows/security.yml). These jobs do not need GitHub Advanced Security.

1. **gitleaks** — scans the repo for committed secrets (keys, tokens, passwords). This job runs first.
2. **npm audit** — after gitleaks, runs in `idp/` and `demo-app/`. Installs from `package-lock.json` when present (`npm ci`) and fails the check on **high** or **critical** advisories (`npm audit --audit-level=high`). Moderate findings do not fail the PR. Lockfiles are the audit seatbelt; if one is missing, CI installs from `package.json` and still uses the high-only fail threshold.

This is SAST only: no DAST, exploit payloads, or live scanning. See the Actions tab for reports.
