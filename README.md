# Keystone

Self-hosted identity provider for your own SSO.

Keystone v1 is a local OpenID Connect (OIDC) authorization server. It stores users on this machine, shows a login page, and issues tokens for a bundled demo app. It is not a toolkit for attacking or probing other identity providers.

SAML is not in v1. A later release can add SAML 2.0 for apps that cannot speak OIDC.

## What v1 does

- Local username/password users (`idp/config/users.json`)
- OIDC discovery, authorization-code flow, ID token, and UserInfo
- Signing keys generated at runtime with [`jose`](https://github.com/panva/jose) and served as JWKS
- Protocol implementation via [`oidc-provider`](https://github.com/panva/node-oidc-provider) (no hand-rolled JWT crypto)
- Demo relying party that logs in, exchanges the code, and shows verified ID token claims plus UserInfo

## Run with Docker Compose

From the repo root:

```bash
docker compose up --build
```

Then open:

- IdP discovery: http://localhost:3000/.well-known/openid-configuration
- Demo app: http://localhost:8080/

Sign in as:

- Username: `michael`
- Password: `changeme`

Those values are local-dev placeholders. Change `KEYSTONE_DEMO_PASSWORD` (and the demo client secret) before anything other than a personal lab. Signing keys and cookie keys are created on first boot under the `keystone-data` volume (`/data` in the IdP container). They are not in git.

Stop with Ctrl+C, or `docker compose down`. Add `-v` only if you also want to wipe generated keys.

## Run without Docker

Needs Node.js 22+.

```bash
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

With the IdP running, either run the helper:

```bash
bash scripts/oidc-walkthrough.sh
```

or step through the authorization-code flow by hand.

### 1. Discovery

```bash
curl -sS http://localhost:3000/.well-known/openid-configuration
```

Note `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, and `jwks_uri`. Default paths are `/auth`, `/token`, `/me`, and `/jwks`.

### 2. Authorization request

```bash
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  'http://localhost:3000/auth?client_id=keystone-demo&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fcallback&response_type=code&scope=openid%20profile%20email&state=walkthrough'
```

Follow the `Location` to `/interaction/<uid>` (the login page). Confidential demo client does not require PKCE; the demo app still uses PKCE.

### 3. Login

```bash
curl -sS -c cookies.txt -b cookies.txt -D - -o /dev/null \
  -X POST 'http://localhost:3000/interaction/<uid>/login' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'username=michael' \
  --data-urlencode 'password=changeme'
```

Follow redirects until the callback URL contains `code=`.

### 4. Token exchange

```bash
curl -sS -u 'keystone-demo:local-demo-secret' \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'code=<authorization-code>' \
  --data-urlencode 'redirect_uri=http://localhost:8080/callback' \
  http://localhost:3000/token
```

The JSON includes `id_token` and `access_token`. oidc-provider signs the ID token with the runtime JWKS key.

### 5. UserInfo

```bash
curl -sS -H 'Authorization: Bearer <access_token>' \
  http://localhost:3000/me
```

You should see `sub`, `name`, `preferred_username`, `email`, and `email_verified` for the local user.

## Demo client

| Field | Local value |
| --- | --- |
| client_id | `keystone-demo` |
| client_secret | `local-demo-secret` |
| redirect_uri | `http://localhost:8080/callback` |
| grant | authorization_code |
| scopes | `openid profile email` |

Override with environment variables (`DEMO_CLIENT_ID`, `DEMO_CLIENT_SECRET`, `DEMO_REDIRECT_URI` on the IdP; matching `CLIENT_*` / `REDIRECT_URI` on the demo app). Do not commit a real `.env` or production secrets.

## Layout

```
idp/                 OIDC provider (express + oidc-provider)
demo-app/            Relying party (express + openid-client)
scripts/             curl OIDC walkthrough
docker-compose.yml   IdP on :3000, demo app on :8080
```

## Roadmap

- SAML 2.0 IdP (later)
- Durable user store beyond a JSON file
- Extra first-party apps besides the demo RP
