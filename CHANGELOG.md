# Changelog

Notable changes to Keystone. Newest first.

## Unreleased

### Post-release QA fixes

- `scripts/oidc-walkthrough.sh` defaults `ISSUER` to `http://localhost:3000`,
  the IdP's default, instead of `http://127.0.0.1:3000`. The login page is
  tied to the browser by a host-only cookie, so the old default followed the
  `localhost` redirect from `/auth` onto `127.0.0.1`, lost the cookie and
  failed with "No csrf_token on the login page".
- The demo app sends `Content-Security-Policy` (with `frame-ancestors
  'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`
  and `Cache-Control: no-store` on every response, matching the IdP's pages.
- Docs: the "Run without Docker" example sets `KEYSTONE_DEV=1` (production
  mode refuses a plain-http `ISSUER` and the example lab password), the
  manual walkthrough says to stay on one host, `idp-rs/README.md` no longer
  links to an issue that does not exist in this repository, and
  `SECURITY.md` no longer describes the repository as private.
- The IdP startup log no longer says "JS idp/ remains compose default".
- Dependabot no longer proposes odd-numbered (non-LTS) Node.js majors such
  as `node:25-alpine` for the demo app image.

### CI hardening: cargo-deny, semgrep and gitleaks (#107, part B)

- New `idp-rs/deny.toml` for cargo-deny: licenses limited to an explicit
  allowlist of permissive licenses compatible with MIT (MIT, Apache-2.0,
  Apache-2.0 WITH LLVM-exception, BSD-3-Clause, 0BSD, Zlib, Unicode-3.0,
  Unlicense, BSL-1.0); advisories deny, with yanked crates denied; `bans`
  warns on duplicate versions and denies wildcard requirements; `sources`
  allows crates.io only. `security.yml` gets a `cargo-deny` job that runs
  `cargo deny --locked check`.
- New `semgrep` job in `security.yml`: the Semgrep registry rulesets for Rust,
  JavaScript, GitHub Actions and Dockerfiles, run from the
  `semgrep/semgrep:1.189.0` image pinned by digest. WARNING and ERROR findings
  fail the job. The three INFO findings from the rust `args` rule (the CLI
  subcommand checks in `main.rs`, not a security decision) are reported but
  do not fail it.
- The existing `gitleaks` job now uses the image pinned by digest and the new
  `.gitleaks.toml`. That config adds two narrow allowlists, both for known
  test fixtures and documented lab defaults. Each is attached to one rule
  with `targetRules` and uses `condition = "AND"`, so a finding is allowed
  only when both its path and the exact fixture value match:
  - the dummy client secret in `idp-rs/scripts/negative-boot.sh` and
    `scripts/check-compose-production.py` (rule `generic-api-key`);
  - `local-demo-secret`, the documented loopback-lab client secret that older
    README examples in the git history used in `curl -u` (rule
    `curl-auth-user`).
  Any other secret in these files is still reported. The allowlists use
  `targetRules` because a global allowlist that names a path makes gitleaks
  skip the whole file before scanning it.
- All new `uses:` are SHA-pinned, and the jobs run with the workflow's
  top-level `contents: read`.

### CI hardening: SHA-pinned actions, least-privilege permissions, CODEOWNERS (#107, part A)

- Every `uses:` in `.github/workflows/test.yml` and `security.yml` is pinned
  to a full commit SHA, with the version in a trailing comment:
  `actions/checkout` v7.0.1, `actions/setup-node` v7.2.0, `Swatinem/rust-cache`
  v2.9.3, `taiki-e/install-action` v2.90.18, and `dtolnay/rust-toolchain` at
  the `stable` branch head (it publishes no version tags, only a moving
  `stable` branch). Dependabot's `github-actions` ecosystem stays on, so the
  pins keep getting updated.
- `test.yml` gets a top-level `permissions: contents: read`. `security.yml`
  already had one. No job needs more.
- New `.github/CODEOWNERS`: `*` is owned by `@Sidera-Labs`, and so are the
  security-sensitive paths `/idp-rs/keystone-idp/src/`, `/.github/` and
  `/docker-compose*.yml`. The issue names `idp-rs/src/`, but the Rust sources
  live in `idp-rs/keystone-idp/src/`.

### Bounds on unauthenticated `/auth`: rate limit, pending lifetime and cap (#105, part 2)

- **Per-IP rate limit on `/auth`.** Each client IP may send
  `KEYSTONE_AUTH_RATE_LIMIT` `/auth` requests per
  `KEYSTONE_AUTH_RATE_WINDOW_SECS` (defaults 30 per 60 seconds). The client
  IP is the one the login throttle uses: the TCP peer, or, behind an
  allowlisted proxy, the rightmost untrusted `X-Forwarded-For` hop. Over the
  limit, `/auth` answers 429 with `Retry-After` on the error page and writes
  no row. The check runs before the query is parsed. The counters are held in
  memory (they reset on restart) and track at most 10 000 IPs. A window that
  is still counting is never dropped to make room, so rotating IPs cannot
  reset a count; a new IP is refused with 429 while every slot is live. They
  are kept apart from the login throttle's table on purpose: that table
  evicts unlocked tallies when full, so a flood of `/auth` IPs could
  otherwise push out login failure counts.
- **IPv6 clients are limited per /64.** The `/auth` rate limit keys an IPv6
  client by its /64 prefix, so one host holding a whole /64 shares one
  allowance and cannot rotate addresses to dodge the limit or to fill the
  10 000-key map. IPv4 is keyed by the full address, and an IPv4-mapped
  IPv6 address (`::ffff:a.b.c.d`) is keyed as its IPv4 address. This applies
  to the TCP peer and to a client IP taken from a trusted proxy alike.
- **Pending sign-in lifetime: 10 minutes** (was 1 hour), set by
  `KEYSTONE_INTERACTION_TTL_SECS` (default 600). The `ks_interaction` cookie
  gets the same `Max-Age`. An expired row is refused when it is used. Expired
  rows are pruned at startup, every 10 minutes, and before each new
  pending row is written.
- **Global cap on pending sign-ins:** `KEYSTONE_PENDING_INTERACTIONS_MAX`
  live pending rows (default 10 000). When it is reached, a new `/auth` that
  would add a row gets 429 with `Retry-After: 60` and writes nothing. Expired
  rows are pruned first. Nothing is evicted to make room, so a sign-in in
  progress is never dropped. SSO reuse and `prompt=none` write no pending
  row and are not affected by the cap.
- **Scope (from Tess):** a `scope` that is sent must include `openid`; for
  example `profile email` is refused with an `invalid_scope` redirect. A
  missing or empty `scope` still defaults to `openid profile email`. Scopes
  may only be separated by single spaces (RFC 6749 §3.3): a tab or other
  whitespace, a double space, or a leading or trailing space is refused as
  `invalid_scope`.
- The four new env settings must be whole numbers of 1 or more. Any other
  value refuses to boot, so a typo cannot silently turn a limit off.
- New repeatable script `scripts/check-auth-flood.sh` (needs `IDP_BIN`): it
  sends 2,000 `/auth` requests from one IP to its own IdP and checks that at
  most the rate-limit allowance of pending rows was added, that `keystone.db`
  grew by less than 1 MB, and that some request got 429.
- **Breaking change:** `/auth` is now rate limited per IP, pending sign-ins
  expire after 10 minutes instead of 1 hour, and a scope without `openid` is
  refused.

### Bounds on unauthenticated `/auth`: size caps and a scope allowlist (#105, part 1)

- `/auth` checks the raw query string and every parameter before anything is
  written. Caps, in decoded bytes unless noted: the whole query string ≤ 4 KB
  (raw, percent-encoded); `state` and `nonce` ≤ 512 each; `client_id` ≤ 256;
  `redirect_uri` ≤ 2048; `scope` ≤ 256; `response_type`, `prompt`,
  `code_challenge` and `code_challenge_method` ≤ 128 each; any unknown
  parameter (name plus value) ≤ 512. A known parameter sent more than once is
  refused (RFC 6749 §3.1).
- Scope allowlist: only `openid`, `profile` and `email` are accepted, and
  duplicates are collapsed before the scope is stored. A missing or empty
  `scope` keeps the old default, `openid profile email`.
- Errors follow OAuth: when `client_id` and `redirect_uri` both match the
  registered client, the browser is redirected back with
  `error=invalid_request` (size caps, duplicates) or `error=invalid_scope`,
  plus `state` if it passed its cap. Otherwise the error page is shown with
  400. A query string over 4 KB is not parsed at all, so it always gets the
  error page. Refused requests write no pending sign-in row and set no cookie.
- The existing errors for a bad `client_id`, a bad `redirect_uri` or an
  unsupported `response_type` are unchanged (JSON, 400), and are checked
  before the scope.
- **Breaking change:** `/auth` requests with a `state` or `nonce` over 512
  bytes, a query over 4 KB, or a scope outside `openid profile email` (for
  example `offline_access`) used to be accepted and now get an error.
- Part 2 of #105 (the per-IP `/auth` rate limit, the 10-minute pending-row
  lifetime with pruning, and the global cap on pending rows) is not in this
  change.

### Production refuses a plain-http ISSUER (#106)

- Outside development (`KEYSTONE_DEV` is not exactly `1` or `true`), the IdP
  refuses to boot unless `ISSUER` starts with an exact lowercase `https://`
  followed by a non-empty host, with no surrounding or inner whitespace.
  `HTTPS://`, ` https://...` and a bare `https://` are refused. A plain-http
  `ISSUER` drops the `Secure` flag on cookies and turns off HSTS. The boot
  check, `Secure` cookies and HSTS share one helper, so they agree on what
  counts as https. The raw `ISSUER` is never normalized, because it is also the
  `iss` value. The error names `ISSUER` and the fix, including the local-lab
  quick start (`cp .env.example .env`, which sets `KEYSTONE_DEV=1`), and does
  not echo the value. There is no override flag.
- Development still allows `http://localhost` and `http://127.0.0.1` ISSUERs.
- `idp-rs/scripts/negative-boot.sh` gains cases for production with
  `http://example.com`, production with uppercase `HTTP://` and `HTTPS://`, a
  leading space before `https://`, a bare `https://` (no host), unset
  `KEYSTONE_DEV` with http, and dev with http loopback (boots). Its existing
  production cases now run with an https `ISSUER` so they still test their own
  refusal.
- **Breaking change:** a production deployment (or the default
  `docker-compose.yml`, which is production by default) with an `http://`
  `ISSUER` no longer boots. Use the TLS overlay (`ISSUER=https://...`) or, for a
  local loopback lab only, set `KEYSTONE_DEV=1` as `.env.example` does.

### `/setup` refuses proxied requests (#104)

- `/setup` (GET and POST) now answers `403` when the TCP peer is on
  `KEYSTONE_TRUSTED_PROXIES`, or when the request carries `Forwarded`, any
  `X-Forwarded-*` header, `X-Real-IP` or `Via`, even if the peer is loopback.
  A reverse proxy on the same host made every remote request look local.
  This applies whatever `KEYSTONE_TRUST_PROXY` is set to.
- Direct loopback with none of those headers still gets the form. The
  one-time setup code is still required on every POST.
- `scripts/check-first-run.sh` now expects `403` for loopback `/setup` with
  forwarded headers, and checks that direct loopback still gets `200`.
- **Breaking change:** if a local client or proxy sent forwarding headers to
  `/setup` on loopback, it now gets `403`. Finish setup directly on the host,
  through an SSH tunnel, or with `keystone-idp user add`.

### Passwords over 72 bytes are refused (bcrypt truncation, #103)

- bcrypt only uses the first 72 bytes of a password. `/setup`,
  `keystone-idp user add`, `keystone-idp user passwd` and a set
  `KEYSTONE_DEMO_PASSWORD` (refuses to boot) now refuse a password longer than
  72 UTF-8 **bytes** (bytes, not characters), before anything is hashed or
  stored. The setup form shows: "Use a password of 72 characters or fewer
  (fewer if it has accents or emoji)." On that error the password input gets
  `aria-invalid="true"` and `aria-describedby="password_help error"`, pointing
  at the error box (which now has `id="error"`). No password field has
  `maxlength`.
- At login, a submitted password over 72 bytes is refused as invalid
  credentials with the usual "Invalid username or password", still counts
  toward the throttle, and still spends one bcrypt verify so the timing matches
  a wrong password. It is never truncated and compared.
- The setup form hint now says the 72-byte limit.
- **Upgrade note:** a password that was longer than 72 bytes when it was set
  (before this change) was stored as its first 72 bytes, so that 72-byte prefix
  still signs in. Reset such passwords with `keystone-idp user passwd`.

### No-store on /token and /me; nosniff on every response (#102)

- One middleware layer in `http::app` adds `X-Content-Type-Options: nosniff`
  to every response: JSON, redirects, 3xx/4xx/5xx, `/jwks`, discovery,
  `/healthz`, the fallback 404 and router/extractor rejections (405, 415, 422).
  Like the HSTS layer, it keeps a value a handler already set, so the HTML
  pages that set `nosniff` themselves still send it once.
- Every `/token` response (success, OAuth error, 401, 405, 415) sends
  `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1). Every
  `/me` response (200 and 401) sends `Cache-Control: no-store`.
  `/token/revocation` returns an empty body and is unchanged.
- No new dependencies; existing HTML headers (CSP, Referrer-Policy, no-store)
  are unchanged.

### PKCE with S256 is required on every code flow (H1)

- `/auth` now requires `code_challenge` (43 base64url characters) and
  `code_challenge_method=S256`. A missing challenge, a missing method (it never
  defaults to `plain`), `plain`, any other method or a malformed challenge is
  redirected to the registered `redirect_uri` with `error=invalid_request`, an
  `error_description` and the client's `state`. A bad `client_id` or
  `redirect_uri` still gets a 400 and is never redirected. This applies to the
  SSO and `prompt=none` paths too.
- `/token` requires `code_verifier` (43-128 unreserved characters) and compares
  BASE64URL(SHA-256(verifier)) with the challenge stored at `/auth` in constant
  time. A missing, malformed or wrong verifier returns 400 `invalid_grant`, and
  the code is used up by that attempt, so retrying it with the right verifier also
  fails.
- Discovery advertises `code_challenge_methods_supported: ["S256"]`.
- SHA-256 comes from `openssl` (already in the tree through `josekit`), now a
  direct dependency. `scripts/oidc-walkthrough.sh`, `check-persistence.sh` and
  `check-throttle.sh` send S256 challenges; the demo app already did.
- **Breaking change:** clients that do not send S256 PKCE now get
  `error=invalid_request` from `/auth` and must start sending it. Codes and
  sign-ins started before the upgrade cannot be redeemed (no stored challenge).

### rand 0.10 (#82)

- Upgraded `rand` 0.8.8 → 0.10.4. Secret and token generation now goes
  through `security::fill_random`, which reads the operating system CSPRNG
  directly (`rand::rngs::SysRng`, i.e. `getrandom`). Lengths, encodings and
  entropy are unchanged.

### HSTS from the IdP; forwarded proto/host read only from trusted proxies (#85)

- In production, when `ISSUER` is `https:`, the IdP sends
  `Strict-Transport-Security: max-age=31536000` on every response.
  `KEYSTONE_HSTS_MAX_AGE` changes the max-age; `0` disables it. Off in dev.
- `X-Forwarded-Proto` and `X-Forwarded-Host` are read only when the TCP peer
  is in `KEYSTONE_TRUSTED_PROXIES`, and only for the debug log. URLs, cookie
  `Secure` flags and HSTS still follow `ISSUER`.

### Demo app uses `client_secret_basic` on the public-issuer discovery path (#89)

- `scripts/demo-e2e.sh` against a local IdP no longer needs
  `IDP_INTERNAL_URL`. The demo app was sending `client_secret_post` when
  that variable was unset, and the IdP only accepts `client_secret_basic`.

### `KEYSTONE_TRUSTED_PROXIES` refuses prefixes broader than /8 (IPv4) or /32 (IPv6) (#90)

- A `/1` split such as `0.0.0.0/1,128.0.0.0/1` (or the IPv6 and
  IPv4-mapped equivalents) no longer boots. The error names the entry and
  the limit. `10.0.0.0/8` and a single proxy address are still accepted.

### Breaking: `KEYSTONE_TRUST_PROXY` needs a trusted-proxy allowlist (#84)

- New `KEYSTONE_TRUSTED_PROXIES` (IPs/CIDRs). `X-Forwarded-For` is read only
  when the TCP peer is on it, and the client is the rightmost hop that is not
  a trusted proxy; a malformed header falls back to the peer.
- `KEYSTONE_TRUST_PROXY` without the list now refuses to boot, in dev too.
  **Upgrading:** add your proxy's address. The TLS overlay pins Caddy to
  `172.30.84.2` and lists only that.
- `/setup` still checks the TCP peer only (#86), so it is `403` behind a
  proxy; the page now says how to finish setup (SSH tunnel or
  `keystone-idp user add`).

### Breaking: development mode is opt-in with an exact value (#74)

- `KEYSTONE_DEV` turns on development mode only when it is exactly `1` or
  `true`, in both the IdP and the demo app. Any other value runs in
  production, including `yes`, `TRUE`, ` 1` (leading space), `0`, `false`, an
  empty string, or leaving it unset. In production, boot refuses placeholder
  secrets such as `local-demo-secret` and weak ones (fewer than 32
  non-whitespace characters or fewer than 8 distinct characters).
- **Upgrading:** if you relied on `KEYSTONE_DEV=yes` or similar for a local
  lab, change it to `KEYSTONE_DEV=1`. Deployments should leave it unset and
  set a unique random `DEMO_CLIENT_SECRET` (for example `openssl rand -hex 32`).
- Docker Compose no longer falls back to the `local-demo-secret` demo secret
  and defaults to `KEYSTONE_DEV=0`. `docker compose up` stops with an error
  until `DEMO_CLIENT_SECRET` is set. For the loopback lab, opt in explicitly
  with `.env.example`. The TLS overlay always forces production.

### Maintenance

- Removed the unused `tower-http` dependency from the Rust IdP.
- Rust IdP dependency updates: `bcrypt` 0.19, `base64` 0.23, `rusqlite` 0.43
  (bundled SQLite). `rand` stays on 0.8 for now; 0.10 needs code changes.
