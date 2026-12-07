# Changelog

Notable changes to Keystone. Newest first.

## Unreleased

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
