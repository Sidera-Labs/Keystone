# Deploy Keystone with a real domain and TLS

The compose TLS overlay (`docker-compose.tls.yml`) is a **localhost lab**. It
uses Caddy's internal CA and binds only to `127.0.0.1`. It already forces
production mode (`KEYSTONE_DEV=0` in both services) and requires an explicit
HTTPS `IDP_INTERNAL_URL`, but it is still not a real-domain deployment:
browsers have to trust Caddy's local CA, and the ports stay on loopback.

This page describes how to put Keystone on a real domain with a public
certificate, what the IdP actually trusts today, and the gaps you have to
close yourself.

## What has to be true

1. **`ISSUER` is the public HTTPS origin.** Browsers, discovery
   (`/.well-known/openid-configuration`), authorization redirects, and the
   `iss` claim all use this value. Set it to exactly what users type, for
   example `https://idp.example.com` — scheme, host, and port if it is not
   443. Do not use an internal hostname or `http://`.

2. **A TLS terminator sits in front of the IdP.** Keystone itself speaks
   HTTP. Terminate TLS at a reverse proxy (Caddy, nginx, or another ACME
   client) with a certificate the browsers trust. The IdP does not manage
   certificates and does not send `Strict-Transport-Security`.

3. **The IdP must not be reachable except through that proxy.** See
   [Proxy trust](#proxy-trust). `KEYSTONE_TRUST_PROXY` is a boolean, not an
   allowlist.

4. **Session and CSRF cookies become `Secure` when `ISSUER` starts with
   `https:`.** The IdP does not read `X-Forwarded-Proto`, `X-Forwarded-Host`,
   or the standardized `Forwarded` header to decide the cookie flag. If
   `ISSUER` is HTTPS, cookies get `Secure`; if it is HTTP, they do not. The
   demo app does the same from its public `REDIRECT_URI`.

5. **Run in production mode.** Development is opt-in: only the exact values
   `KEYSTONE_DEV=1` or `KEYSTONE_DEV=true` enable it. Unset, empty, `0`, or
   any other value is production. Base compose defaults `KEYSTONE_DEV` to `0`
   and has no client-secret fallback; you must set a unique
   `DEMO_CLIENT_SECRET` (`openssl rand -hex 32` is fine). Production also
   rejects secrets (and an optional demo password) shorter than 32
   non-whitespace characters or with fewer than 8 distinct characters. Do
   not copy `.env.example` to a deployment — that file is an explicit
   loopback-lab opt-in and still contains `local-demo-secret`. The TLS
   overlay forces `KEYSTONE_DEV=0` in both services even if the shell or
   `.env` requests dev.

6. **The relying party's back channel must also be HTTPS in production.**
   The demo app uses `IDP_INTERNAL_URL` when the process cannot reach the
   public `ISSUER` (for example, on a compose network). A non-loopback HTTP
   URL is allowed only with `KEYSTONE_DEV=1` or `true`. In production, point
   `IDP_INTERNAL_URL` at an HTTPS origin the container trusts, or omit it and
   let the app use the public `ISSUER` if that origin is reachable.

## Obtaining a real certificate

The shipped `Caddyfile` issues a certificate from Caddy's **local CA** for
`https://localhost:3443` and `https://localhost:8443`, and it disables
automatic HTTP→HTTPS redirects. That is why the overlay asks you to run
`caddy trust`. A real domain should use a public CA instead.

**Caddy (ACME).** Give Caddy the public hostname, publish ports 80 and 443,
and let it obtain and renew a Let's Encrypt (or other ACME) certificate:

```caddy
# Illustrative — not the shipped localhost Caddyfile.
idp.example.com {
	reverse_proxy idp:3000
	header {
		Strict-Transport-Security "max-age=31536000"
	}
}

app.example.com {
	reverse_proxy demo-app:8080
	header {
		Strict-Transport-Security "max-age=31536000"
	}
}
```

Caddy will request a certificate once those names resolve to the host and
port 80 is reachable for the HTTP-01 challenge (or use a DNS challenge if 80
cannot be opened).

**nginx (or another proxy) plus Certbot.** Terminate TLS on nginx, proxy to
the IdP's internal port, and set `proxy_set_header X-Forwarded-For` so the
proxy overwrites any client-supplied value. Obtain and renew certificates
with Certbot or another ACME client. Send HSTS from nginx, for example
`add_header Strict-Transport-Security "max-age=31536000" always;`.

Keystone does not read `X-Forwarded-Proto`. Configuring the proxy to pass it
is fine and is Caddy's default, but it has no effect on cookie flags or
discovery URLs. Those come from `ISSUER`.

## Ports

Default compose publishes `127.0.0.1:3000` (IdP) and `127.0.0.1:8080` (demo
app). The TLS overlay unpublishes both and publishes `127.0.0.1:3443` and
`127.0.0.1:8443` on Caddy only.

For a real domain:

- Publish **80** (ACME HTTP-01) and **443** on the proxy, on the interfaces
  that should accept public traffic.
- Do **not** publish the IdP's `:3000` or the demo app's `:8080` on a public
  address. Leave them on the internal network so clients cannot bypass the
  proxy.

## Proxy trust

`KEYSTONE_TRUST_PROXY` is off unless the environment value is `1`, `true`, or
`yes` (case-insensitive, surrounding whitespace ignored).

When it is off, the IdP ignores forwarded headers. The login throttle and
first-run setup see the TCP peer address.

When it is on, the IdP honors **one** header, and only for the client address
used by the login throttle and `/setup` locality:

- `X-Forwarded-For`: the **leftmost** non-empty entry, after splitting on
  commas and trimming, matching Express `trust proxy: true`. If the header is
  missing or empty, it falls back to the TCP peer.

It does **not** honor `X-Forwarded-Proto`, `X-Forwarded-Host`, or
`Forwarded`.

### How to restrict trust today

There is **no** configuration for a list of trusted proxy addresses or
CIDRs. Turning the flag on trusts `X-Forwarded-For` on every request that
reaches the process, from any peer.

The only safe way to use it is:

1. Set `KEYSTONE_TRUST_PROXY=1` only when a reverse proxy really is in front.
2. Make the IdP unreachable except through that proxy (do not publish
   `:3000` to the internet or to untrusted networks).
3. Configure the proxy to **overwrite** `X-Forwarded-For` with the address it
   actually saw, rather than leaving a client-supplied value at the front.
   Caddy's `reverse_proxy` overwrites it by default. If a client can set the
   leftmost entry, they get a fresh throttle bucket on every request, and
   they may also appear to be a local address for first-run setup (see
   below).

If you cannot keep the IdP off the public network, leave
`KEYSTONE_TRUST_PROXY` unset. Throttle keys will then be the proxy's own
address, which is coarser but not spoofable.

### `KEYSTONE_SETUP_TRUST_GATEWAY`

First-run setup (`/setup`) is only served to "this machine": loopback
addresses, plus — when this flag is set — the container's default IPv4
gateway read from `/proc/net/route` (Linux only). Compose sets the flag
because traffic through a published port arrives from the network gateway,
not from `127.0.0.1`.

**Never set this flag off-host, and never set it when the IdP port is
published on a public interface (`0.0.0.0` or a routable address).** Anyone
who can open that port would arrive from the same gateway and could reach
`/setup` (they would still need the one-time code from the IdP log). The
shipped compose file binds `127.0.0.1:3000` only; keep that bind if you use
the flag.

If `KEYSTONE_TRUST_PROXY` is also on, setup uses the same `X-Forwarded-For`
address as the throttle. A spoofed leftmost entry of `127.0.0.1` or the
gateway would pass the locality check. That is another reason the IdP must
not be reachable except through a proxy that overwrites the header — and a
reason to finish first-run setup on loopback before exposing the service,
then leave `/setup` closed (it is gone once the first admin exists).

On a host install (no container), leave the flag unset; loopback is enough.

## HSTS and Secure cookies

- **HSTS:** the IdP does not send `Strict-Transport-Security`. The shipped
  `Caddyfile` does not either. For a real domain, set HSTS on the TLS
  terminator, as in the Caddy and nginx examples above. Start with
  `max-age=31536000`. Add `includeSubDomains` only if you mean every
  subdomain of that name to be HTTPS-only.
- **Secure cookies:** automatic once `ISSUER` is an `https:` URL (IdP
  session, CSRF, and interaction-binding cookies). The demo app follows the
  scheme of `REDIRECT_URI`.
- **Other IdP HTML headers:** `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, a strict CSP
  (`default-src 'none'; style-src 'unsafe-inline'; …`), and
  `Referrer-Policy: no-referrer`. These are independent of TLS.

## Back-channel URL

Browsers always use the public `ISSUER`. Token exchange, UserInfo, and JWKS
from the demo app can go over a different origin, `IDP_INTERNAL_URL`, so a
container does not have to hairpin through the host's published port.

Rules on the current code:

- Discovery is fetched from the internal origin, but the document's
  `issuer` must still equal the public `ISSUER`.
- Only the endpoints this process calls are rewritten to the internal
  origin. Redirects and token audience stay public.
- Loopback HTTP (`localhost`, `127.0.0.1`, `::1`) is allowed without a dev
  flag.
- Any other HTTP URL is allowed only when `KEYSTONE_DEV` is exactly `1` or
  `true`. Production must use HTTPS for that hop, with a certificate the
  demo container trusts, or must omit `IDP_INTERNAL_URL` and reach the
  public `ISSUER` directly.

The shipped TLS overlay forces `KEYSTONE_DEV=0` and requires you to supply
an HTTPS `IDP_INTERNAL_URL` (it will not interpolate without one). The old
private `http://idp:3000` hop is dev-only. For the localhost lab you still
have to point that variable at an HTTPS origin the demo container trusts,
which the internal-CA overlay does not arrange by itself.

## Example: production-mode environment

This is an illustration, not a second official compose file. Adapt names,
secrets, and networks to your install. Generate the client secret yourself
(`openssl rand -hex 32`) and keep it out of git.

```yaml
# Overlay fragment — pair with your own proxy and networks.
services:
  idp:
    ports: !reset []          # not published; only the proxy reaches this
    environment:
      KEYSTONE_DEV: "0"
      ISSUER: https://idp.example.com
      DEMO_CLIENT_SECRET: ${DEMO_CLIENT_SECRET:?set a unique secret}
      DEMO_REDIRECT_URI: https://app.example.com/callback
      DEMO_POST_LOGOUT_URI: https://app.example.com/
      KEYSTONE_TRUST_PROXY: "1"
      # Leave unset unless the IdP port is published on host loopback only.
      KEYSTONE_SETUP_TRUST_GATEWAY: "0"
      KEYSTONE_DEMO_PASSWORD: ""   # first-run setup, or use hashed users

  demo-app:
    ports: !reset []
    environment:
      KEYSTONE_DEV: "0"
      ISSUER: https://idp.example.com
      # HTTPS, with a cert this container trusts — not http://idp:3000
      IDP_INTERNAL_URL: https://idp.example.com
      CLIENT_SECRET: ${DEMO_CLIENT_SECRET:?set a unique secret}
      REDIRECT_URI: https://app.example.com/callback
      POST_LOGOUT_URI: https://app.example.com/
```

If the demo app and the IdP share a private network and you want the back
channel to stay inside it, terminate TLS for the IdP on that network (or add
the public CA / your ACME cert to the demo image) and point
`IDP_INTERNAL_URL` at that HTTPS URL. Do not turn `KEYSTONE_DEV` on to make a
plain `http://idp:3000` hop "work" in production.

Complete first-run setup from the host (loopback, with the setup code from
`docker compose logs idp`) before opening port 443. After the first admin
exists, `/setup` is gone.

## What this does not cover

- **Multi-instance / high availability.** Login-throttle counters and
  lockouts are stored in `keystone.db`, so a restart does not lift a lockout.
  But attempts still in progress are only tracked by the process handling
  them, and replicas on separate hosts or volumes do not share the database.
  v1 expects a single IdP process on one data volume.
- **An independent security audit or an OIDC conformance certification.**
  Neither exists for Keystone today. See [Security posture](../README.md#security-posture)
  in the README.
- **A trusted-proxy allowlist, HSTS from the IdP, or `X-Forwarded-Proto`
  handling.** Those are gaps in the current code, documented above; close
  them at the proxy and in how you publish ports.
- **The localhost TLS overlay as a production path.** Internal CA and
  loopback binds are for a local lab only, even though the overlay already
  forces production mode and an HTTPS back channel.
