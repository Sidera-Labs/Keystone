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
   certificates. It sends `Strict-Transport-Security` itself in production
   when `ISSUER` is `https:` (see [HSTS](#hsts-and-secure-cookies)).

3. **The IdP must not be reachable except through that proxy.** See
   [Proxy trust](#proxy-trust). Forwarded headers are believed only from the
   peers in `KEYSTONE_TRUSTED_PROXIES`.

4. **Session and CSRF cookies become `Secure` when `ISSUER` starts with
   `https:`.** The IdP never uses `X-Forwarded-Proto`, `X-Forwarded-Host`,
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

Keystone reads `X-Forwarded-Proto` and `X-Forwarded-Host` only when the TCP
peer is an allowlisted proxy, and only for diagnostics (debug log). They
have no effect on cookie flags, HSTS, or discovery and token URLs. Those
come from `ISSUER`, which is pinned in config. See
[Forwarded proto and host](#forwarded-proto-and-host).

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

Two settings, both required to believe a forwarded client address:

- `KEYSTONE_TRUST_PROXY`: on when the value is `1`, `true`, or `yes`
  (case-insensitive, surrounding whitespace ignored).
- `KEYSTONE_TRUSTED_PROXIES`: the reverse proxies' addresses, as IPs or
  CIDRs separated by commas or spaces, for example `172.30.84.2` or
  `10.0.0.0/8, fd00::1`. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is treated as
  the IPv4 address. Each CIDR must be at least /8 (IPv4, including mapped
  ranges) or /32 (IPv6). A bare IP is /32 or /128 and always qualifies.

When `KEYSTONE_TRUST_PROXY` is off, the IdP ignores forwarded headers and the
login throttle keys on the TCP peer address. A `KEYSTONE_TRUSTED_PROXIES`
list on its own changes nothing (the IdP logs a warning).

**`KEYSTONE_TRUST_PROXY` without an allowlist refuses to boot**, in
development as well as production:

```text
keystone-idp boot refused: KEYSTONE_TRUST_PROXY is set without KEYSTONE_TRUSTED_PROXIES. ...
```

A malformed entry, one that trusts every address (`0.0.0.0/0`, `::/0`), or
one broader than /8 (IPv4) or /32 (IPv6) also refuses to boot. The refusal
names the entry and the limit, for example:

```text
keystone-idp boot refused: KEYSTONE_TRUSTED_PROXIES: `0.0.0.0/1` is broader than /8 (IPv4); list only the reverse proxy
```

That closes the gap where a split such as `0.0.0.0/1,128.0.0.0/1` (or
`::/1,8000::/1`) covered a whole family without a literal `/0`. An
IPv4-mapped range is checked after mapping, so `::ffff:0:0/97` is an IPv4
/1 and is refused the same way. In addition, boot is refused when the
allowlist entries **together** cover all of IPv4 (after `::ffff:`
normalization, such as listing all 256 `/8` blocks) or all of IPv6.
`10.0.0.0/8` and a single proxy address
such as `172.30.84.2` are fine. Before #84 the flag alone trusted the
leftmost `X-Forwarded-For` from any peer; upgrades that set it must add a
list that meets this limit.

When both are set, the client address for the login throttle is worked out
like this:

1. If the TCP peer is **not** on the allowlist, it is the TCP peer.
   Forwarded headers are ignored.
2. Otherwise read `X-Forwarded-For` (several header lines are one list) from
   **right to left**, skipping entries that are on the allowlist. The first
   entry that is not a trusted proxy is the client. Entries to its left were
   written by the client and are never read, so a spoofed leftmost value
   such as `127.0.0.1` has no effect.
3. If an entry the walk reaches is not a bare IP address (empty, `ip:port`,
   `unknown`, not UTF-8), or every entry is a trusted proxy, or the header is
   missing, it is the TCP peer. A bad header never widens trust.

First-run `/setup` never uses any of this; see below.

### Forwarded proto and host

`X-Forwarded-Proto` and `X-Forwarded-Host` follow the same peer rule as
`X-Forwarded-For`: they are read only when the TCP peer is in
`KEYSTONE_TRUSTED_PROXIES`. From any other peer they are ignored, however
well formed. A value is also ignored when it is malformed, not UTF-8, or
when several entries disagree (`https, http`). `X-Forwarded-Host` must be a
plain `host[:port]`. The standardized `Forwarded` header is not read.

What the IdP does with them is deliberately nothing that affects security
decisions: it writes them to the debug log. Discovery, token, and redirect
URLs, cookie `Secure` flags, and HSTS all come from `ISSUER`. So a proxy
that passes a client-supplied `X-Forwarded-Proto` through unchanged cannot
downgrade cookies, switch HSTS on or off, or change the URLs clients see.
Set `ISSUER` to the public HTTPS origin instead.

### Setting the allowlist

List only the proxy that connects to the IdP, as the IdP sees it on the
network between them. The shipped TLS overlay puts Caddy alone on an `edge`
network (`172.30.84.0/24`) at the fixed address `172.30.84.2` and sets
`KEYSTONE_TRUSTED_PROXIES: 172.30.84.2`. The network's `ip_range` is
`172.30.84.128/25`, so the IdP and demo app get dynamic addresses from that
upper half and can never take Caddy's address, whatever order the containers
start in. `scripts/check-compose-production.py` checks that the list is
exactly Caddy's address, that it is inside the subnet but outside `ip_range`,
and that no other service claims it. If you change the subnet, change all
three together.

Still keep the IdP unreachable except through the proxy (do not publish
`:3000` to the internet or to untrusted networks). Caddy's `reverse_proxy`
replaces a client-supplied `X-Forwarded-For` with the address it saw unless
Caddy itself is told to trust upstream proxies; with nginx, use
`proxy_set_header X-Forwarded-For $remote_addr;` at the edge, or
`$proxy_add_x_forwarded_for` if you list every inner hop in the allowlist.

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

The **one-time setup code** printed to the IdP log at boot is the real
control on `/setup`: every `POST /setup` needs it, and wrong codes are
throttled. The locality check is only a backstop. `/setup` (GET and POST)
answers `403` unless the TCP peer is this machine **and** nothing suggests a
proxy (#104):

- the TCP peer is on `KEYSTONE_TRUSTED_PROXIES`, or
- the request carries `Forwarded`, any `X-Forwarded-*` header, `X-Real-IP` or
  `Via`.

This does not depend on `KEYSTONE_TRUST_PROXY`. Forwarded headers never make a
request local, either: `X-Forwarded-For: 127.0.0.1` from elsewhere is still
`403`. Direct loopback with none of those headers still gets the form, so the
SSH-tunnel and `keystone-idp user add` paths keep working.

**A same-host proxy that strips forwarding headers cannot be detected.** Its
requests arrive from loopback with no headers, which looks exactly like a
direct local request. Finish first-run setup **before** you put any proxy in
front. See [First run](#first-run-before-the-tls-overlay).

On a host install (no container), leave the flag unset; loopback is enough.

## First run: before the TLS overlay

Finish first-run setup **before** you add `docker-compose.tls.yml` or put any
other proxy in front. Behind a proxy every request reaches the IdP from the
proxy's address, so `/setup` answers `403` with this next step:

> To finish setup from another machine, open an SSH tunnel to this host's
> loopback port (for example `ssh -L 8080:127.0.0.1:<port> <host>`) and
> visit `http://127.0.0.1:8080/setup`, or create the first admin on the
> host with `keystone-idp user add`.

So, in order:

1. Start the default profile (`docker compose up`, plain HTTP on
   `127.0.0.1:3000`) and copy the setup code from `docker compose logs idp`.
2. Open `/setup` on the host, or from your machine through the SSH tunnel
   above (`<port>` is `3000` for the default profile), and create the first
   admin. Or skip the form and run `keystone-idp user add` on the host
   (`docker compose exec idp keystone-idp user add <name>`).
3. Then bring the stack up with the TLS overlay. Once the first admin exists,
   `/setup` is gone (`404`).

## HSTS and Secure cookies

- **HSTS:** the IdP sends `Strict-Transport-Security: max-age=31536000` on
  every response in production when `ISSUER` is an `https:` URL. It is off
  in development (`KEYSTONE_DEV=1` or `true`) and when `ISSUER` is `http:`.
  Forwarded headers never change this. Change the max-age with
  `KEYSTONE_HSTS_MAX_AGE` (whole seconds); `KEYSTONE_HSTS_MAX_AGE=0` turns
  it off. Any other value refuses to boot.
- **HSTS and the proxy:** the shipped `Caddyfile` does not send HSTS, so the
  TLS overlay gets exactly one HSTS header, from the IdP. If your proxy
  also adds `Strict-Transport-Security` (as in the Caddy and nginx examples
  above), send it from only one place: either drop it at the proxy, or set
  `KEYSTONE_HSTS_MAX_AGE=0` on the IdP. Two headers with different max-ages
  or directives are confusing, and browsers may not pick the one you
  expect. The IdP does not send `includeSubDomains` or `preload`; add those
  at the proxy only if you mean every subdomain to be HTTPS-only.
- **Secure cookies:** automatic once `ISSUER` is an `https:` URL (IdP
  session, CSRF, and interaction-binding cookies). The demo app follows the
  scheme of `REDIRECT_URI`.
- **Other IdP HTML headers:** `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, a strict CSP
  (`default-src 'none'; style-src 'unsafe-inline'; …`), and
  `Referrer-Policy: no-referrer`. These are independent of TLS.
- **Response headers on every route:** the IdP sends
  `X-Content-Type-Options: nosniff` on every response, including JSON, redirects
  and errors. `/token` and `/me` also send `Cache-Control: no-store`, and
  `/token` sends `Pragma: no-cache`.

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
      # Your proxy's address on the network it shares with the IdP. Required:
      # TRUST_PROXY without it refuses to boot.
      KEYSTONE_TRUSTED_PROXIES: 172.30.84.2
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

Complete first-run setup before opening port 443; see
[First run](#first-run-before-the-tls-overlay). After the first admin exists,
`/setup` is gone.

## What this does not cover

- **Multi-instance / high availability.** Login-throttle counters and
  lockouts are stored in `keystone.db`, so a restart does not lift a lockout.
  But attempts still in progress are only tracked by the process handling
  them, and replicas on separate hosts or volumes do not share the database.
  v1 expects a single IdP process on one data volume.
- **An independent security audit or an OIDC conformance certification.**
  Neither exists for Keystone today. See [Security posture](../README.md#security-posture)
  in the README.
- **The localhost TLS overlay as a production path.** Internal CA and
  loopback binds are for a local lab only, even though the overlay already
  forces production mode and an HTTPS back channel.
