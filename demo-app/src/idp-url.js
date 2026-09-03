/**
 * Front-channel and back-channel URLs for the IdP.
 *
 * The browser and this server do not always reach the IdP at the same address.
 * Under compose the browser uses the published `http://localhost:3000` while
 * this container reaches the same service at `http://idp:3000`.
 *
 * Endpoint URLs in a discovery document are not always trustworthy either:
 * oidc-provider builds them from the request Host header, so fetching the
 * document over the internal address can advertise every endpoint under that
 * internal name. Rather than trust them, pin each endpoint to the origin its
 * caller can actually reach. `issuer` is never rewritten -- it is the identity
 * tokens are validated against.
 */

/** Followed by the browser, so they must be publicly reachable. */
const FRONT_CHANNEL_ENDPOINTS = [
  'authorization_endpoint',
  'end_session_endpoint',
  'pushed_authorization_request_endpoint',
];

/** Called by this process directly. */
const BACK_CHANNEL_ENDPOINTS = [
  'token_endpoint',
  'userinfo_endpoint',
  'jwks_uri',
  'revocation_endpoint',
  'introspection_endpoint',
];

/** Swaps origin while keeping path and query. */
export function rewriteOrigin(rawUrl, origin) {
  const url = new URL(String(rawUrl));
  const target = origin instanceof URL ? origin : new URL(String(origin));
  url.protocol = target.protocol;
  // hostname + port, not host: the `host` setter leaves the existing port in
  // place when the replacement carries none, so :3000 would survive.
  url.hostname = target.hostname;
  url.port = target.port;
  return url.href;
}

/**
 * Returns metadata with each endpoint pinned to the origin its caller can
 * reach. `internalOrigin` is optional; without it everything stays public.
 */
export function applyChannelOrigins(metadata, { publicOrigin, internalOrigin = null } = {}) {
  if (!publicOrigin && !internalOrigin) return metadata;
  const pinned = { ...metadata };
  const pin = (keys, origin) => {
    if (!origin) return;
    for (const key of keys) {
      if (typeof pinned[key] === 'string' && pinned[key]) {
        pinned[key] = rewriteOrigin(pinned[key], origin);
      }
    }
  };
  pin(FRONT_CHANNEL_ENDPOINTS, publicOrigin);
  pin(BACK_CHANNEL_ENDPOINTS, internalOrigin || publicOrigin);
  return pinned;
}

export { BACK_CHANNEL_ENDPOINTS, FRONT_CHANNEL_ENDPOINTS };

/**
 * The callback URL to hand openid-client, built from the registered redirect
 * URI plus whatever query the IdP sent back.
 *
 * Deriving it from the incoming request instead would break behind a TLS
 * terminator: the request arrives as plain HTTP, so the token request would
 * carry `http://host/callback` while the client is registered with
 * `https://host/callback`, and the authorization code would be rejected.
 */
export function callbackUrlFor(redirectUri, originalUrl) {
  const url = new URL(String(redirectUri));
  const queryStart = String(originalUrl ?? '').indexOf('?');
  url.search = queryStart === -1 ? '' : String(originalUrl).slice(queryStart);
  url.hash = '';
  return url;
}
