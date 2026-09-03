/** HTTP (non-TLS) issuer URLs are allowed only on loopback, or on an explicitly labelled dev network. */

export function isLoopbackHostname(hostname) {
  const host = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

/**
 * Whether openid-client may skip its HTTPS-only check for this URL.
 * HTTPS: false (already allowed). Loopback HTTP: true. Other HTTP: true only
 * with `allowPrivateHttp`, which the compose profile sets for the container
 * network hop (http://idp:3000) -- otherwise throw.
 */
export function allowInsecureHttpIssuer(issuer, { allowPrivateHttp = false } = {}) {
  const url = issuer instanceof URL ? issuer : new URL(String(issuer));
  if (url.protocol === 'https:') return false;
  if (url.protocol !== 'http:') return false;
  if (isLoopbackHostname(url.hostname)) return true;
  if (allowPrivateHttp) return true;
  throw new Error(
    `HTTP issuer ${url.origin} is only allowed on loopback. `
    + 'Use HTTPS, or set KEYSTONE_DEV=1 for a labelled local-dev network.',
  );
}
