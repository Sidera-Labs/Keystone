/** HTTP (non-TLS) issuer URLs are allowed only on loopback compose. */

export function isLoopbackHostname(hostname) {
  const host = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

/**
 * Whether openid-client may skip its HTTPS-only check for this issuer.
 * HTTPS: false (already allowed). Loopback HTTP: true. Other HTTP: throw.
 */
export function allowInsecureHttpIssuer(issuer) {
  const url = issuer instanceof URL ? issuer : new URL(String(issuer));
  if (url.protocol === 'https:') return false;
  if (url.protocol === 'http:' && isLoopbackHostname(url.hostname)) return true;
  if (url.protocol === 'http:') {
    throw new Error('HTTP issuer is only allowed on loopback');
  }
  return false;
}
