// Shared boot gates, kept separate so tests never start the HTTP server.
export function isDevProfile(value = process.env.KEYSTONE_DEV) {
  return value === '1' || value === 'true';
}

const CLIENT_SECRET_DENYLIST = new Set([
  'local-demo-secret', 'changeme', 'secret', 'password', 'client-secret',
]);

export function assertClientSecret(secret, dev = isDevProfile()) {
  const value = String(secret || '');
  if (!value) throw new Error('CLIENT_SECRET is required');
  if (!dev && CLIENT_SECRET_DENYLIST.has(value)) {
    throw new Error('CLIENT_SECRET is a shipped placeholder; set a unique secret, or KEYSTONE_DEV=1 for local development only');
  }
  if (!dev && ([...value].filter(c => !/\s/u.test(c)).length < 32 || new Set(value).size < 8)) {
    throw new Error('CLIENT_SECRET is weak: production requires 32 non-whitespace characters and 8 distinct characters');
  }
}

// Response headers for every demo-app response, matching the IdP's pages:
// no framing, no sniffing, no referrer, and nothing cached (pages can show
// ID token claims). The policy allows only the inline <style> in the layout.
export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

export function securityHeaders(_req, res, next) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(name, value);
  }
  next();
}
