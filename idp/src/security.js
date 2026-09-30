export const PASSWORD_DENYLIST = new Set([
  'changeme',
  'password',
  'admin',
  '123456',
  'letmein',
  'demo',
  'keystone',
  'secret',
]);

export const CLIENT_SECRET_DENYLIST = new Set([
  'local-demo-secret',
  'changeme',
  'secret',
  'password',
  'client-secret',
]);

export function isDevProfile() {
  const v = String(process.env.KEYSTONE_DEV || '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes';
}

export function assertDemoPassword(password) {
  const value = String(password || '');
  if (!value || PASSWORD_DENYLIST.has(value.toLowerCase())) {
    throw new Error(
      'KEYSTONE_DEMO_PASSWORD is unset or on the denylist (changeme, password, admin, ...). '
      + 'Set a unique password in .env; the IdP will not issue codes with a shipped placeholder.',
    );
  }
}

export function assertClientSecret(secret, { dev = isDevProfile() } = {}) {
  const value = String(secret || '');
  if (!value) {
    throw new Error('DEMO_CLIENT_SECRET is required');
  }
  if (CLIENT_SECRET_DENYLIST.has(value) && !dev) {
    throw new Error(
      'DEMO_CLIENT_SECRET is a shipped placeholder (local-demo-secret). '
      + 'Set a unique secret, or KEYSTONE_DEV=1 for a labeled local-dev profile only.',
    );
  }
}

/**
 * Whether to believe X-Forwarded-* headers. Off by default: trusting them
 * without a proxy in front lets a client spoof its own address, which would
 * hand it a fresh login-throttle bucket per request.
 */
export function trustsProxy() {
  const v = String(process.env.KEYSTONE_TRUST_PROXY || '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes';
}
