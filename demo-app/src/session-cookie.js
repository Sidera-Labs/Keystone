/**
 * The relying party's own session cookie.
 *
 * Cookies are scoped by host, not by port, so without Secure a session cookie
 * set over HTTPS is still sent to a plain-HTTP service on the same hostname.
 * The flag follows the registered redirect URI, which is the public scheme --
 * behind a TLS terminator the request itself is plain HTTP and would lie.
 */
export const SESSION_COOKIE = 'ks_sid';

function serialize(value, { secure, maxAge }) {
  const parts = [`${SESSION_COOKIE}=${value}`, 'HttpOnly', 'SameSite=Lax', 'Path=/'];
  if (secure) parts.push('Secure');
  if (maxAge !== undefined) parts.push(`Max-Age=${maxAge}`);
  return parts.join('; ');
}

export function usesSecureCookies(publicUrl) {
  return String(publicUrl || '').startsWith('https:');
}

export function sessionCookie(sid, { secure = false } = {}) {
  return serialize(encodeURIComponent(sid), { secure });
}

export function clearedSessionCookie({ secure = false } = {}) {
  return serialize('', { secure, maxAge: 0 });
}
