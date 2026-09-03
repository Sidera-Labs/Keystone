/**
 * Double-submit CSRF token for the login form.
 *
 * The interaction cookie is SameSite=Lax, which already blocks a cross-site
 * POST, but login CSRF is worth a second lock: an attacker who can forge the
 * POST can sign a victim's browser into an account the attacker controls.
 * A cross-site page can neither read this cookie nor have it sent (Strict),
 * so it cannot echo the value back in the form.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';

export const CSRF_COOKIE = 'ks_csrf';
const MAX_AGE_SEC = 3600;

export function issueCsrfToken() {
  return randomBytes(32).toString('base64url');
}

export function setCsrfCookie(res, token, { secure = false } = {}) {
  const parts = [
    `${CSRF_COOKIE}=${token}`,
    'HttpOnly',
    'SameSite=Strict',
    'Path=/interaction',
    `Max-Age=${MAX_AGE_SEC}`,
  ];
  if (secure) parts.push('Secure');
  res.append('set-cookie', parts.join('; '));
}

export function readCsrfCookie(req) {
  for (const part of String(req.headers?.cookie || '').split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === CSRF_COOKIE) return decodeURIComponent(rest.join('='));
  }
  return '';
}

/** Constant-time equality for two tokens; false unless both are present. */
export function csrfTokenMatches(cookieToken, formToken) {
  const a = Buffer.from(String(cookieToken || ''), 'utf8');
  const b = Buffer.from(String(formToken || ''), 'utf8');
  if (a.length === 0 || a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
