import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  CSRF_COOKIE,
  csrfTokenMatches,
  issueCsrfToken,
  readCsrfCookie,
  setCsrfCookie,
} from './csrf.js';

function fakeRes() {
  const headers = [];
  return { append: (_k, v) => headers.push(v), headers };
}

test('tokens are unguessable and distinct', () => {
  const a = issueCsrfToken();
  const b = issueCsrfToken();
  assert.notEqual(a, b);
  assert.ok(a.length >= 43, 'at least 256 bits of base64url');
});

test('cookie is HttpOnly, SameSite=Strict and scoped to /interaction', () => {
  const res = fakeRes();
  setCsrfCookie(res, 'tok');
  const [cookie] = res.headers;
  assert.match(cookie, /^ks_csrf=tok/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
  assert.match(cookie, /Path=\/interaction/);
  assert.doesNotMatch(cookie, /Secure/, 'no Secure on loopback HTTP or the browser drops it');
});

test('Secure is set when the issuer is HTTPS', () => {
  const res = fakeRes();
  setCsrfCookie(res, 'tok', { secure: true });
  assert.match(res.headers[0], /Secure/);
});

test('matching is exact and rejects absent or partial tokens', () => {
  const token = issueCsrfToken();
  assert.equal(csrfTokenMatches(token, token), true);
  assert.equal(csrfTokenMatches(token, `${token}x`), false);
  assert.equal(csrfTokenMatches(token, token.slice(0, -1)), false);
  assert.equal(csrfTokenMatches('', ''), false, 'two missing tokens must not pass');
  assert.equal(csrfTokenMatches(token, ''), false);
  assert.equal(csrfTokenMatches('', token), false);
  assert.equal(csrfTokenMatches(token, undefined), false);
});

test('cookie is read back out of a header with other cookies present', () => {
  const req = { headers: { cookie: `_session=abc; ${CSRF_COOKIE}=xyz123; other=1` } };
  assert.equal(readCsrfCookie(req), 'xyz123');
  assert.equal(readCsrfCookie({ headers: {} }), '');
});
