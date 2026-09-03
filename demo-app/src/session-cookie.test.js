import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  SESSION_COOKIE,
  clearedSessionCookie,
  sessionCookie,
  usesSecureCookies,
} from './session-cookie.js';

test('Secure follows the public scheme, not the request', () => {
  assert.equal(usesSecureCookies('https://localhost:8443/callback'), true);
  assert.equal(usesSecureCookies('http://localhost:8080/callback'), false);
  assert.equal(usesSecureCookies(''), false);
  assert.equal(usesSecureCookies(undefined), false);
});

test('the session cookie is Secure under HTTPS', () => {
  const cookie = sessionCookie('abc123', { secure: true });
  assert.match(cookie, new RegExp(`^${SESSION_COOKIE}=abc123`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Secure/);
});

test('no Secure on plain HTTP, or the browser drops the cookie', () => {
  assert.doesNotMatch(sessionCookie('abc123', { secure: false }), /Secure/);
  assert.doesNotMatch(sessionCookie('abc123'), /Secure/);
});

test('clearing carries the same attributes, so the browser matches it', () => {
  const cleared = clearedSessionCookie({ secure: true });
  assert.match(cleared, /Max-Age=0/);
  assert.match(cleared, /Secure/);
  assert.match(cleared, /HttpOnly/);
  assert.match(cleared, /Path=\//);
  assert.doesNotMatch(clearedSessionCookie({ secure: false }), /Secure/);
});

test('session ids are encoded', () => {
  assert.match(sessionCookie('a b;c'), /ks_sid=a%20b%3Bc/);
});
