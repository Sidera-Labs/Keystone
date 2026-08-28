import assert from 'node:assert/strict';
import { test } from 'node:test';
import { allowInsecureHttpIssuer, isLoopbackHostname } from './loopback-http.js';

test('loopback HTTP is allowed', () => {
  assert.equal(allowInsecureHttpIssuer('http://localhost:3000'), true);
  assert.equal(allowInsecureHttpIssuer('http://127.0.0.1:3000'), true);
  assert.equal(allowInsecureHttpIssuer(new URL('http://[::1]:3000')), true);
});

test('HTTPS does not need the insecure flag', () => {
  assert.equal(allowInsecureHttpIssuer('https://idp.example'), false);
});

test('non-loopback HTTP is refused', () => {
  assert.throws(() => allowInsecureHttpIssuer('http://example.com'), /loopback/);
});

test('loopback hostnames', () => {
  assert.equal(isLoopbackHostname('localhost'), true);
  assert.equal(isLoopbackHostname('127.0.0.1'), true);
  assert.equal(isLoopbackHostname('[::1]'), true);
  assert.equal(isLoopbackHostname('example.com'), false);
});
