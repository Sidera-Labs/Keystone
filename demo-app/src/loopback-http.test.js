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

test('non-loopback HTTP is refused by default', () => {
  assert.throws(() => allowInsecureHttpIssuer('http://example.com'), /loopback/);
  assert.throws(() => allowInsecureHttpIssuer('http://idp:3000'), /loopback/);
});

test('the container-network hop is allowed only when explicitly labelled', () => {
  assert.equal(allowInsecureHttpIssuer('http://idp:3000', { allowPrivateHttp: true }), true);
  assert.equal(allowInsecureHttpIssuer('https://idp:3000', { allowPrivateHttp: true }), false);
});

test('loopback hostnames', () => {
  assert.equal(isLoopbackHostname('localhost'), true);
  assert.equal(isLoopbackHostname('127.0.0.1'), true);
  assert.equal(isLoopbackHostname('[::1]'), true);
  assert.equal(isLoopbackHostname('example.com'), false);
});
