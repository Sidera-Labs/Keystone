import assert from 'node:assert/strict';
import { test } from 'node:test';
import { applyChannelOrigins, callbackUrlFor, rewriteOrigin } from './idp-url.js';

const PUBLIC_METADATA = {
  issuer: 'http://localhost:3000',
  authorization_endpoint: 'http://localhost:3000/auth',
  token_endpoint: 'http://localhost:3000/token',
  userinfo_endpoint: 'http://localhost:3000/me',
  jwks_uri: 'http://localhost:3000/jwks',
  end_session_endpoint: 'http://localhost:3000/session/end',
  revocation_endpoint: 'http://localhost:3000/token/revocation',
};

test('rewriteOrigin swaps host but keeps path and query', () => {
  assert.equal(
    rewriteOrigin('http://localhost:3000/token?x=1', 'http://idp:3000'),
    'http://idp:3000/token?x=1',
  );
  assert.equal(rewriteOrigin('http://localhost:3000/me', new URL('https://idp.internal')), 'https://idp.internal/me');
});

const PUBLIC = new URL('http://localhost:3000');
const INTERNAL = new URL('http://idp:3000');

test('only back-channel endpoints are repointed', () => {
  const out = applyChannelOrigins(PUBLIC_METADATA, { publicOrigin: PUBLIC, internalOrigin: INTERNAL });
  assert.equal(out.token_endpoint, 'http://idp:3000/token');
  assert.equal(out.userinfo_endpoint, 'http://idp:3000/me');
  assert.equal(out.jwks_uri, 'http://idp:3000/jwks');
  assert.equal(out.revocation_endpoint, 'http://idp:3000/token/revocation');
});

test('issuer identity and browser-facing endpoints stay public', () => {
  const out = applyChannelOrigins(PUBLIC_METADATA, { publicOrigin: PUBLIC, internalOrigin: INTERNAL });
  assert.equal(out.issuer, 'http://localhost:3000', 'issuer is what tokens are validated against');
  assert.equal(out.authorization_endpoint, 'http://localhost:3000/auth', 'the browser follows this');
  assert.equal(out.end_session_endpoint, 'http://localhost:3000/session/end');
});

test('without an internal origin every endpoint stays public', () => {
  const out = applyChannelOrigins(PUBLIC_METADATA, { publicOrigin: PUBLIC });
  assert.equal(out.token_endpoint, 'http://localhost:3000/token');
  assert.equal(out.authorization_endpoint, 'http://localhost:3000/auth');
});

test('endpoints the IdP advertised under the wrong host are corrected', () => {
  // oidc-provider echoes the request Host, so discovery fetched over the
  // internal name can come back with every endpoint pointing at it.
  const echoed = {
    issuer: 'http://localhost:3000',
    authorization_endpoint: 'http://idp:3000/auth',
    end_session_endpoint: 'http://idp:3000/session/end',
    token_endpoint: 'http://idp:3000/token',
  };
  const out = applyChannelOrigins(echoed, { publicOrigin: PUBLIC, internalOrigin: INTERNAL });
  assert.equal(out.authorization_endpoint, 'http://localhost:3000/auth', 'browser must not get the internal name');
  assert.equal(out.end_session_endpoint, 'http://localhost:3000/session/end');
  assert.equal(out.token_endpoint, 'http://idp:3000/token', 'server-to-server stays internal');
  assert.equal(out.issuer, 'http://localhost:3000');
});

test('absent optional endpoints are not invented', () => {
  const out = applyChannelOrigins({ issuer: 'http://localhost:3000' }, { publicOrigin: PUBLIC, internalOrigin: INTERNAL });
  assert.equal('token_endpoint' in out, false);
  assert.equal('introspection_endpoint' in out, false);
});

test('the source metadata is not mutated', () => {
  const before = { ...PUBLIC_METADATA };
  applyChannelOrigins(PUBLIC_METADATA, { publicOrigin: PUBLIC, internalOrigin: INTERNAL });
  assert.deepEqual(PUBLIC_METADATA, before);
});

test('the callback URL keeps the registered scheme, not the request scheme', () => {
  // Behind a TLS terminator the request arrives as plain HTTP; deriving the
  // URL from it would send a redirect_uri the IdP has not registered.
  const url = callbackUrlFor('https://localhost:8443/callback', '/callback?code=abc&state=xyz');
  assert.equal(url.protocol, 'https:');
  assert.equal(url.host, 'localhost:8443');
  assert.equal(url.pathname, '/callback');
  assert.equal(url.searchParams.get('code'), 'abc');
  assert.equal(url.searchParams.get('state'), 'xyz');
  assert.equal(url.href, 'https://localhost:8443/callback?code=abc&state=xyz');
});

test('the plain HTTP profile is unchanged', () => {
  const url = callbackUrlFor('http://localhost:8080/callback', '/callback?code=abc');
  assert.equal(url.href, 'http://localhost:8080/callback?code=abc');
});

test('a callback with no query yields no stray question mark', () => {
  assert.equal(callbackUrlFor('https://localhost:8443/callback', '/callback').href,
    'https://localhost:8443/callback');
});

test('the registered path wins over a path the request invents', () => {
  const url = callbackUrlFor('https://localhost:8443/callback', '/somewhere/else?code=abc');
  assert.equal(url.pathname, '/callback');
  assert.equal(url.searchParams.get('code'), 'abc');
});
