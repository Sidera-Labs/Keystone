import { randomBytes } from 'node:crypto';
import express from 'express';
import * as client from 'openid-client';
import { allowInsecureHttpIssuer } from './loopback-http.js';
import { applyChannelOrigins, callbackUrlFor } from './idp-url.js';
import {
  SESSION_COOKIE,
  clearedSessionCookie,
  sessionCookie,
  usesSecureCookies,
} from './session-cookie.js';

function isDevProfile() {
  const v = String(process.env.KEYSTONE_DEV || '').trim().toLowerCase();
  return v === '1' || v === 'true' || v === 'yes';
}

const CLIENT_SECRET_DENYLIST = new Set([
  'local-demo-secret',
  'changeme',
  'secret',
  'password',
  'client-secret',
]);

function assertClientSecret(secret) {
  const value = String(secret || '');
  if (!value) {
    throw new Error('CLIENT_SECRET is required');
  }
  if (CLIENT_SECRET_DENYLIST.has(value) && !isDevProfile()) {
    throw new Error(
      'CLIENT_SECRET is a shipped placeholder (local-demo-secret). '
      + 'Set a unique secret, or KEYSTONE_DEV=1 for a labeled local-dev profile only.',
    );
  }
}

assertClientSecret(process.env.CLIENT_SECRET || '');

const port = Number(process.env.PORT || 8080);
const issuer = new URL(process.env.ISSUER || 'http://localhost:3000');
const clientId = process.env.CLIENT_ID || 'keystone-demo';
const clientSecret = process.env.CLIENT_SECRET || '';
const redirectUri = process.env.REDIRECT_URI || 'http://localhost:8080/callback';
const postLogoutUri = process.env.POST_LOGOUT_URI || 'http://localhost:8080/';
// Where this process reaches the IdP, when that differs from the public issuer
// the browser uses (compose puts the IdP on the internal network).
const internalIssuer = process.env.IDP_INTERNAL_URL ? new URL(process.env.IDP_INTERNAL_URL) : null;

const PENDING_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const pending = new Map();
const sessions = new Map();
const COOKIE = SESSION_COOKIE;
const secureCookies = usesSecureCookies(redirectUri);
let config;

/** Both maps are per-process and unbounded without this. */
function sweep(map, ttlMs) {
  const cutoff = Date.now() - ttlMs;
  for (const [key, value] of map) {
    if (value.createdAt <= cutoff) map.delete(key);
  }
}

function layout(title, body) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: #0b1020; color: #edf2ff; }
    main { max-width: 860px; margin: 8vh auto; padding: 32px; }
    a.button, button {
      display: inline-block; padding: 12px 18px; border-radius: 10px; background: #93c5fd;
      color: #0b1020; text-decoration: none; font-weight: 700; border: 0; cursor: pointer;
    }
    pre { overflow: auto; background: #151b33; padding: 16px; border-radius: 12px; }
    .card { background: #151b33; padding: 24px; border-radius: 16px; border: 1px solid #273056; }
  </style>
</head>
<body><main>${body}</main></body>
</html>`;
}

function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return '';
}

function setSessionCookie(res, sid) {
  res.setHeader('Set-Cookie', sessionCookie(sid, { secure: secureCookies }));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', clearedSessionCookie({ secure: secureCookies }));
}

async function getConfig() {
  if (config) return config;

  if (!internalIssuer) {
    const opts = {};
    if (allowInsecureHttpIssuer(issuer)) {
      opts.execute = [client.allowInsecureRequests];
    }
    config = await client.discovery(issuer, clientId, clientSecret, undefined, opts);
    return config;
  }

  // Discovery over the internal address. The document still advertises the
  // public issuer, so token validation is unchanged; only the endpoints this
  // process calls itself are repointed.
  // The container-network hop is plain HTTP, which is only acceptable on a
  // labelled dev profile.
  const insecureInternal = allowInsecureHttpIssuer(internalIssuer, { allowPrivateHttp: isDevProfile() });
  const wellKnown = new URL('/.well-known/openid-configuration', internalIssuer);
  const response = await fetch(wellKnown);
  if (!response.ok) {
    throw new Error(`Discovery failed at ${wellKnown.href}: HTTP ${response.status}`);
  }
  const metadata = await response.json();
  if (metadata.issuer !== issuer.href.replace(/\/$/, '') && metadata.issuer !== issuer.href) {
    throw new Error(`Issuer mismatch: discovery says ${metadata.issuer}, expected ${issuer.href}`);
  }

  config = new client.Configuration(
    applyChannelOrigins(metadata, { publicOrigin: issuer, internalOrigin: internalIssuer }),
    clientId,
    clientSecret,
    // The IdP registers the demo client as client_secret_basic; the default
    // for a hand-built Configuration is client_secret_post.
    client.ClientSecretBasic(clientSecret),
  );
  if (insecureInternal) {
    client.allowInsecureRequests(config);
  }
  return config;
}

const app = express();
app.disable('x-powered-by');

app.get('/healthz', (_req, res) => {
  res.json({ ok: true, service: 'keystone-demo-app', issuer: issuer.href });
});

app.get('/', (req, res) => {
  const sid = readCookie(req, COOKIE);
  const session = sid ? sessions.get(sid) : null;
  if (!session) {
    return res.type('html').send(layout('Keystone demo', `
    <div class="card">
      <h1>Keystone demo app</h1>
      <p>This relying party uses the OIDC authorization-code flow against the local Keystone IdP.</p>
      <p><a class="button" href="/login">Sign in with Keystone</a></p>
    </div>
  `));
  }
  return res.type('html').send(layout('Signed in', `
    <div class="card">
      <h1>Signed in</h1>
      <p>ID token claims (verified by openid-client against Keystone JWKS):</p>
      <pre>${escapeHtml(JSON.stringify(session.claims, null, 2))}</pre>
      <p>UserInfo response:</p>
      <pre>${escapeHtml(JSON.stringify(session.userinfo, null, 2))}</pre>
      <p><a class="button" href="/logout">Log out</a></p>
    </div>
  `));
});

app.get('/login', async (_req, res, next) => {
  try {
    const oidcConfig = await getConfig();
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();
    sweep(pending, PENDING_TTL_MS);
    pending.set(state, { codeVerifier, nonce, createdAt: Date.now() });

    const redirectTo = client.buildAuthorizationUrl(oidcConfig, {
      redirect_uri: redirectUri,
      scope: 'openid profile email',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    res.redirect(redirectTo.href);
  } catch (err) {
    next(err);
  }
});

app.get('/callback', async (req, res, next) => {
  try {
    const oidcConfig = await getConfig();
    const currentUrl = callbackUrlFor(redirectUri, req.originalUrl);
    const state = currentUrl.searchParams.get('state');
    const stored = state && pending.get(state);
    if (!stored) {
      return res.status(400).type('html').send(layout('Callback error', '<p>Missing or expired login state. Start again from /login.</p>'));
    }
    pending.delete(state);

    const tokens = await client.authorizationCodeGrant(oidcConfig, currentUrl, {
      pkceCodeVerifier: stored.codeVerifier,
      expectedNonce: stored.nonce,
      expectedState: state,
      idTokenExpected: true,
    });

    const claims = tokens.claims();
    const userinfo = await client.fetchUserInfo(oidcConfig, tokens.access_token, claims.sub);
    const sid = randomBytes(32).toString('base64url');
    sweep(sessions, SESSION_TTL_MS);
    sessions.set(sid, { claims, userinfo, createdAt: Date.now() });
    setSessionCookie(res, sid);
    res.redirect(303, '/');
  } catch (err) {
    next(err);
  }
});

app.get('/logout', (req, res) => {
  const sid = readCookie(req, COOKIE);
  if (sid) sessions.delete(sid);
  clearSessionCookie(res);
  const end = new URL('/session/end', issuer);
  end.searchParams.set('client_id', clientId);
  end.searchParams.set('post_logout_redirect_uri', postLogoutUri);
  res.redirect(end.href);
});

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

app.use((err, _req, res, _next) => {
  res.status(500).type('html').send(layout('Demo app error', `<pre>${escapeHtml(err.message || 'Unexpected error')}</pre>`));
});

app.listen(port, () => {
  console.log(`Keystone demo app on http://127.0.0.1:${port}`);
});
