import { randomBytes } from 'node:crypto';
import express from 'express';
import * as client from 'openid-client';
import { allowInsecureHttpIssuer } from './loopback-http.js';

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

const pending = new Map();
const sessions = new Map();
const COOKIE = 'ks_sid';
let config;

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
  res.setHeader('Set-Cookie', `${COOKIE}=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
}

async function getConfig() {
  if (!config) {
    const opts = {};
    if (allowInsecureHttpIssuer(issuer)) {
      opts.execute = [client.allowInsecureRequests];
    }
    config = await client.discovery(issuer, clientId, clientSecret, undefined, opts);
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
    pending.set(state, { codeVerifier, nonce });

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
    const currentUrl = new URL(req.originalUrl, `http://${req.get('host')}`);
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
    sessions.set(sid, { claims, userinfo });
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
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

app.use((err, _req, res, _next) => {
  res.status(500).type('html').send(layout('Demo app error', `<pre>${escapeHtml(err.message || 'Unexpected error')}</pre>`));
});

app.listen(port, () => {
  console.log(`Keystone demo app on http://127.0.0.1:${port}`);
});
