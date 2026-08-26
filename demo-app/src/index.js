import express from 'express';
import * as client from 'openid-client';

const port = Number(process.env.PORT || 8080);
const issuer = new URL(process.env.ISSUER || 'http://localhost:3000');
const clientId = process.env.CLIENT_ID || 'keystone-demo';
const clientSecret = process.env.CLIENT_SECRET || 'local-demo-secret';
const redirectUri = process.env.REDIRECT_URI || 'http://localhost:8080/callback';

const pending = new Map();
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

async function getConfig() {
  if (!config) {
    config = await client.discovery(issuer, clientId, clientSecret);
  }
  return config;
}

const app = express();
app.disable('x-powered-by');

app.get('/healthz', (_req, res) => {
  res.json({ ok: true, service: 'keystone-demo-app', issuer: issuer.href });
});

app.get('/', (_req, res) => {
  res.type('html').send(layout('Keystone demo', `
    <div class="card">
      <h1>Keystone demo app</h1>
      <p>This relying party uses the OIDC authorization-code flow against the local Keystone IdP.</p>
      <p><a class="button" href="/login">Sign in with Keystone</a></p>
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

    res.type('html').send(layout('Signed in', `
      <div class="card">
        <h1>Signed in</h1>
        <p>ID token claims (verified by openid-client against Keystone JWKS):</p>
        <pre>${escapeHtml(JSON.stringify(claims, null, 2))}</pre>
        <p>UserInfo response:</p>
        <pre>${escapeHtml(JSON.stringify(userinfo, null, 2))}</pre>
        <p><a class="button" href="/">Back</a></p>
      </div>
    `));
  } catch (err) {
    next(err);
  }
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
  console.log(`Keystone demo app on http://localhost:${port}`);
});
