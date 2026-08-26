import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import * as oidc from 'oidc-provider';
import { loadOrCreateCookieKeys, loadOrCreateSigningJwks } from './keys.js';
import { createProvider } from './provider.js';
import { registerInteractionRoutes } from './routes.js';
import { assertClientSecret, isDevProfile } from './security.js';
import { loadUsers } from './users.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');

const port = Number(process.env.PORT || 3000);
const issuer = process.env.ISSUER || `http://localhost:${port}`;
const dataDir = process.env.DATA_DIR || join(root, 'data');
const usersFile = process.env.USERS_FILE || join(root, 'config', 'users.json');
const demoPassword = process.env.KEYSTONE_DEMO_PASSWORD || '';
const demoClientSecret = process.env.DEMO_CLIENT_SECRET || '';

assertClientSecret(demoClientSecret, { dev: isDevProfile() });
await loadUsers({ filePath: usersFile, demoPassword });

const jwks = await loadOrCreateSigningJwks(join(dataDir, 'jwks.json'));
const cookieKeys = process.env.COOKIE_KEYS
  ? process.env.COOKIE_KEYS.split(',').map((value) => value.trim()).filter(Boolean)
  : await loadOrCreateCookieKeys(join(dataDir, 'cookie-keys.txt'));

if (cookieKeys.length === 0) {
  throw new Error('COOKIE_KEYS was set but empty');
}

const provider = createProvider({ oidc, issuer, jwks, cookieKeys, clientSecret: demoClientSecret });
const app = express();
app.disable('x-powered-by');

app.get('/healthz', (_req, res) => {
  res.json({ ok: true, service: 'keystone-idp', issuer, dev: isDevProfile() });
});

registerInteractionRoutes(app, provider);
app.use(provider.callback());

app.listen(port, () => {
  console.log(`Keystone IdP listening on ${issuer}`);
  console.log(`Discovery: ${issuer}/.well-known/openid-configuration`);
});
