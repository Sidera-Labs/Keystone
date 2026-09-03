import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import * as oidc from 'oidc-provider';
import { loadOrCreateCookieKeys, loadOrCreateSigningJwks } from './keys.js';
import { createAdapterFactory, openStateDatabase } from './adapter.js';
import { createProvider } from './provider.js';
import { registerErrorHandler, registerInteractionRoutes } from './routes.js';
import { assertClientSecret, isDevProfile, trustsProxy } from './security.js';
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

// Sessions, grants, codes and tokens live beside the keys on the data volume,
// so a restart no longer drops them.
const stateDb = openStateDatabase(join(dataDir, 'state.db'));
const adapter = createAdapterFactory(stateDb);
const PRUNE_INTERVAL_MS = 10 * 60 * 1000;
setInterval(() => adapter.prune(), PRUNE_INTERVAL_MS).unref();

const provider = createProvider({
  oidc, issuer, jwks, cookieKeys, clientSecret: demoClientSecret, adapter,
});
const app = express();
app.disable('x-powered-by');

if (trustsProxy()) {
  // Behind a TLS terminator: read the real scheme and client address from the
  // forwarded headers. Without this every request looks like it came from the
  // proxy, so the whole world would share one login-throttle bucket.
  app.set('trust proxy', true);
  provider.proxy = true;
}

// oidc-provider builds the absolute URLs in the discovery document from the
// request Host header, so reaching the IdP by a different name (127.0.0.1 vs
// localhost, or a container alias) advertises endpoints under that name while
// `issuer` stays fixed. Pin the host so one issuer means one stable document.
const issuerHost = new URL(issuer).host;
app.use((req, _res, next) => {
  req.headers.host = issuerHost;
  next();
});

app.get('/healthz', (_req, res) => {
  res.json({ ok: true, service: 'keystone-idp', issuer, dev: isDevProfile() });
});

registerInteractionRoutes(app, provider);
app.use(provider.callback());
registerErrorHandler(app);

const server = app.listen(port, () => {
  console.log(`Keystone IdP listening on ${issuer}`);
  console.log(`Discovery: ${issuer}/.well-known/openid-configuration`);
});

const SHUTDOWN_GRACE_MS = 5000;
let shuttingDown = false;

function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;

  const finish = () => {
    try {
      stateDb.close();
    } catch {
      // Already closed, or never opened.
    }
    process.exit(0);
  };

  server.close(finish);
  // close() alone waits for every keep-alive socket, so a browser sitting on an
  // idle connection would hold the process open until the runtime SIGKILLs it.
  server.closeIdleConnections();
  setTimeout(() => {
    server.closeAllConnections();
    finish();
  }, SHUTDOWN_GRACE_MS).unref();
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, shutdown);
}
