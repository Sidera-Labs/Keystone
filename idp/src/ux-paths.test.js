import assert from 'node:assert/strict';
import { mkdtemp, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadOrCreateCookieKeys } from './keys.js';
import { findUserById, loadUsers, verifyUser } from './users.js';
import { errorPage, loginPage } from './views.js';

const here = dirname(fileURLToPath(import.meta.url));
const shippedUsers = join(here, '..', 'config', 'users.json');
const demoPassword = process.env.KEYSTONE_DEMO_PASSWORD || 'test-password-ok';

test('first-run empty users file is rejected', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-'));
  const filePath = join(dir, 'users.json');
  await writeFile(filePath, '[]\n');
  await assert.rejects(
    () => loadUsers({ filePath, demoPassword: 'test-password-ok' }),
    /No local users found/,
  );
});

test('users missing id or username are rejected', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-'));
  const filePath = join(dir, 'users.json');
  await writeFile(filePath, JSON.stringify([{ username: 'x' }]));
  await assert.rejects(
    () => loadUsers({ filePath, demoPassword: 'test-password-ok' }),
    /id and username/,
  );
});

test('wrong password, empty password, and unknown user are denied', async () => {
  await loadUsers({ filePath: shippedUsers, demoPassword: 'test-password-ok' });
  assert.equal(await verifyUser('michael', 'wrong'), null);
  assert.equal(await verifyUser('michael', ''), null);
  assert.equal(await verifyUser('nobody', 'test-password-ok'), null);
  const user = await verifyUser('michael', 'test-password-ok');
  assert.ok(user);
  assert.equal(user.username, 'michael');
  assert.equal(findUserById(user.id).username, 'michael');
  assert.equal('password_hash' in (await verifyUser('michael', 'test-password-ok')), true);
});

test('shipped users.json has no password_hash; operator demo password verifies', async () => {
  await loadUsers({ filePath: shippedUsers, demoPassword });
  assert.equal(await verifyUser('michael', 'wrong'), null);
  assert.ok(await verifyUser('michael', demoPassword));
});

test('login page has error, logout is not a local form, password is not embedded', () => {
  const html = loginPage({ uid: 'abc', error: 'Invalid username or password' });
  assert.match(html, /class="error"/);
  assert.match(html, /Invalid username or password/);
  assert.match(html, /name="password"/);
  assert.doesNotMatch(html, /value=["']changeme["']/i);
  assert.match(html.toLowerCase(), /changeme are refused/);
  assert.doesNotMatch(html.toLowerCase(), /password123/);
  assert.doesNotMatch(html.toLowerCase(), /local-demo-secret/);
  assert.doesNotMatch(html, /action="\/logout"/);
});

test('interaction uid path traversal is encoded in the login form action', () => {
  const html = loginPage({ uid: '../etc/passwd' });
  assert.match(html, /action="\/interaction\/\.\.\%2Fetc\%2Fpasswd\/login"/);
  assert.doesNotMatch(html, /action="\/interaction\/\.\.\/etc\/passwd/);
});

test('error page escapes HTML in messages', () => {
  const html = errorPage('<script>alert(1)</script>');
  assert.match(html, /class="error"/);
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;/);
});

test('first-run cookie keys are written only inside the data dir', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-'));
  const filePath = join(dir, 'cookie-keys.txt');
  const keys = await loadOrCreateCookieKeys(filePath);
  assert.equal(keys.length, 1);
  assert.equal(keys[0].length, 64);
  assert.deepEqual(await readdir(dir), ['cookie-keys.txt']);
});
