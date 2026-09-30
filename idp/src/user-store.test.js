import assert from 'node:assert/strict';
import { mkdtemp, readFile, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import bcrypt from 'bcryptjs';
import {
  addUser,
  assertUsablePassword,
  assertUsableUsername,
  readUsersFile,
  removeUser,
  setPassword,
  writeUsersFile,
} from './user-store.js';

const BASE = [{ id: 'usr_michael', username: 'michael', email: 'm@keystone.local' }];

test('a new user gets an id, defaults and a bcrypt hash', () => {
  const users = addUser(BASE, { username: 'ann', password: 'a-long-lab-password' });
  const ann = users.at(-1);
  assert.equal(ann.id, 'usr_ann');
  assert.equal(ann.email, 'ann@keystone.local');
  assert.equal(ann.name, 'ann');
  assert.equal(ann.email_verified, false);
  assert.ok(bcrypt.compareSync('a-long-lab-password', ann.password_hash));
  assert.equal(users.length, 2, 'the existing user is kept');
});

test('duplicate usernames and ids are refused', () => {
  assert.throws(() => addUser(BASE, { username: 'michael', password: 'a-long-lab-password' }), /already exists/);
});

test('short passwords are refused', () => {
  assert.throws(() => assertUsablePassword('short'), /at least 12/);
  assert.throws(() => assertUsablePassword(''), /at least 12/);
  assert.doesNotThrow(() => assertUsablePassword('a-long-lab-password'));
});

test('a placeholder is named as such rather than reported as too short', () => {
  assert.throws(() => assertUsablePassword('changeme'), /shipped placeholder/);
  assert.throws(() => assertUsablePassword('CHANGEME'), /shipped placeholder/);
  assert.throws(() => assertUsablePassword('keystone'), /shipped placeholder/);
});

test('usernames are validated', () => {
  assert.doesNotThrow(() => assertUsableUsername('ann.marie_1-x'));
  assert.throws(() => assertUsableUsername(''), /Username must be/);
  assert.throws(() => assertUsableUsername('-leading'), /Username must be/);
  assert.throws(() => assertUsableUsername('has space'), /Username must be/);
  assert.throws(() => assertUsableUsername('../etc/passwd'), /Username must be/);
});

test('passwd replaces only the target hash', () => {
  const users = addUser(BASE, { username: 'ann', password: 'a-long-lab-password' });
  const updated = setPassword(users, 'ann', 'another-long-password');
  assert.ok(bcrypt.compareSync('another-long-password', updated.at(-1).password_hash));
  assert.equal(updated[0].username, 'michael');
  assert.equal('password_hash' in updated[0], false, 'michael is untouched');
  assert.throws(() => setPassword(users, 'nobody', 'another-long-password'), /No user named/);
});

test('remove refuses to empty the list', () => {
  const users = addUser(BASE, { username: 'ann', password: 'a-long-lab-password' });
  assert.equal(removeUser(users, 'ann').length, 1);
  assert.throws(() => removeUser(BASE, 'michael'), /last user/);
  assert.throws(() => removeUser(BASE, 'nobody'), /No user named/);
});

test('writes are atomic and not world-readable', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-users-'));
  const file = join(dir, 'users.json');
  await writeUsersFile(file, BASE);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.deepEqual(await readUsersFile(file), BASE);
  const text = await readFile(file, 'utf8');
  assert.ok(text.endsWith('\n'), 'trailing newline keeps diffs clean');
});

test('a non-array users file is rejected', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ks-users-'));
  const file = join(dir, 'users.json');
  await writeFile(file, '{"not":"an array"}');
  await assert.rejects(() => readUsersFile(file), /must contain a JSON array/);
});
