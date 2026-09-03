/**
 * Read/write helpers for the users file.
 *
 * Users stay a JSON file rather than moving into SQLite: it is configuration,
 * so it belongs in version control and stays reviewable in a diff. What was
 * missing is a safe way to edit it, which is what bin/keystone-user.js adds.
 */
import { readFile, rename, writeFile } from 'node:fs/promises';
import bcrypt from 'bcryptjs';
import { PASSWORD_DENYLIST } from './security.js';

const BCRYPT_ROUNDS = 10;
const USERNAME_PATTERN = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/i;

export async function readUsersFile(filePath) {
  const raw = JSON.parse(await readFile(filePath, 'utf8'));
  if (!Array.isArray(raw)) throw new Error(`${filePath} must contain a JSON array`);
  return raw;
}

/** Writes via a temp file and rename so a crash cannot truncate the list. */
export async function writeUsersFile(filePath, users) {
  const temp = `${filePath}.tmp`;
  await writeFile(temp, `${JSON.stringify(users, null, 2)}\n`, { mode: 0o600 });
  await rename(temp, filePath);
}

export function assertUsablePassword(password) {
  const value = String(password || '');
  // Placeholder first: every denylist entry is currently shorter than the
  // minimum, and "that is a placeholder" is more useful than "too short".
  if (PASSWORD_DENYLIST.has(value.toLowerCase())) {
    throw new Error(`That password is a shipped placeholder; the IdP refuses it at boot.`);
  }
  if (value.length < 12) {
    throw new Error('Password must be at least 12 characters.');
  }
}

export function assertUsableUsername(username) {
  if (!USERNAME_PATTERN.test(String(username || ''))) {
    throw new Error(
      'Username must be 1-64 characters of letters, digits, dot, underscore or hyphen, '
      + 'and start and end with a letter or digit.',
    );
  }
}

export function hashPassword(password) {
  assertUsablePassword(password);
  return bcrypt.hashSync(password, BCRYPT_ROUNDS);
}

export function findUser(users, username) {
  return users.find((user) => user.username === username);
}

export function addUser(users, { username, password, email, name, emailVerified = false }) {
  assertUsableUsername(username);
  if (findUser(users, username)) {
    throw new Error(`User ${username} already exists.`);
  }
  const id = `usr_${username.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`;
  if (users.some((user) => user.id === id)) {
    throw new Error(`A user with id ${id} already exists.`);
  }
  return [...users, {
    id,
    username,
    email: email || `${username}@keystone.local`,
    name: name || username,
    email_verified: Boolean(emailVerified),
    password_hash: hashPassword(password),
  }];
}

export function setPassword(users, username, password) {
  const user = findUser(users, username);
  if (!user) throw new Error(`No user named ${username}.`);
  const hash = hashPassword(password);
  return users.map((entry) => (entry.username === username
    ? { ...entry, password_hash: hash }
    : entry));
}

export function removeUser(users, username) {
  if (!findUser(users, username)) throw new Error(`No user named ${username}.`);
  const remaining = users.filter((user) => user.username !== username);
  if (remaining.length === 0) {
    throw new Error('Refusing to remove the last user; the IdP will not boot with an empty list.');
  }
  return remaining;
}
