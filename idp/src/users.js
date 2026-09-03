import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import bcrypt from 'bcryptjs';
import { assertDemoPassword, PASSWORD_DENYLIST } from './security.js';

const BCRYPT_ROUNDS = 10;

/**
 * Compared against when the username is unknown, so a miss costs the same
 * bcrypt work as a hit. Without it an unknown user answers in ~0ms against
 * ~77ms for a real one, which enumerates accounts over the network.
 */
const ABSENT_USER_HASH = bcrypt.hashSync(randomBytes(32).toString('hex'), BCRYPT_ROUNDS);

let users = [];

/** The record minus its password hash. Nothing outside this module needs it. */
function publicUser(user) {
  if (!user) return undefined;
  const { password_hash: _passwordHash, ...rest } = user;
  return rest;
}

/**
 * A user may carry its own bcrypt hash, which the boot-time password check
 * never sees. Refuse to start rather than let a placeholder in that way.
 */
function assertNoDenylistedHash(username, hash) {
  if (!hash) return;
  for (const denied of PASSWORD_DENYLIST) {
    if (bcrypt.compareSync(denied, hash)) {
      throw new Error(
        `User ${username} has a password_hash for a denylisted password (${denied}). `
        + 'Pick a password that is not a shipped placeholder.',
      );
    }
  }
}

export async function loadUsers({ filePath, demoPassword }) {
  assertDemoPassword(demoPassword);

  const raw = JSON.parse(await readFile(filePath, 'utf8'));
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error(`No local users found in ${filePath}`);
  }

  const sharingDemoPassword = raw.filter((user) => !user.password_hash);
  if (sharingDemoPassword.length > 1) {
    const names = sharingDemoPassword.map((user) => user.username || '(unnamed)').join(', ');
    throw new Error(
      `${sharingDemoPassword.length} users have no password_hash and would all share `
      + `KEYSTONE_DEMO_PASSWORD (${names}). Give each user its own bcrypt password_hash.`,
    );
  }

  const demoHash = bcrypt.hashSync(demoPassword, BCRYPT_ROUNDS);

  users = raw.map((user) => {
    if (!user.id || !user.username) {
      throw new Error('Each user needs id and username');
    }
    assertNoDenylistedHash(user.username, user.password_hash);
    return {
      id: user.id,
      username: user.username,
      email: user.email,
      name: user.name || user.username,
      email_verified: Boolean(user.email_verified),
      password_hash: user.password_hash || demoHash,
    };
  });
}

export function findUserById(id) {
  return publicUser(users.find((user) => user.id === id));
}

export async function verifyUser(username, password) {
  const user = users.find((entry) => entry.username === username);
  // Always spend the bcrypt work, even on a miss, so response time does not
  // reveal whether the username exists.
  const ok = await bcrypt.compare(String(password || ''), user?.password_hash || ABSENT_USER_HASH);
  return ok && user ? publicUser(user) : null;
}
