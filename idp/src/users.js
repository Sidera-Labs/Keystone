import { readFile } from 'node:fs/promises';
import bcrypt from 'bcryptjs';
import { assertDemoPassword, isDeniedPassword } from './security.js';

let users = [];

export async function loadUsers({ filePath, demoPassword }) {
  assertDemoPassword(demoPassword);

  const raw = JSON.parse(await readFile(filePath, 'utf8'));
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error(`No local users found in ${filePath}`);
  }

  const demoHash = bcrypt.hashSync(demoPassword, 10);
  users = raw.map((user) => {
    if (!user.id || !user.username) {
      throw new Error('Each user needs id and username');
    }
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
  return users.find((user) => user.id === id);
}

export async function verifyUser(username, password) {
  if (isDeniedPassword(password)) return null;
  const user = users.find((entry) => entry.username === username);
  if (!user?.password_hash) return null;
  const ok = await bcrypt.compare(String(password || ''), user.password_hash);
  return ok ? user : null;
}
