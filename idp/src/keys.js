import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { randomBytes } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';

async function readJson(filePath) {
  return JSON.parse(await readFile(filePath, 'utf8'));
}

export async function loadOrCreateSigningJwks(filePath) {
  try {
    const parsed = await readJson(filePath);
    if (Array.isArray(parsed?.keys) && parsed.keys.length > 0) {
      return parsed;
    }
  } catch {
    // First boot: mint a signing key. jose generates and holds the RSA material.
  }

  const { privateKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJWK(privateKey);
  jwk.use = 'sig';
  jwk.alg = 'RS256';
  jwk.kid = 'keystone-v1';
  const jwks = { keys: [jwk] };
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, `${JSON.stringify(jwks, null, 2)}\n`, { mode: 0o600 });
  return jwks;
}

export async function loadOrCreateCookieKeys(filePath) {
  try {
    const keys = (await readFile(filePath, 'utf8'))
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    if (keys.length > 0) return keys;
  } catch {
    // First boot.
  }

  const keys = [randomBytes(32).toString('hex')];
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, `${keys.join(',')}\n`, { mode: 0o600 });
  return keys;
}
