/**
 * Failed-login throttle.
 *
 * Keeps a small in-memory tally per key. A caller throttles on several keys at
 * once (client IP and submitted username), so neither a single address nor a
 * single account can be hammered. Counters live only in this process; a
 * multi-instance deployment needs a shared store instead.
 */

const MINUTE = 60 * 1000;

export function createThrottle({
  maxFailures = 5,
  windowMs = 15 * MINUTE,
  lockoutMs = 15 * MINUTE,
  maxKeys = 10_000,
  now = () => Date.now(),
} = {}) {
  const entries = new Map();

  function prune(at) {
    for (const [key, entry] of entries) {
      const idle = at - entry.updatedAt > windowMs;
      if (idle && entry.lockedUntil <= at) entries.delete(key);
    }
    // Bound memory even under a flood of distinct usernames. Map preserves
    // insertion order, so the oldest keys go first.
    while (entries.size > maxKeys) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
  }

  return {
    /** @returns {{allowed: boolean, retryAfterSec: number}} */
    check(keys) {
      const at = now();
      let lockedUntil = 0;
      for (const key of keys) {
        const entry = entries.get(key);
        if (entry && entry.lockedUntil > at) {
          lockedUntil = Math.max(lockedUntil, entry.lockedUntil);
        }
      }
      if (lockedUntil === 0) return { allowed: true, retryAfterSec: 0 };
      return { allowed: false, retryAfterSec: Math.ceil((lockedUntil - at) / 1000) };
    },

    recordFailure(keys) {
      const at = now();
      prune(at);
      for (const key of keys) {
        const entry = entries.get(key) || { failures: 0, updatedAt: at, lockedUntil: 0 };
        // A quiet spell longer than the window forgives earlier misses.
        if (at - entry.updatedAt > windowMs) entry.failures = 0;
        entry.failures += 1;
        entry.updatedAt = at;
        if (entry.failures >= maxFailures) {
          entry.lockedUntil = at + lockoutMs;
          entry.failures = 0;
        }
        entries.delete(key);
        entries.set(key, entry);
      }
    },

    /** Clears the tally after a successful login. Locks are not cleared. */
    reset(keys) {
      for (const key of keys) {
        const entry = entries.get(key);
        if (entry && entry.lockedUntil > now()) continue;
        entries.delete(key);
      }
    },

    get size() {
      return entries.size;
    },
  };
}

/** Keys a login attempt is counted against. Usernames are attacker-supplied. */
export function loginKeys({ ip, username }) {
  const keys = [`ip:${ip || 'unknown'}`];
  const name = String(username || '').slice(0, 64).toLowerCase();
  if (name) keys.push(`user:${name}`);
  return keys;
}
