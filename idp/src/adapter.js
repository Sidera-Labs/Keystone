/**
 * SQLite-backed oidc-provider adapter.
 *
 * Without this the provider uses its in-memory quick-start adapter, which
 * warns on every boot: a restart drops every session, grant, authorization
 * code and token. Keys already survive on the data volume, so this puts the
 * rest of the provider's state beside them.
 *
 * Uses node:sqlite (built in since Node 22), so there is no dependency and no
 * native build step -- the images install with --ignore-scripts.
 */
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS oidc_state (
  model       TEXT    NOT NULL,
  id          TEXT    NOT NULL,
  payload     TEXT    NOT NULL,
  grant_id    TEXT,
  user_code   TEXT,
  uid         TEXT,
  expires_at  INTEGER,
  consumed_at INTEGER,
  PRIMARY KEY (model, id)
);
CREATE INDEX IF NOT EXISTS oidc_state_grant_id  ON oidc_state (grant_id);
CREATE INDEX IF NOT EXISTS oidc_state_user_code ON oidc_state (user_code);
CREATE INDEX IF NOT EXISTS oidc_state_uid       ON oidc_state (uid);
CREATE INDEX IF NOT EXISTS oidc_state_expires   ON oidc_state (expires_at);
`;

/** Session and token material: same 0600 the signing keys beside it get. */
function restrictPermissions(filePath) {
  for (const path of [filePath, `${filePath}-wal`, `${filePath}-shm`]) {
    try {
      chmodSync(path, 0o600);
    } catch {
      // Sidecars only exist once WAL has written; nothing to tighten yet.
    }
  }
}

export function openStateDatabase(filePath) {
  if (filePath !== ':memory:') {
    mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(filePath);
  // WAL survives an unclean stop better than the default rollback journal.
  if (filePath !== ':memory:') db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec(SCHEMA);
  if (filePath !== ':memory:') restrictPermissions(filePath);
  return db;
}

/**
 * Returns the adapter class oidc-provider instantiates once per model.
 * `now` is injectable so expiry is testable without sleeping.
 */
export function createAdapterFactory(db, { now = () => Date.now() } = {}) {
  const statements = {
    upsert: db.prepare(`
      INSERT INTO oidc_state (model, id, payload, grant_id, user_code, uid, expires_at, consumed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT (model, id) DO UPDATE SET
        payload = excluded.payload,
        grant_id = excluded.grant_id,
        user_code = excluded.user_code,
        uid = excluded.uid,
        expires_at = excluded.expires_at,
        -- Replacing a record clears any consume marker the old one carried.
        consumed_at = NULL`),
    findById: db.prepare('SELECT payload, consumed_at, expires_at FROM oidc_state WHERE model = ? AND id = ?'),
    findByUserCode: db.prepare('SELECT payload, consumed_at, expires_at FROM oidc_state WHERE model = ? AND user_code = ?'),
    findByUid: db.prepare('SELECT payload, consumed_at, expires_at FROM oidc_state WHERE model = ? AND uid = ?'),
    consume: db.prepare('UPDATE oidc_state SET consumed_at = ? WHERE model = ? AND id = ?'),
    destroy: db.prepare('DELETE FROM oidc_state WHERE model = ? AND id = ?'),
    revokeByGrantId: db.prepare('DELETE FROM oidc_state WHERE grant_id = ?'),
    prune: db.prepare('DELETE FROM oidc_state WHERE expires_at IS NOT NULL AND expires_at <= ?'),
  };

  function hydrate(row) {
    if (!row) return undefined;
    // An expired row is a miss. Pruning is periodic, so check on read too.
    if (row.expires_at !== null && row.expires_at <= now()) return undefined;
    const payload = JSON.parse(row.payload);
    if (row.consumed_at !== null) {
      payload.consumed = Math.floor(row.consumed_at / 1000);
    }
    return payload;
  }

  class SqliteAdapter {
    constructor(name) {
      this.name = name;
    }

    async upsert(id, payload, expiresIn) {
      statements.upsert.run(
        this.name,
        id,
        JSON.stringify(payload),
        payload.grantId ?? null,
        payload.userCode ?? null,
        payload.uid ?? null,
        expiresIn ? now() + expiresIn * 1000 : null,
      );
    }

    async find(id) {
      return hydrate(statements.findById.get(this.name, id));
    }

    async findByUserCode(userCode) {
      return hydrate(statements.findByUserCode.get(this.name, userCode));
    }

    async findByUid(uid) {
      return hydrate(statements.findByUid.get(this.name, uid));
    }

    async consume(id) {
      statements.consume.run(now(), this.name, id);
    }

    async destroy(id) {
      statements.destroy.run(this.name, id);
    }

    async revokeByGrantId(grantId) {
      statements.revokeByGrantId.run(grantId);
    }
  }

  /** Drops rows past their expiry. Safe to call on a timer. */
  SqliteAdapter.prune = () => statements.prune.run(now()).changes;

  return SqliteAdapter;
}
