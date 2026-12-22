//! SQLite-backed provider state (parity with JS `adapter.js`).
//!
//! Interactions, codes, access tokens and IdP sessions live in one table on
//! the data volume, so an IdP restart no longer signs everyone out. Records
//! are JSON; `session_id` / `client_id` are lifted into columns so logout can
//! revoke by them. Single-use reads are one `DELETE … RETURNING`, so a code or
//! interaction cannot be consumed twice. Callers serialize access through the
//! runtime's mutex.
//!
//! Failed-login counters (`crate::throttle`) live in their own table here too,
//! so a restart does not forgive a lockout. `CREATE … IF NOT EXISTS` is the
//! migration: an existing `keystone.db` gains the table on next boot.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};

/// Current SQLite schema version stored in `PRAGMA user_version` (#4).
pub const SCHEMA_VERSION: u32 = 3;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS oidc_state (
  kind       TEXT    NOT NULL,
  id         TEXT    NOT NULL,
  payload    TEXT    NOT NULL,
  session_id TEXT,
  client_id  TEXT,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS oidc_state_session ON oidc_state (session_id);
CREATE INDEX IF NOT EXISTS oidc_state_expires ON oidc_state (expires_at);
CREATE TABLE IF NOT EXISTS login_throttle (
  key          TEXT    PRIMARY KEY,
  failures     INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  locked_until INTEGER,
  seq          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_throttle_updated ON login_throttle (updated_at);
CREATE INDEX IF NOT EXISTS login_throttle_seq ON login_throttle (seq);
CREATE TABLE IF NOT EXISTS mfa_totp (
  account_id     TEXT    PRIMARY KEY,
  secret_enc     TEXT    NOT NULL,
  last_used_step INTEGER,
  enabled_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  account_id TEXT NOT NULL,
  code_hash  TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (account_id, code_hash)
);
CREATE INDEX IF NOT EXISTS mfa_recovery_account ON mfa_recovery_codes (account_id);
CREATE TABLE IF NOT EXISTS mfa_webauthn (
  credential_id  TEXT    PRIMARY KEY,
  account_id     TEXT    NOT NULL,
  label          TEXT    NOT NULL,
  alg            INTEGER NOT NULL,
  public_key_der BLOB    NOT NULL,
  sign_count     INTEGER NOT NULL,
  created_at     INTEGER NOT NULL,
  last_used_at   INTEGER
);
CREATE INDEX IF NOT EXISTS mfa_webauthn_account ON mfa_webauthn (account_id);
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Interaction,
    Code,
    AccessToken,
    Session,
    MfaEnrollment,
    MfaRecoveryView,
    AccountMfa,
    WebAuthnChallenge,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Interaction => "interaction",
            Kind::Code => "code",
            Kind::AccessToken => "access_token",
            Kind::Session => "session",
            Kind::MfaEnrollment => "mfa_enrollment",
            Kind::MfaRecoveryView => "mfa_recovery_view",
            Kind::AccountMfa => "account_mfa",
            Kind::WebAuthnChallenge => "webauthn_challenge",
        }
    }
}

/// Milliseconds since the Unix epoch. Wall-clock, unlike `Instant`, so expiry
/// means the same thing after a restart.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A write that did not reach the database. Already logged; callers answer
/// with a server error rather than hand out credentials that were not saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

fn failed(kind: Kind, err: impl std::fmt::Display) -> StoreError {
    tracing::error!(kind = kind.as_str(), %err, "state write failed");
    StoreError(err.to_string())
}

pub struct StateDb {
    conn: Connection,
}

/// One failed-login tally (see `crate::throttle`). Times are Unix ms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleRow {
    pub failures: u32,
    pub updated_at: u64,
    pub locked_until: Option<u64>,
}

fn mfa_failed(err: impl std::fmt::Display) -> StoreError {
    tracing::error!(%err, "state store mfa operation failed");
    StoreError(err.to_string())
}

fn throttle_failed(err: impl std::fmt::Display) -> StoreError {
    tracing::error!(%err, "login throttle state failed");
    StoreError(err.to_string())
}

impl std::fmt::Debug for StateDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateDb").finish_non_exhaustive()
    }
}

impl StateDb {
    /// Open (or create) the state file. WAL survives an unclean stop better
    /// than the default rollback journal; the file and its sidecars get the
    /// same 0600 as the signing keys beside them.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| e.to_string())?;
        let db = Self::init(conn)?;
        restrict_permissions(path);
        Ok(db)
    }

    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(|e| e.to_string())?)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        let current: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if current > SCHEMA_VERSION {
            return Err(format!(
                "state database schema version {current} is newer than this binary supports ({SCHEMA_VERSION}); restore the pre-upgrade backup before rolling back"
            ));
        }
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        if current < SCHEMA_VERSION {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(|e| e.to_string())?;
        }
        Ok(Self { conn })
    }

    /// Recorded SQLite schema version (`PRAGMA user_version`).
    pub fn schema_version(&self) -> Result<u32, String> {
        self.conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| e.to_string())
    }

    /// Run SQLite `PRAGMA integrity_check` and verify it returns `"ok"`.
    pub fn integrity_check(&self) -> Result<(), String> {
        let result: String = self
            .conn
            .pragma_query_value(None, "integrity_check", |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if result == "ok" {
            Ok(())
        } else {
            Err(format!("SQLite integrity_check failed: {result}"))
        }
    }

    /// Take an online-consistent snapshot of this SQLite database using
    /// `VACUUM INTO` (safe while running in WAL mode) and restrict its mode to
    /// `0600` (#4).
    pub fn backup_to(&self, dest: &Path) -> Result<(), String> {
        if dest.exists() {
            return Err(format!(
                "backup destination already exists: {}",
                dest.display()
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let dest_str = dest
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 backup path: {}", dest.display()))?;
        self.conn
            .execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| format!("SQLite online backup failed: {e}"))?;
        restrict_permissions(dest);
        Ok(())
    }

    pub fn put<T: Serialize>(
        &self,
        kind: Kind,
        id: &str,
        value: &T,
        session_id: Option<&str>,
        client_id: Option<&str>,
        expires_at: u64,
    ) -> StoreResult<()> {
        let payload = serde_json::to_string(value).map_err(|e| failed(kind, e))?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO oidc_state
                   (kind, id, payload, session_id, client_id, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    kind.as_str(),
                    id,
                    payload,
                    session_id,
                    client_id,
                    expires_at as i64
                ],
            )
            .map(drop)
            .map_err(|e| failed(kind, e))
    }

    /// Record by kind and id regardless of `expires_at`, so callers can
    /// distinguish an expired record (to delete it and clear its cookie) from
    /// an unknown id.
    pub fn get_raw<T: DeserializeOwned>(&self, kind: Kind, id: &str) -> Option<T> {
        let row = self
            .conn
            .query_row(
                "SELECT payload FROM oidc_state WHERE kind = ?1 AND id = ?2",
                params![kind.as_str(), id],
                |r| r.get::<_, String>(0),
            )
            .optional();
        decode(kind, row)
    }

    /// Live record, or None if missing or expired.
    pub fn get<T: DeserializeOwned>(&self, kind: Kind, id: &str) -> Option<T> {
        let row = self
            .conn
            .query_row(
                "SELECT payload FROM oidc_state WHERE kind = ?1 AND id = ?2 AND expires_at > ?3",
                params![kind.as_str(), id, now_ms() as i64],
                |r| r.get::<_, String>(0),
            )
            .optional();
        decode(kind, row)
    }

    /// Remove and return a live record in one statement (single use).
    /// The removal is a write: a failure is an error, not "not found".
    pub fn take<T: DeserializeOwned>(&self, kind: Kind, id: &str) -> StoreResult<Option<T>> {
        let row = self
            .conn
            .query_row(
                "DELETE FROM oidc_state WHERE kind = ?1 AND id = ?2
                 RETURNING payload, expires_at",
                params![kind.as_str(), id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|e| failed(kind, e))?;
        let live = row
            .filter(|(_, exp)| *exp > now_ms() as i64)
            .map(|(p, _)| p);
        Ok(decode(kind, Ok(live)))
    }

    pub fn delete(&self, kind: Kind, id: &str) -> StoreResult<()> {
        self.conn
            .execute(
                "DELETE FROM oidc_state WHERE kind = ?1 AND id = ?2",
                params![kind.as_str(), id],
            )
            .map(drop)
            .map_err(|e| failed(kind, e))
    }

    /// Move a record to a new id, replacing its payload, in one statement.
    pub fn rekey<T: Serialize>(
        &self,
        kind: Kind,
        old_id: &str,
        new_id: &str,
        value: &T,
    ) -> StoreResult<()> {
        let payload = serde_json::to_string(value).map_err(|e| failed(kind, e))?;
        self.conn
            .execute(
                "UPDATE oidc_state SET id = ?3, payload = ?4 WHERE kind = ?1 AND id = ?2",
                params![kind.as_str(), old_id, new_id, payload],
            )
            .map(drop)
            .map_err(|e| failed(kind, e))
    }

    /// Delete codes and access tokens issued under a session, for one client
    /// or (None) all of them.
    pub fn revoke_grants(&self, session_id: &str, client_id: Option<&str>) -> StoreResult<()> {
        self.conn
            .execute(
                "DELETE FROM oidc_state
                 WHERE kind IN ('code', 'access_token') AND session_id = ?1
                   AND (?2 IS NULL OR client_id = ?2)",
                params![session_id, client_id],
            )
            .map(drop)
            .map_err(|e| failed(Kind::AccessToken, e))
    }

    /// Move codes and access tokens from one session to another; the column
    /// and the copy inside the JSON payload change together.
    pub fn reassign_grants(&self, from: &str, to: &str) -> StoreResult<()> {
        self.conn
            .execute(
                "UPDATE oidc_state
                 SET session_id = ?2, payload = json_set(payload, '$.session_id', ?2)
                 WHERE kind IN ('code', 'access_token') AND session_id = ?1",
                params![from, to],
            )
            .map(drop)
            .map_err(|e| failed(Kind::AccessToken, e))
    }

    /// Run several writes as one: all of them or none. Callers already hold
    /// the runtime's store mutex, so nothing else interleaves on this
    /// connection.
    pub fn atomic<R>(&self, f: impl FnOnce(&Self) -> StoreResult<R>) -> StoreResult<R> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| failed(Kind::Session, e))?;
        match f(self) {
            Ok(r) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| failed(Kind::Session, e))?;
                Ok(r)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// Throttle rows for `keys`, in order. A read error is an error, not a
    /// miss: the throttle fails closed on it.
    pub fn throttle_rows(&self, keys: &[String]) -> StoreResult<Vec<Option<ThrottleRow>>> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT failures, updated_at, locked_until FROM login_throttle WHERE key = ?1",
            )
            .map_err(throttle_failed)?;
        keys.iter()
            .map(|key| {
                stmt.query_row(params![key], |r| {
                    Ok(ThrottleRow {
                        failures: r.get::<_, i64>(0)?.clamp(0, i64::from(u32::MAX)) as u32,
                        updated_at: r.get::<_, i64>(1)?.max(0) as u64,
                        locked_until: r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u64),
                    })
                })
                .optional()
                .map_err(throttle_failed)
            })
            .collect()
    }

    /// Insert or replace a tally. `seq` grows on every write, so overflow
    /// pruning evicts the least recently failed key first.
    pub fn throttle_put(&self, key: &str, row: ThrottleRow) -> StoreResult<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO login_throttle (key, failures, updated_at, locked_until, seq)
                 VALUES (?1, ?2, ?3, ?4,
                         (SELECT COALESCE(MAX(seq), 0) + 1 FROM login_throttle))",
                params![
                    key,
                    i64::from(row.failures),
                    row.updated_at as i64,
                    row.locked_until.map(|v| v as i64)
                ],
            )
            .map(drop)
            .map_err(throttle_failed)
    }

    /// Clear a tally unless it is locked at `now` (a success never lifts a lock).
    pub fn throttle_clear_unlocked(&self, key: &str, now: u64) -> StoreResult<()> {
        self.conn
            .execute(
                "DELETE FROM login_throttle
                 WHERE key = ?1 AND (locked_until IS NULL OR locked_until <= ?2)",
                params![key, now as i64],
            )
            .map(drop)
            .map_err(throttle_failed)
    }

    /// Drop tallies idle since before `idle_before` that are not locked at
    /// `now`, then evict the oldest *unlocked* tallies beyond `max_keys`.
    /// A row locked at `now` is never evicted (see `crate::throttle` for the
    /// hard ceiling that keeps locked rows bounded too).
    pub fn throttle_prune(
        &self,
        idle_before: u64,
        now: u64,
        max_keys: usize,
    ) -> StoreResult<usize> {
        let idle = self
            .conn
            .execute(
                "DELETE FROM login_throttle
                 WHERE updated_at < ?1 AND (locked_until IS NULL OR locked_until <= ?2)",
                params![idle_before as i64, now as i64],
            )
            .map_err(throttle_failed)?;
        Ok(idle + self.throttle_evict_to(now, max_keys)?)
    }

    /// Evict the oldest tallies not locked at `now` until at most `target`
    /// rows remain, or only live locks are left. Never evicts a live lock.
    pub fn throttle_evict_to(&self, now: u64, target: usize) -> StoreResult<usize> {
        self.conn
            .execute(
                "DELETE FROM login_throttle WHERE key IN (
                   SELECT key FROM login_throttle
                   WHERE locked_until IS NULL OR locked_until <= ?2
                   ORDER BY seq ASC
                   LIMIT MAX(0, (SELECT COUNT(*) FROM login_throttle) - ?1))",
                params![target as i64, now as i64],
            )
            .map_err(throttle_failed)
    }

    /// Rows locked at `now`, and the earliest time one of them unlocks.
    pub fn throttle_live_locks(&self, now: u64) -> StoreResult<(usize, Option<u64>)> {
        self.conn
            .query_row(
                "SELECT COUNT(*), MIN(locked_until) FROM login_throttle WHERE locked_until > ?1",
                params![now as i64],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as usize,
                        r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as u64),
                    ))
                },
            )
            .map_err(throttle_failed)
    }

    /// Number of throttle tallies. A read error is an error.
    pub fn throttle_count(&self) -> StoreResult<usize> {
        self.conn
            .query_row("SELECT COUNT(*) FROM login_throttle", [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|n| n.max(0) as usize)
            .map_err(throttle_failed)
    }

    /// Number of throttle tallies (tests and diagnostics; 0 on error).
    pub fn throttle_len(&self) -> usize {
        self.throttle_count().unwrap_or(0)
    }

    /// Migrate any legacy plaintext `login_throttle` rows (keys not starting
    /// with `h1:`) to keyed-hash keys in place, merging conservatively so no
    /// live lock is ever weakened or bypassed (#6).
    pub fn throttle_migrate_plaintext(
        &self,
        hash_fn: impl Fn(&str) -> String,
    ) -> StoreResult<usize> {
        self.atomic(|db| {
            let mut stmt = db
                .conn
                .prepare(
                    "SELECT key, failures, updated_at, locked_until, seq
                     FROM login_throttle
                     WHERE key NOT LIKE 'h1:%'",
                )
                .map_err(throttle_failed)?;
            let legacy: Vec<(String, ThrottleRow, i64)> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        ThrottleRow {
                            failures: r.get::<_, i64>(1)?.clamp(0, i64::from(u32::MAX)) as u32,
                            updated_at: r.get::<_, i64>(2)?.max(0) as u64,
                            locked_until: r.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                        },
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(throttle_failed)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(throttle_failed)?;
            drop(stmt);

            let count = legacy.len();
            for (raw_key, row, seq) in legacy {
                let hashed = hash_fn(&raw_key);
                let existing = db
                    .conn
                    .query_row(
                        "SELECT failures, updated_at, locked_until, seq
                         FROM login_throttle WHERE key = ?1",
                        params![&hashed],
                        |r| {
                            Ok((
                                ThrottleRow {
                                    failures: r
                                        .get::<_, i64>(0)?
                                        .clamp(0, i64::from(u32::MAX))
                                        as u32,
                                    updated_at: r.get::<_, i64>(1)?.max(0) as u64,
                                    locked_until: r
                                        .get::<_, Option<i64>>(2)?
                                        .map(|v| v.max(0) as u64),
                                },
                                r.get::<_, i64>(3)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(throttle_failed)?;
                let (merged, merged_seq) = match existing {
                    Some((ex, ex_seq)) => (
                        ThrottleRow {
                            failures: ex.failures.max(row.failures),
                            updated_at: ex.updated_at.max(row.updated_at),
                            locked_until: match (ex.locked_until, row.locked_until) {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (Some(a), None) | (None, Some(a)) => Some(a),
                                (None, None) => None,
                            },
                        },
                        ex_seq.max(seq),
                    ),
                    None => (row, seq),
                };
                db.conn
                    .execute(
                        "INSERT OR REPLACE INTO login_throttle (key, failures, updated_at, locked_until, seq)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            &hashed,
                            i64::from(merged.failures),
                            merged.updated_at as i64,
                            merged.locked_until.map(|v| v as i64),
                            merged_seq,
                        ],
                    )
                    .map_err(throttle_failed)?;
                db.conn
                    .execute("DELETE FROM login_throttle WHERE key = ?1", params![&raw_key])
                    .map_err(throttle_failed)?;
            }
            Ok(count)
        })
    }

    /// All keys currently stored in `login_throttle` (tests and diagnostics).
    #[cfg(test)]
    pub fn throttle_all_keys(&self) -> Vec<String> {
        let Ok(mut stmt) = self.conn.prepare("SELECT key FROM login_throttle") else {
            return Vec::new();
        };
        stmt.query_map([], |r| r.get::<_, String>(0))
            .ok()
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Delete expired pending sign-in rows only.
    pub fn prune_expired_interactions(&self, now: u64) -> StoreResult<usize> {
        self.conn
            .execute(
                "DELETE FROM oidc_state WHERE kind = 'interaction' AND expires_at <= ?1",
                rusqlite::params![now as i64],
            )
            .map_err(|e| failed(Kind::Interaction, e))
    }

    /// Live pending sign-in rows (not yet expired).
    pub fn live_interactions(&self, now: u64) -> StoreResult<usize> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM oidc_state WHERE kind = 'interaction' AND expires_at > ?1",
                rusqlite::params![now as i64],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as usize)
            .map_err(|e| failed(Kind::Interaction, e))
    }

    /// Tests: move every pending sign-in row's expiry to `expires_at` (ms).
    #[cfg(test)]
    pub fn set_interaction_expiry_for_test(&self, expires_at: u64) {
        self.conn
            .execute(
                "UPDATE oidc_state SET expires_at = ?1 WHERE kind = 'interaction'",
                rusqlite::params![expires_at as i64],
            )
            .unwrap();
    }

    #[cfg(test)]
    pub fn count_kind(&self, kind: Kind) -> usize {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM oidc_state WHERE kind = ?1",
                rusqlite::params![kind.as_str()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap() as usize
    }

    /// Tests: make every later write fail, like a full or read-only disk.
    #[cfg(test)]
    pub fn refuse_writes(&self) {
        self.conn.pragma_update(None, "query_only", true).unwrap();
    }

    /// Tests: fail writes to one table only (`oidc_state` or `login_throttle`).
    #[cfg(test)]
    pub fn refuse_table_writes(&self, table: &str) {
        let sql = ["INSERT", "UPDATE", "DELETE"]
            .iter()
            .map(|op| {
                format!(
                    "CREATE TEMP TRIGGER refuse_{table}_{op} BEFORE {op} ON {table}
                       BEGIN SELECT RAISE(ABORT, 'writes refused'); END;"
                )
            })
            .collect::<String>();
        self.conn.execute_batch(&sql).unwrap();
    }

    /// Drop expired rows. Reads already treat them as misses.
    pub fn prune(&self) -> usize {
        self.conn
            .execute(
                "DELETE FROM oidc_state WHERE expires_at <= ?1",
                params![now_ms() as i64],
            )
            .unwrap_or(0)
    }

    // --- MFA (TOTP + recovery codes, #2) ---

    pub fn mfa_totp_get(&self, account_id: &str) -> StoreResult<Option<(String, Option<i64>)>> {
        self.conn
            .query_row(
                "SELECT secret_enc, last_used_step FROM mfa_totp WHERE account_id = ?1",
                params![account_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()
            .map_err(mfa_failed)
    }

    pub fn mfa_totp_is_enabled(&self, account_id: &str) -> StoreResult<bool> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM mfa_totp WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(mfa_failed)?;
        Ok(exists.is_some())
    }

    pub fn mfa_totp_set(
        &self,
        account_id: &str,
        secret_enc: &str,
        last_used_step: Option<i64>,
        enabled_at: u64,
    ) -> StoreResult<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO mfa_totp (account_id, secret_enc, last_used_step, enabled_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![account_id, secret_enc, last_used_step, enabled_at as i64],
            )
            .map(drop)
            .map_err(mfa_failed)
    }

    /// Atomically record `step` as used if and only if it is strictly newer
    /// than `last_used_step`. Returns `false` on replay or concurrent reuse.
    pub fn mfa_totp_mark_step(&self, account_id: &str, step: i64) -> StoreResult<bool> {
        let changed = self
            .conn
            .execute(
                "UPDATE mfa_totp
                 SET last_used_step = ?1
                 WHERE account_id = ?2 AND (last_used_step IS NULL OR last_used_step < ?1)",
                params![step, account_id],
            )
            .map_err(mfa_failed)?;
        Ok(changed == 1)
    }

    pub fn mfa_totp_delete(&self, account_id: &str) -> StoreResult<()> {
        self.conn
            .execute(
                "DELETE FROM mfa_totp WHERE account_id = ?1",
                params![account_id],
            )
            .map(drop)
            .map_err(mfa_failed)
    }

    pub fn mfa_recovery_replace(
        &self,
        account_id: &str,
        hashes: &[String],
        created_at: u64,
    ) -> StoreResult<()> {
        self.atomic(|db| {
            db.conn
                .execute(
                    "DELETE FROM mfa_recovery_codes WHERE account_id = ?1",
                    params![account_id],
                )
                .map_err(mfa_failed)?;
            for hash in hashes {
                db.conn
                    .execute(
                        "INSERT INTO mfa_recovery_codes (account_id, code_hash, created_at)
                         VALUES (?1, ?2, ?3)",
                        params![account_id, hash, created_at as i64],
                    )
                    .map_err(mfa_failed)?;
            }
            Ok(())
        })
    }

    /// Atomically consume a single-use hashed recovery code.
    pub fn mfa_recovery_consume(&self, account_id: &str, code_hash: &str) -> StoreResult<bool> {
        let deleted = self
            .conn
            .execute(
                "DELETE FROM mfa_recovery_codes WHERE account_id = ?1 AND code_hash = ?2",
                params![account_id, code_hash],
            )
            .map_err(mfa_failed)?;
        Ok(deleted == 1)
    }

    pub fn mfa_recovery_count(&self, account_id: &str) -> StoreResult<usize> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM mfa_recovery_codes WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(mfa_failed)?;
        Ok(count.max(0) as usize)
    }

    pub fn mfa_recovery_delete_all(&self, account_id: &str) -> StoreResult<()> {
        self.conn
            .execute(
                "DELETE FROM mfa_recovery_codes WHERE account_id = ?1",
                params![account_id],
            )
            .map(drop)
            .map_err(mfa_failed)
    }

    // --- WebAuthn credentials (#2) ---

    pub fn webauthn_insert(&self, cred: &crate::webauthn::WebAuthnCredential) -> StoreResult<()> {
        self.conn
            .execute(
                "INSERT INTO mfa_webauthn
                   (credential_id, account_id, label, alg, public_key_der, sign_count, created_at, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    &cred.credential_id,
                    &cred.account_id,
                    &cred.label,
                    cred.alg,
                    &cred.public_key_der,
                    i64::from(cred.sign_count),
                    cred.created_at as i64,
                    cred.last_used_at.map(|v| v as i64),
                ],
            )
            .map(drop)
            .map_err(mfa_failed)
    }

    pub fn webauthn_list_for_account(
        &self,
        account_id: &str,
    ) -> StoreResult<Vec<crate::webauthn::WebAuthnCredential>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT credential_id, account_id, label, alg, public_key_der, sign_count, created_at, last_used_at
                 FROM mfa_webauthn
                 WHERE account_id = ?1
                 ORDER BY created_at ASC",
            )
            .map_err(mfa_failed)?;
        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok(crate::webauthn::WebAuthnCredential {
                    credential_id: r.get(0)?,
                    account_id: r.get(1)?,
                    label: r.get(2)?,
                    alg: r.get(3)?,
                    public_key_der: r.get(4)?,
                    sign_count: r.get::<_, i64>(5)?.max(0) as u32,
                    created_at: r.get::<_, i64>(6)?.max(0) as u64,
                    last_used_at: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                })
            })
            .map_err(mfa_failed)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(mfa_failed)?);
        }
        Ok(out)
    }

    pub fn webauthn_get(
        &self,
        account_id: &str,
        credential_id: &str,
    ) -> StoreResult<Option<crate::webauthn::WebAuthnCredential>> {
        self.conn
            .query_row(
                "SELECT credential_id, account_id, label, alg, public_key_der, sign_count, created_at, last_used_at
                 FROM mfa_webauthn
                 WHERE account_id = ?1 AND credential_id = ?2",
                params![account_id, credential_id],
                |r| {
                    Ok(crate::webauthn::WebAuthnCredential {
                        credential_id: r.get(0)?,
                        account_id: r.get(1)?,
                        label: r.get(2)?,
                        alg: r.get(3)?,
                        public_key_der: r.get(4)?,
                        sign_count: r.get::<_, i64>(5)?.max(0) as u32,
                        created_at: r.get::<_, i64>(6)?.max(0) as u64,
                        last_used_at: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                    })
                },
            )
            .optional()
            .map_err(mfa_failed)
    }

    pub fn webauthn_has_any(&self, account_id: &str) -> StoreResult<bool> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM mfa_webauthn WHERE account_id = ?1 LIMIT 1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(mfa_failed)?;
        Ok(exists.is_some())
    }

    /// Atomically update `sign_count` if strictly greater (or both 0 when the
    /// authenticator does not implement counters). Returns `false` on replay.
    pub fn webauthn_update_sign_count(
        &self,
        account_id: &str,
        credential_id: &str,
        new_sign_count: u32,
        last_used_at: u64,
    ) -> StoreResult<bool> {
        let changed = self
            .conn
            .execute(
                "UPDATE mfa_webauthn
                 SET sign_count = ?1, last_used_at = ?2
                 WHERE account_id = ?3 AND credential_id = ?4
                   AND (?1 > sign_count OR (sign_count = 0 AND ?1 = 0))",
                params![
                    i64::from(new_sign_count),
                    last_used_at as i64,
                    account_id,
                    credential_id
                ],
            )
            .map_err(mfa_failed)?;
        Ok(changed == 1)
    }

    pub fn webauthn_delete(&self, account_id: &str, credential_id: &str) -> StoreResult<bool> {
        let deleted = self
            .conn
            .execute(
                "DELETE FROM mfa_webauthn WHERE account_id = ?1 AND credential_id = ?2",
                params![account_id, credential_id],
            )
            .map_err(mfa_failed)?;
        Ok(deleted == 1)
    }
}

fn decode<T: DeserializeOwned>(kind: Kind, row: rusqlite::Result<Option<String>>) -> Option<T> {
    match row {
        Ok(Some(payload)) => serde_json::from_str(&payload)
            .map_err(|err| tracing::error!(kind = kind.as_str(), %err, "state decode failed"))
            .ok(),
        Ok(None) => None,
        Err(err) => {
            tracing::error!(kind = kind.as_str(), %err, "state read failed");
            None
        }
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let base = path.as_os_str().to_owned();
    for suffix in ["", "-wal", "-shm"] {
        let mut p = base.clone();
        p.push(suffix);
        // Sidecars only exist once WAL has written; nothing to tighten yet.
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Rec {
        v: String,
    }

    fn rec(v: &str) -> Rec {
        Rec { v: v.into() }
    }

    fn later() -> u64 {
        now_ms() + 60_000
    }

    #[test]
    fn survives_reopen_with_owner_only_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("keystone.db");
        {
            let db = StateDb::open(&path).unwrap();
            db.put(Kind::Session, "s1", &rec("a"), None, None, later())
                .unwrap();
        }
        let db = StateDb::open(&path).unwrap();
        assert_eq!(db.get::<Rec>(Kind::Session, "s1"), Some(rec("a")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600, got {mode:o}");
        }
    }

    #[test]
    fn take_is_single_use_and_kinds_are_separate() {
        let db = StateDb::in_memory().unwrap();
        db.put(Kind::Code, "x", &rec("code"), None, None, later())
            .unwrap();
        db.put(Kind::AccessToken, "x", &rec("token"), None, None, later())
            .unwrap();
        assert_eq!(db.take::<Rec>(Kind::Code, "x").unwrap(), Some(rec("code")));
        assert_eq!(db.take::<Rec>(Kind::Code, "x").unwrap(), None);
        assert_eq!(db.get::<Rec>(Kind::AccessToken, "x"), Some(rec("token")));
    }

    #[test]
    fn expired_rows_are_misses_and_get_pruned() {
        let db = StateDb::in_memory().unwrap();
        db.put(Kind::Code, "old", &rec("a"), None, None, now_ms() - 1)
            .unwrap();
        db.put(Kind::Code, "new", &rec("b"), None, None, later())
            .unwrap();
        assert_eq!(db.get::<Rec>(Kind::Code, "old"), None);
        assert_eq!(db.take::<Rec>(Kind::Code, "old").unwrap(), None);
        db.put(Kind::Code, "old", &rec("a"), None, None, now_ms() - 1)
            .unwrap();
        assert_eq!(db.prune(), 1);
        assert_eq!(db.get::<Rec>(Kind::Code, "new"), Some(rec("b")));
    }

    #[test]
    fn revoke_grants_by_session_and_client() {
        let db = StateDb::in_memory().unwrap();
        db.put(
            Kind::AccessToken,
            "t1",
            &rec("1"),
            Some("s"),
            Some("a"),
            later(),
        )
        .unwrap();
        db.put(
            Kind::AccessToken,
            "t2",
            &rec("2"),
            Some("s"),
            Some("b"),
            later(),
        )
        .unwrap();
        db.put(Kind::Code, "c1", &rec("3"), Some("s"), Some("a"), later())
            .unwrap();
        db.put(
            Kind::AccessToken,
            "t3",
            &rec("4"),
            Some("other"),
            Some("a"),
            later(),
        )
        .unwrap();
        db.put(Kind::Session, "s", &rec("5"), Some("s"), None, later())
            .unwrap();

        db.revoke_grants("s", Some("a")).unwrap();
        assert_eq!(db.get::<Rec>(Kind::AccessToken, "t1"), None);
        assert_eq!(db.get::<Rec>(Kind::Code, "c1"), None);
        assert!(db.get::<Rec>(Kind::AccessToken, "t2").is_some());

        db.revoke_grants("s", None).unwrap();
        assert_eq!(db.get::<Rec>(Kind::AccessToken, "t2"), None);
        assert!(
            db.get::<Rec>(Kind::AccessToken, "t3").is_some(),
            "other session untouched"
        );
        assert!(
            db.get::<Rec>(Kind::Session, "s").is_some(),
            "sessions are not grants"
        );
    }

    #[test]
    fn reassign_grants_updates_column_and_payload() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct G {
            session_id: String,
        }
        let db = StateDb::in_memory().unwrap();
        let g = G {
            session_id: "old".into(),
        };
        db.put(Kind::AccessToken, "t", &g, Some("old"), Some("a"), later())
            .unwrap();
        db.put(Kind::Session, "old", &rec("s"), None, None, later())
            .unwrap();
        db.reassign_grants("old", "new").unwrap();
        assert_eq!(
            db.get::<G>(Kind::AccessToken, "t"),
            Some(G {
                session_id: "new".into()
            })
        );
        db.revoke_grants("new", None).unwrap();
        assert_eq!(
            db.get::<G>(Kind::AccessToken, "t"),
            None,
            "found by its new session"
        );
        assert!(
            db.get::<Rec>(Kind::Session, "old").is_some(),
            "sessions untouched"
        );
    }

    #[test]
    fn refused_writes_are_reported_and_atomic_rolls_back() {
        let db = StateDb::in_memory().unwrap();
        db.put(Kind::Session, "s", &rec("a"), None, None, later())
            .unwrap();
        let out = db.atomic(|db| {
            db.delete(Kind::Session, "s")?;
            Err::<(), _>(StoreError("later step failed".into()))
        });
        assert!(out.is_err());
        assert_eq!(
            db.get::<Rec>(Kind::Session, "s"),
            Some(rec("a")),
            "rolled back"
        );

        db.refuse_writes();
        assert!(db
            .put(Kind::Code, "c", &rec("b"), None, None, later())
            .is_err());
        assert!(db.delete(Kind::Session, "s").is_err());
        assert!(db.revoke_grants("s", None).is_err());
        assert_eq!(
            db.get::<Rec>(Kind::Session, "s"),
            Some(rec("a")),
            "reads still work"
        );
    }

    #[test]
    fn rekey_moves_a_record() {
        let db = StateDb::in_memory().unwrap();
        db.put(Kind::Session, "old", &rec("a"), None, None, later())
            .unwrap();
        db.rekey(Kind::Session, "old", "new", &rec("b")).unwrap();
        assert_eq!(db.get::<Rec>(Kind::Session, "old"), None);
        assert_eq!(db.get::<Rec>(Kind::Session, "new"), Some(rec("b")));
    }
}
