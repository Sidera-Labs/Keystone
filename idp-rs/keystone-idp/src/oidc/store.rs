//! SQLite-backed provider state (parity with JS `adapter.js`).
//!
//! Interactions, codes, access tokens and IdP sessions live in one table on
//! the data volume, so an IdP restart no longer signs everyone out. Records
//! are JSON; `session_id` / `client_id` are lifted into columns so logout can
//! revoke by them. Single-use reads are one `DELETE … RETURNING`, so a code or
//! interaction cannot be consumed twice. Callers serialize access through the
//! runtime's mutex.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};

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
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Interaction,
    Code,
    AccessToken,
    Session,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Interaction => "interaction",
            Kind::Code => "code",
            Kind::AccessToken => "access_token",
            Kind::Session => "session",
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
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(Self { conn })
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

    /// Tests: make every later write fail, like a full or read-only disk.
    #[cfg(test)]
    pub fn refuse_writes(&self) {
        self.conn.pragma_update(None, "query_only", true).unwrap();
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
