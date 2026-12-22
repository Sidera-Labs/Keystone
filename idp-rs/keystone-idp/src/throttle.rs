//! Failed-login throttle (parity with JS `throttle.js`).
//!
//! A caller throttles on several keys at once (client IP and submitted
//! username), so neither a single address nor a single account can be
//! hammered. The tallies (failures, last failure, lock expiry) live in the
//! `login_throttle` table of [`StateDb`], so a restart does not forgive a
//! lockout. Times are wall-clock Unix milliseconds for the same reason.
//!
//! Attempts in flight (admitted, password check still running) stay in this
//! process: a restart ends them anyway.
//!
//! The table has a hard ceiling of `max_keys` rows. Unlocked tallies are
//! evicted (oldest first) to make room; a live lock never is, so a flood of
//! fresh keys cannot lift a victim's lockout early. If the table is full of
//! live locks, attempts that would need a new row are refused with `429`
//! until the earliest lock expires, rather than growing the table.
//!
//! Store trouble fails closed: if the tally cannot be read, or a failure could
//! not be written, attempts are refused as throttled (for
//! [`STORE_RETRY_SECS`]) rather than let through uncounted.

use std::collections::HashMap;

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use crate::oidc::store::{StateDb, StoreResult, ThrottleRow};

const MINUTE_MS: u64 = 60_000;

/// `Retry-After` when the throttle store is unavailable (fail closed).
pub const STORE_RETRY_SECS: u64 = 60;

/// Base delay for per-account exponential backoff across IPs once
/// `max_failures` is reached (1s, 2s, 4s, … capped at `lockout_ms`).
pub const BACKOFF_BASE_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    /// Hard lock after `max_failures` within `window_ms` for `lockout_ms`
    /// (`ip:`, `ip_user:`, `setup:`).
    HardLock,
    /// Exponential backoff across IPs (`user:`): no cooldown below
    /// `max_failures`, then `BACKOFF_BASE_MS * 2^(failures - max_failures)`
    /// capped at `lockout_ms`.
    Backoff,
}

fn key_kind(key: &str) -> KeyKind {
    if key.starts_with("user:") {
        KeyKind::Backoff
    } else {
        KeyKind::HardLock
    }
}

/// Prefix for HMAC-SHA256 hashed throttle keys stored in `login_throttle`.
const HASH_PREFIX: &str = "h1:";

/// Compute a keyed HMAC-SHA256 storage key for `raw_key` so raw IPs and
/// usernames are never stored in plaintext at rest (#6).
pub fn hash_key(secret: &[u8; 32], raw_key: &str) -> String {
    let pkey = PKey::hmac(secret).expect("HMAC key");
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).expect("HMAC-SHA256 signer");
    signer.update(raw_key.as_bytes()).expect("HMAC update");
    let mac = signer.sign_to_vec().expect("HMAC sign");
    let mut out = String::with_capacity(HASH_PREFIX.len() + mac.len() * 2);
    out.push_str(HASH_PREFIX);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub struct Throttle {
    max_failures: u32,
    window_ms: u64,
    lockout_ms: u64,
    max_keys: usize,
    /// Per-install HMAC secret for hashing throttle keys at rest (#6).
    secret: [u8; 32],
    /// Attempts admitted by [`Throttle::begin`] and not yet finished. Counted
    /// against the limit so a concurrent burst cannot outrun the lockout while
    /// its password checks are still running.
    in_flight: HashMap<String, u32>,
    /// Set when a failure could not be saved: every attempt is refused until
    /// then, so a full or read-only disk cannot hand out unlimited guesses.
    store_failed_until: Option<u64>,
}

impl Default for Throttle {
    fn default() -> Self {
        Self::new(5, 15 * MINUTE_MS, 15 * MINUTE_MS, 10_000)
    }
}

impl Throttle {
    pub fn with_secret(secret: [u8; 32]) -> Self {
        Self::new_with_secret(5, 15 * MINUTE_MS, 15 * MINUTE_MS, 10_000, secret)
    }

    pub fn new(max_failures: u32, window_ms: u64, lockout_ms: u64, max_keys: usize) -> Self {
        let mut secret = [0u8; 32];
        crate::security::fill_random(&mut secret);
        Self::new_with_secret(max_failures, window_ms, lockout_ms, max_keys, secret)
    }

    pub fn new_with_secret(
        max_failures: u32,
        window_ms: u64,
        lockout_ms: u64,
        max_keys: usize,
        secret: [u8; 32],
    ) -> Self {
        Self {
            max_failures,
            window_ms,
            lockout_ms,
            max_keys,
            secret,
            in_flight: HashMap::new(),
            store_failed_until: None,
        }
    }

    pub fn storage_key(&self, raw_key: &str) -> String {
        hash_key(&self.secret, raw_key)
    }

    fn storage_keys(&self, raw_keys: &[String]) -> Vec<String> {
        raw_keys.iter().map(|k| self.storage_key(k)).collect()
    }

    /// Re-key any legacy plaintext rows in `login_throttle` to HMAC keys in place.
    pub fn migrate_plaintext(&self, db: &StateDb) -> StoreResult<usize> {
        db.throttle_migrate_plaintext(|raw| self.storage_key(raw))
    }

    /// Admit one attempt and reserve its slot, atomically. Refused while any
    /// key is locked, or while recent failures plus attempts already in flight
    /// reach the limit (`Err(1)`: retry shortly). Pair with [`Throttle::finish`].
    ///
    /// Also prunes expired tallies, which doubles as a write probe: a store
    /// that cannot write refuses the attempt (`Err(STORE_RETRY_SECS)`).
    pub fn begin(&mut self, db: &StateDb, keys: &[String], now: u64) -> Result<(), u64> {
        self.store_ok(now)?;
        let hashed = self.storage_keys(keys);
        let (rows, live_locks) = match db.atomic(|db| {
            self.prune(db, now)?;
            Ok((db.throttle_rows(&hashed)?, db.throttle_live_locks(now)?))
        }) {
            Ok(found) => found,
            Err(_) => return Err(self.store_failed(now)),
        };
        locked(&rows, now)?;
        // Hard ceiling: new rows only fit beside the live locks.
        let new_rows = rows.iter().filter(|r| r.is_none()).count();
        let (locked_rows, earliest_unlock) = live_locks;
        if new_rows > self.max_keys.saturating_sub(locked_rows) {
            tracing::warn!(
                locked_rows,
                "login throttle full of live locks; refusing new keys"
            );
            let until = earliest_unlock.unwrap_or(now + 1000);
            return Err(until.saturating_sub(now).div_ceil(1000).max(1));
        }
        let saturated = keys.iter().zip(&hashed).zip(&rows).any(|((raw, hk), row)| {
            let failures = row
                .filter(|r| now.saturating_sub(r.updated_at) <= self.window_ms)
                .map_or(0, |r| r.failures);
            let in_flight = self.in_flight.get(hk).copied().unwrap_or(0);
            match key_kind(raw) {
                KeyKind::HardLock => failures + in_flight >= self.max_failures,
                KeyKind::Backoff => {
                    if failures >= self.max_failures {
                        // Once in exponential backoff, admit at most one probe per
                        // cooldown window so a concurrent spray cannot bypass it.
                        in_flight >= 1
                    } else {
                        failures + in_flight >= self.max_failures
                    }
                }
            }
        });
        if saturated {
            return Err(1);
        }
        for hk in hashed {
            *self.in_flight.entry(hk).or_insert(0) += 1;
        }
        Ok(())
    }

    /// Release a slot taken by [`Throttle::begin`] and record the outcome.
    /// A store error is already logged; on a failure it leaves the next
    /// `begin` to fail closed.
    /// Release a slot taken by [`Throttle::begin`] and record the outcome.
    /// Returns `Some(lockout_secs)` when this failure triggered a new lockout
    /// or backoff cooldown on at least one key.
    pub fn finish(
        &mut self,
        db: &StateDb,
        keys: &[String],
        now: u64,
        succeeded: bool,
    ) -> Option<u64> {
        for hk in self.storage_keys(keys) {
            if let Some(n) = self.in_flight.get_mut(&hk) {
                *n -= 1;
                if *n == 0 {
                    self.in_flight.remove(&hk);
                }
            }
        }
        if succeeded {
            let _ = self.reset(db, keys, now);
            None
        } else {
            self.record_failure(db, keys, now).ok().flatten()
        }
    }

    /// `Ok(())` when allowed, else `Err(retry_after_secs)`. An unreadable
    /// store counts as throttled.
    pub fn check(&self, db: &StateDb, keys: &[String], now: u64) -> Result<(), u64> {
        self.store_ok(now)?;
        let hashed = self.storage_keys(keys);
        let rows = db.throttle_rows(&hashed).map_err(|_| STORE_RETRY_SECS)?;
        locked(&rows, now)
    }

    /// Count one failure against every key, in one transaction. If it cannot
    /// be saved, refuse every attempt for [`STORE_RETRY_SECS`] (fail closed).
    pub fn record_failure(
        &mut self,
        db: &StateDb,
        keys: &[String],
        now: u64,
    ) -> StoreResult<Option<u64>> {
        let saved = self.save_failure(db, keys, now);
        if saved.is_err() {
            self.store_failed(now);
        }
        saved
    }

    fn save_failure(&self, db: &StateDb, keys: &[String], now: u64) -> StoreResult<Option<u64>> {
        let hashed = self.storage_keys(keys);
        db.atomic(|db| {
            let rows = db.throttle_rows(&hashed)?;
            let mut max_lock_secs: Option<u64> = None;
            for ((key, hk), row) in keys.iter().zip(&hashed).zip(rows) {
                let mut entry = row.unwrap_or(ThrottleRow {
                    failures: 0,
                    updated_at: now,
                    locked_until: None,
                });
                // A quiet spell longer than the window forgives earlier misses.
                if now.saturating_sub(entry.updated_at) > self.window_ms {
                    entry.failures = 0;
                    entry.locked_until = None;
                }
                entry.failures = entry.failures.saturating_add(1);
                entry.updated_at = now;
                if entry.failures >= self.max_failures {
                    let delay_ms = match key_kind(key) {
                        KeyKind::HardLock => {
                            entry.locked_until = Some(now + self.lockout_ms);
                            entry.failures = 0;
                            self.lockout_ms
                        }
                        KeyKind::Backoff => {
                            let exp = (entry.failures - self.max_failures).min(20);
                            let delay = BACKOFF_BASE_MS
                                .saturating_mul(1u64 << exp)
                                .min(self.lockout_ms);
                            entry.locked_until = Some(now + delay);
                            delay
                        }
                    };
                    let secs = delay_ms.div_ceil(1000).max(1);
                    max_lock_secs = Some(max_lock_secs.map_or(secs, |cur| cur.max(secs)));
                }
                if row.is_none() {
                    // Make room by evicting unlocked rows only. If only live
                    // locks remain, the ceiling holds and this key goes
                    // uncounted; `begin` already refuses new keys while the
                    // table is full, so that is limited to attempts that were
                    // in flight when it filled.
                    db.throttle_evict_to(now, self.max_keys.saturating_sub(1))?;
                    if db.throttle_count()? >= self.max_keys {
                        tracing::warn!("login throttle full of live locks; failure not recorded");
                        continue;
                    }
                }
                db.throttle_put(hk, entry)?;
            }
            self.prune(db, now)?;
            Ok(max_lock_secs)
        })
    }

    /// Clears the tally after a successful login. Locks are not cleared.
    pub fn reset(&self, db: &StateDb, keys: &[String], now: u64) -> StoreResult<()> {
        let hashed = self.storage_keys(keys);
        db.atomic(|db| {
            hashed
                .iter()
                .try_for_each(|hk| db.throttle_clear_unlocked(hk, now))
        })
    }

    /// `Err(retry_after_secs)` while a recent store failure keeps us closed.
    fn store_ok(&self, now: u64) -> Result<(), u64> {
        match self.store_failed_until {
            Some(until) if until > now => Err((until - now).div_ceil(1000)),
            _ => Ok(()),
        }
    }

    fn store_failed(&mut self, now: u64) -> u64 {
        self.store_failed_until = Some(now + STORE_RETRY_SECS * 1000);
        STORE_RETRY_SECS
    }

    /// Drop idle, unlocked tallies and bound the table (periodic and on use).
    pub fn prune(&self, db: &StateDb, now: u64) -> StoreResult<usize> {
        db.throttle_prune(now.saturating_sub(self.window_ms), now, self.max_keys)
    }
}

/// `Err(retry_after_secs)` for the latest live lock among `rows`.
fn locked(rows: &[Option<ThrottleRow>], now: u64) -> Result<(), u64> {
    match rows
        .iter()
        .filter_map(|r| r.and_then(|r| r.locked_until))
        .filter(|until| *until > now)
        .max()
    {
        None => Ok(()),
        // Round up, like Math.ceil(ms / 1000).
        Some(until) => Err((until - now).div_ceil(1000)),
    }
}

/// Keys a login attempt is counted against. Usernames are attacker-supplied.
/// - `ip:<ip>`: hard-locked after 5 failures across any usernames (15 min).
/// - `ip_user:<ip>|<name>`: hard-locked after 5 failures for this (account, IP) (15 min).
/// - `user:<name>`: per-account exponential backoff across IPs (1s, 2s, 4s, … up to 15 min)
///   so failures from other IPs do not hard-lock an account for 15 minutes.
pub fn login_keys(ip: &str, username: &str) -> Vec<String> {
    let ip = if ip.is_empty() { "unknown" } else { ip };
    let mut keys = vec![format!("ip:{ip}")];
    let name: String = username.chars().take(64).collect::<String>().to_lowercase();
    if !name.is_empty() {
        keys.push(format!("ip_user:{ip}|{name}"));
        keys.push(format!("user:{name}"));
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;
    const MINUTE: u64 = MINUTE_MS;

    fn keys() -> Vec<String> {
        login_keys("10.0.0.1", "Alice")
    }

    fn db() -> StateDb {
        StateDb::in_memory().unwrap()
    }

    #[test]
    fn locks_after_max_failures_and_reports_retry_after() {
        let (mut t, db) = (Throttle::default(), db());
        for _ in 0..4 {
            t.record_failure(&db, &keys(), T0).unwrap();
            assert!(t.check(&db, &keys(), T0).is_ok());
        }
        t.record_failure(&db, &keys(), T0).unwrap();
        assert_eq!(t.check(&db, &keys(), T0), Err(15 * 60));
        assert_eq!(t.check(&db, &keys(), T0 + 1500), Err(15 * 60 - 1));
        assert!(t.check(&db, &keys(), T0 + 15 * MINUTE).is_ok());
    }

    #[test]
    fn distinct_ips_trigger_exponential_backoff_not_hard_lock() {
        let (mut t, db) = (Throttle::default(), db());
        // 5 distinct IPs fail against admin -> 1s backoff (not a 15-min hard lock).
        for i in 1..=5 {
            t.record_failure(&db, &login_keys(&format!("10.0.0.{i}"), "admin"), T0)
                .unwrap();
        }
        assert_eq!(
            t.check(&db, &login_keys("192.168.1.8", "ADMIN"), T0),
            Err(1)
        );
        assert!(t.check(&db, &login_keys("192.168.1.8", "ann"), T0).is_ok());

        // 6th distinct IP after 1s -> 2s backoff; 7th distinct IP after 2s -> 4s backoff.
        let t6 = T0 + 1_000;
        assert!(t.begin(&db, &login_keys("10.0.0.6", "admin"), t6).is_ok());
        t.finish(&db, &login_keys("10.0.0.6", "admin"), t6, false);
        assert_eq!(
            t.check(&db, &login_keys("192.168.1.8", "admin"), t6),
            Err(2)
        );

        let t7 = t6 + 2_000;
        assert!(t.begin(&db, &login_keys("10.0.0.7", "admin"), t7).is_ok());
        t.finish(&db, &login_keys("10.0.0.7", "admin"), t7, false);
        assert_eq!(
            t.check(&db, &login_keys("192.168.1.8", "admin"), t7),
            Err(4)
        );

        // 8th IP waits at most the 4s backoff and signs in, resetting the per-account backoff.
        let t8 = t7 + 4_000;
        let eighth = login_keys("192.168.1.8", "admin");
        assert!(t.begin(&db, &eighth, t8).is_ok());
        // Only one concurrent probe allowed while in backoff.
        assert_eq!(
            t.begin(&db, &login_keys("192.168.1.9", "admin"), t8),
            Err(1)
        );
        t.finish(&db, &eighth, t8, true);
        assert!(t
            .check(&db, &login_keys("192.168.1.9", "admin"), t8)
            .is_ok());
    }

    #[test]
    fn per_account_backoff_caps_at_lockout_and_per_ip_hard_locks_across_users() {
        let (mut t, db) = (Throttle::default(), db());
        // Per-IP hard lock across 5 distinct usernames still triggers 15-min lockout.
        for i in 0..5 {
            t.record_failure(&db, &login_keys("10.1.1.1", &format!("user{i}")), T0)
                .unwrap();
        }
        assert_eq!(
            t.check(&db, &login_keys("10.1.1.1", "fresh"), T0),
            Err(15 * 60)
        );
        // Same IP failing 5 times against alice hard-locks that IP, not a fresh IP.
        for _ in 0..5 {
            t.record_failure(&db, &login_keys("10.2.2.2", "alice"), T0)
                .unwrap();
        }
        assert_eq!(
            t.check(&db, &login_keys("10.2.2.2", "alice"), T0),
            Err(15 * 60)
        );
        // Fresh IP only sees the 1s per-account backoff, then is allowed.
        assert_eq!(t.check(&db, &login_keys("10.3.3.3", "alice"), T0), Err(1));
        assert!(t
            .check(&db, &login_keys("10.3.3.3", "alice"), T0 + 1_000)
            .is_ok());

        // Exponential backoff caps at lockout_ms (900s).
        let mut now = T0;
        for i in 1..=16 {
            t.record_failure(&db, &login_keys(&format!("10.9.0.{i}"), "bob"), now)
                .unwrap();
            now += 1_000;
        }
        assert_eq!(
            t.check(&db, &login_keys("10.9.9.9", "bob"), now - 1_000),
            Err(15 * 60)
        );
    }

    #[test]
    fn quiet_window_forgives_and_reset_keeps_locks() {
        let (mut t, db) = (Throttle::default(), db());
        for _ in 0..4 {
            t.record_failure(&db, &keys(), T0).unwrap();
        }
        let later = T0 + 16 * MINUTE;
        t.record_failure(&db, &keys(), later).unwrap();
        assert!(
            t.check(&db, &keys(), later).is_ok(),
            "old misses were forgiven"
        );

        for _ in 0..4 {
            t.record_failure(&db, &keys(), later).unwrap();
        }
        assert!(t.check(&db, &keys(), later).is_err());
        t.reset(&db, &keys(), later).unwrap();
        assert!(
            t.check(&db, &keys(), later).is_err(),
            "a success does not lift a lock"
        );
    }

    #[test]
    fn concurrent_attempts_cannot_outrun_the_limit() {
        let (mut t, db) = (Throttle::default(), db());
        // Five admitted at once (none finished yet); the sixth is refused.
        for _ in 0..5 {
            assert!(t.begin(&db, &keys(), T0).is_ok());
        }
        assert_eq!(t.begin(&db, &keys(), T0), Err(1));
        // Same username from another address is refused too.
        assert!(t.begin(&db, &login_keys("10.9.9.9", "alice"), T0).is_err());
        for _ in 0..5 {
            t.finish(&db, &keys(), T0, false);
        }
        assert_eq!(
            t.check(&db, &keys(), T0),
            Err(15 * 60),
            "all five failed: locked"
        );
        assert!(t.in_flight.is_empty());
    }

    #[test]
    fn reservations_count_with_past_failures_and_clear_on_success() {
        let (mut t, db) = (Throttle::default(), db());
        for _ in 0..3 {
            t.record_failure(&db, &keys(), T0).unwrap();
        }
        assert!(t.begin(&db, &keys(), T0).is_ok());
        assert!(t.begin(&db, &keys(), T0).is_ok());
        assert_eq!(
            t.begin(&db, &keys(), T0),
            Err(1),
            "3 failures + 2 in flight"
        );
        t.finish(&db, &keys(), T0, true);
        assert!(
            t.begin(&db, &keys(), T0).is_ok(),
            "a success clears the tally"
        );
    }

    #[test]
    fn storage_is_bounded_and_idle_rows_are_pruned() {
        let (mut t, db) = (Throttle::new(5, 15 * MINUTE, 15 * MINUTE, 10), db());
        for i in 0..50 {
            t.record_failure(&db, &[format!("user:{i}")], T0).unwrap();
        }
        assert_eq!(db.throttle_len(), 10);
        // The newest survive overflow eviction.
        assert_eq!(
            db.throttle_rows(&[t.storage_key("user:49")]).unwrap()[0]
                .unwrap()
                .failures,
            1
        );
        assert_eq!(
            db.throttle_rows(&[t.storage_key("user:0")]).unwrap()[0],
            None
        );
        // Idle past the window and not locked: gone on the next prune.
        assert_eq!(t.prune(&db, T0 + 16 * MINUTE).unwrap(), 10);
        assert_eq!(db.throttle_len(), 0);
    }

    #[test]
    fn prune_keeps_live_locks() {
        let (mut t, db) = (Throttle::default(), db());
        for _ in 0..5 {
            t.record_failure(&db, &keys(), T0).unwrap();
        }
        // Past the failure window but still inside the 15-minute lock.
        t.prune(&db, T0 + 15 * MINUTE - 1).unwrap();
        assert!(t.check(&db, &keys(), T0 + 15 * MINUTE - 1).is_err());
        // Lock over and idle longer than the window: pruned.
        t.prune(&db, T0 + 15 * MINUTE + 1).unwrap();
        assert_eq!(db.throttle_len(), 0);
    }

    #[test]
    fn overflow_never_evicts_a_live_lock() {
        let (mut t, db) = (Throttle::new(5, 15 * MINUTE, 15 * MINUTE, 10), db());
        let victim = vec!["ip_user:10.0.0.1|victim".to_string()];
        for _ in 0..5 {
            t.record_failure(&db, &victim, T0).unwrap();
        }
        let at = T0 + 1000;
        let before = t.check(&db, &victim, at);
        assert_eq!(before, Err(15 * 60 - 1));
        // Flood far past the cap with fresh keys from "rotating IPs".
        for i in 0..100 {
            t.record_failure(&db, &[format!("ip:203.0.113.{i}")], at)
                .unwrap();
        }
        assert_eq!(db.throttle_len(), 10, "the cap still holds");
        assert_eq!(
            t.check(&db, &victim, at),
            before,
            "lock and Retry-After unchanged"
        );
        let mut t2 = Throttle::new_with_secret(5, 15 * MINUTE, 15 * MINUTE, 10, t.secret);
        assert_eq!(t2.begin(&db, &victim, at), before);
    }

    #[test]
    fn table_full_of_locks_holds_the_ceiling_and_fails_closed() {
        // Every failure locks: fill all 10 slots with live locks.
        let (mut t, db) = (Throttle::new(1, 15 * MINUTE, 15 * MINUTE, 10), db());
        for i in 0..10 {
            t.record_failure(&db, &[format!("ip_user:10.0.0.{i}|u{i}")], T0 + i * 1000)
                .unwrap();
        }
        assert_eq!(db.throttle_len(), 10);
        let at = T0 + 10_000;
        // A new key is refused before the password check, with Retry-After
        // until the earliest lock (ip_user:10.0.0.0|u0) ends.
        let stranger = vec!["ip_user:10.0.0.99|new".to_string()];
        assert_eq!(t.begin(&db, &stranger, at), Err(15 * 60 - 10));
        assert!(t.in_flight.is_empty());
        // Even a failure recorded directly does not push past the ceiling or
        // evict anything.
        for i in 0..20 {
            t.record_failure(&db, &[format!("ip:198.51.100.{i}")], at)
                .unwrap();
        }
        assert_eq!(db.throttle_len(), 10, "never past the hard cap");
        for i in 0..10u64 {
            assert_eq!(
                t.check(&db, &[format!("ip_user:10.0.0.{i}|u{i}")], at),
                Err(15 * 60 - 10 + i),
                "every lock kept with its Retry-After"
            );
        }
        // Once the first lock lapses there is room again.
        let later = T0 + 15 * MINUTE + 1;
        assert!(t.begin(&db, &stranger, later).is_ok());
    }

    // Tess on #78: a lockout must survive a reopen with the never-evict and
    // ceiling paths in play (eviction on insert, live-lock counting in begin).
    #[test]
    fn lockout_survives_reopen_through_the_ceiling_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystone.db");
        let victim = login_keys("10.0.0.1", "alice");
        let secret = [0x42u8; 32];
        {
            let (mut t, db) = (
                Throttle::new_with_secret(5, 15 * MINUTE, 15 * MINUTE, 4, secret),
                StateDb::open(&path).unwrap(),
            );
            for _ in 0..5 {
                t.begin(&db, &victim, T0).unwrap();
                t.finish(&db, &victim, T0, false);
            }
            // Flood past the cap: every insert evicts unlocked rows only.
            for i in 0..20 {
                t.record_failure(&db, &[format!("ip:203.0.113.{i}")], T0)
                    .unwrap();
            }
            // Fill the rest with live locks: the table is now all locks.
            for _ in 0..5 {
                t.record_failure(&db, &["user:bob".into(), "user:carol".into()], T0)
                    .unwrap();
            }
            assert_eq!(db.throttle_live_locks(T0).unwrap().0, 4);
        }
        // A fresh process: new Throttle, reopened file, ceiling code active.
        let (mut t, db) = (
            Throttle::new_with_secret(5, 15 * MINUTE, 15 * MINUTE, 4, secret),
            StateDb::open(&path).unwrap(),
        );
        let at = T0 + 1000;
        assert_eq!(t.check(&db, &victim, at), Err(15 * 60 - 1));
        assert_eq!(t.begin(&db, &victim, at), Err(15 * 60 - 1));
        // Pruning on use and on the timer leaves every live lock in place.
        t.prune(&db, at).unwrap();
        assert_eq!(db.throttle_len(), 4);
        assert_eq!(t.check(&db, &victim, at), Err(15 * 60 - 1));
        // A key that needs a new row hits the ceiling: 429 until the first unlock.
        assert_eq!(
            t.begin(&db, &login_keys("10.0.0.9", "dave"), at),
            Err(15 * 60 - 1)
        );
        assert_eq!(db.throttle_len(), 4, "nothing inserted past the cap");
    }

    #[test]
    fn lockout_and_failures_survive_a_reopened_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystone.db");
        let ann = login_keys("10.0.0.2", "ann");
        let secret = [0x55u8; 32];
        {
            let (mut t, db) = (Throttle::with_secret(secret), StateDb::open(&path).unwrap());
            for _ in 0..5 {
                t.begin(&db, &keys(), T0).unwrap();
                t.finish(&db, &keys(), T0, false);
            }
            for _ in 0..3 {
                t.record_failure(&db, &ann, T0).unwrap();
            }
            assert_eq!(t.check(&db, &keys(), T0), Err(15 * 60));
        }
        // A fresh process: new Throttle with the same per-install secret, reopened file.
        let (mut t, db) = (Throttle::with_secret(secret), StateDb::open(&path).unwrap());
        assert_eq!(t.check(&db, &keys(), T0 + 1000), Err(15 * 60 - 1));
        assert_eq!(t.begin(&db, &keys(), T0 + 1000), Err(15 * 60 - 1));
        // Ann's three misses still count: two more admitted, then saturated.
        assert!(t.begin(&db, &ann, T0).is_ok());
        assert!(t.begin(&db, &ann, T0).is_ok());
        assert_eq!(t.begin(&db, &ann, T0), Err(1));
    }

    #[test]
    fn store_write_failure_fails_closed() {
        let (mut t, db) = (Throttle::default(), db());
        db.refuse_writes();
        assert_eq!(t.begin(&db, &keys(), T0), Err(STORE_RETRY_SECS));
        assert!(t.in_flight.is_empty(), "a refused attempt holds no slot");
        assert!(t.record_failure(&db, &keys(), T0).is_err());
        assert!(t.reset(&db, &keys(), T0).is_err());
    }

    #[test]
    fn unsaved_failure_closes_the_throttle_for_a_while() {
        let (mut t, db) = (Throttle::default(), db());
        let other = login_keys("10.7.7.7", "ann");
        assert!(t.begin(&db, &keys(), T0).is_ok());
        // Only throttle writes fail (e.g. a full disk); reads still work.
        db.refuse_table_writes("login_throttle");
        t.finish(&db, &keys(), T0, false);
        // Every key is refused, not just the one whose failure was lost.
        assert_eq!(t.begin(&db, &other, T0 + 1000), Err(STORE_RETRY_SECS - 1));
        assert_eq!(t.check(&db, &other, T0 + 1000), Err(STORE_RETRY_SECS - 1));
        // After the pause, attempts are admitted again and retry the write.
        let later = T0 + STORE_RETRY_SECS * 1000;
        assert!(t.begin(&db, &other, later).is_ok());
    }

    #[test]
    fn login_keys_truncate_and_lowercase() {
        let long = "A".repeat(100);
        let k = login_keys("", &long);
        assert_eq!(k[0], "ip:unknown");
        assert_eq!(k[1], format!("ip_user:unknown|{}", "a".repeat(64)));
        assert_eq!(k[2], format!("user:{}", "a".repeat(64)));
        assert_eq!(login_keys("1.2.3.4", "").len(), 1);
    }

    #[test]
    fn stored_keys_are_hmac_hashed_and_never_contain_plaintext_ip_or_username() {
        let (mut t, db) = (Throttle::with_secret([0x11u8; 32]), db());
        let ks = login_keys("198.51.100.42", "AliceAdmin");
        for _ in 0..5 {
            t.record_failure(&db, &ks, T0).unwrap();
        }
        let stored = db.throttle_all_keys();
        assert_eq!(stored.len(), 3);
        for key in &stored {
            assert!(key.starts_with("h1:"), "expected hashed key, got {key}");
            assert_eq!(key.len(), 3 + 64);
            assert!(!key.contains("198.51.100.42"));
            assert!(!key.to_lowercase().contains("alice"));
        }
        let t_same = Throttle::with_secret([0x11u8; 32]);
        assert_eq!(t_same.check(&db, &ks, T0), Err(15 * 60));
        assert_ne!(
            hash_key(&[0x11u8; 32], "ip:198.51.100.42"),
            hash_key(&[0x22u8; 32], "ip:198.51.100.42")
        );
    }

    #[test]
    fn plaintext_rows_migrate_in_place_without_lifting_live_locks() {
        let db = db();
        db.throttle_put(
            "ip:203.0.113.7",
            ThrottleRow {
                failures: 0,
                updated_at: T0,
                locked_until: Some(T0 + 15 * MINUTE),
            },
        )
        .unwrap();
        db.throttle_put(
            "ip_user:203.0.113.7|alice",
            ThrottleRow {
                failures: 0,
                updated_at: T0,
                locked_until: Some(T0 + 15 * MINUTE),
            },
        )
        .unwrap();
        let t = Throttle::with_secret([0x77u8; 32]);
        assert_eq!(t.migrate_plaintext(&db).unwrap(), 2);
        for key in db.throttle_all_keys() {
            assert!(key.starts_with("h1:"), "unmigrated key: {key}");
            assert!(!key.contains("203.0.113.7"));
            assert!(!key.contains("alice"));
        }
        assert_eq!(
            t.check(&db, &login_keys("203.0.113.7", "alice"), T0),
            Err(15 * 60)
        );
        assert_eq!(t.migrate_plaintext(&db).unwrap(), 0);
    }
}
