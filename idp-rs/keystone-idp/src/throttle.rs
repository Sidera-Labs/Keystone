//! Failed-login throttle (parity with JS `throttle.js`).
//!
//! Keeps a small in-memory tally per key. A caller throttles on several keys at
//! once (client IP and submitted username), so neither a single address nor a
//! single account can be hammered. Counters live only in this process; a
//! multi-instance deployment needs a shared store instead.

use std::collections::HashMap;
use std::time::{Duration, Instant};

const MINUTE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct Entry {
    failures: u32,
    updated_at: Instant,
    locked_until: Option<Instant>,
    /// Insertion order, so overflow evicts the oldest key first (JS Map order).
    seq: u64,
}

pub struct Throttle {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    max_keys: usize,
    entries: HashMap<String, Entry>,
    next_seq: u64,
    /// Attempts admitted by [`Throttle::begin`] and not yet finished. Counted
    /// against the limit so a concurrent burst cannot outrun the lockout while
    /// its password checks are still running.
    in_flight: HashMap<String, u32>,
}

impl Default for Throttle {
    fn default() -> Self {
        Self::new(5, 15 * MINUTE, 15 * MINUTE, 10_000)
    }
}

impl Throttle {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration, max_keys: usize) -> Self {
        Self {
            max_failures,
            window,
            lockout,
            max_keys,
            entries: HashMap::new(),
            next_seq: 0,
            in_flight: HashMap::new(),
        }
    }

    /// Admit one attempt and reserve its slot, atomically. Refused while any
    /// key is locked, or while recent failures plus attempts already in flight
    /// reach the limit (`Err(1)`: retry shortly). Pair with [`Throttle::finish`].
    pub fn begin(&mut self, keys: &[String], at: Instant) -> Result<(), u64> {
        self.check(keys, at)?;
        let saturated = keys.iter().any(|k| {
            let failures = self
                .entries
                .get(k)
                .filter(|e| at.saturating_duration_since(e.updated_at) <= self.window)
                .map_or(0, |e| e.failures);
            failures + self.in_flight.get(k).copied().unwrap_or(0) >= self.max_failures
        });
        if saturated {
            return Err(1);
        }
        for key in keys {
            *self.in_flight.entry(key.clone()).or_insert(0) += 1;
        }
        Ok(())
    }

    /// Release a slot taken by [`Throttle::begin`] and record the outcome.
    pub fn finish(&mut self, keys: &[String], at: Instant, succeeded: bool) {
        for key in keys {
            if let Some(n) = self.in_flight.get_mut(key) {
                *n -= 1;
                if *n == 0 {
                    self.in_flight.remove(key);
                }
            }
        }
        if succeeded {
            self.reset(keys, at);
        } else {
            self.record_failure(keys, at);
        }
    }

    /// `Ok(())` when allowed, else `Err(retry_after_secs)`.
    pub fn check(&self, keys: &[String], at: Instant) -> Result<(), u64> {
        let locked_until = keys
            .iter()
            .filter_map(|k| self.entries.get(k)?.locked_until)
            .filter(|until| *until > at)
            .max();
        match locked_until {
            None => Ok(()),
            Some(until) => {
                let remaining = until - at;
                // Round up, like Math.ceil(ms / 1000).
                let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
                Err(secs)
            }
        }
    }

    pub fn record_failure(&mut self, keys: &[String], at: Instant) {
        self.prune(at);
        for key in keys {
            let mut entry = self.entries.remove(key).unwrap_or(Entry {
                failures: 0,
                updated_at: at,
                locked_until: None,
                seq: 0,
            });
            // A quiet spell longer than the window forgives earlier misses.
            if at.saturating_duration_since(entry.updated_at) > self.window {
                entry.failures = 0;
            }
            entry.failures += 1;
            entry.updated_at = at;
            if entry.failures >= self.max_failures {
                entry.locked_until = Some(at + self.lockout);
                entry.failures = 0;
            }
            entry.seq = self.next_seq;
            self.next_seq += 1;
            self.entries.insert(key.clone(), entry);
        }
    }

    /// Clears the tally after a successful login. Locks are not cleared.
    pub fn reset(&mut self, keys: &[String], at: Instant) {
        for key in keys {
            let locked = self
                .entries
                .get(key)
                .and_then(|e| e.locked_until)
                .is_some_and(|until| until > at);
            if !locked {
                self.entries.remove(key);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune(&mut self, at: Instant) {
        let window = self.window;
        self.entries.retain(|_, e| {
            let idle = at.saturating_duration_since(e.updated_at) > window;
            let locked = e.locked_until.is_some_and(|until| until > at);
            !idle || locked
        });
        // Bound memory even under a flood of distinct usernames.
        while self.entries.len() > self.max_keys {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Keys a login attempt is counted against. Usernames are attacker-supplied.
pub fn login_keys(ip: &str, username: &str) -> Vec<String> {
    let ip = if ip.is_empty() { "unknown" } else { ip };
    let mut keys = vec![format!("ip:{ip}")];
    let name: String = username.chars().take(64).collect::<String>().to_lowercase();
    if !name.is_empty() {
        keys.push(format!("user:{name}"));
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Vec<String> {
        login_keys("10.0.0.1", "Michael")
    }

    #[test]
    fn locks_after_max_failures_and_reports_retry_after() {
        let mut t = Throttle::default();
        let t0 = Instant::now();
        for _ in 0..4 {
            t.record_failure(&keys(), t0);
            assert!(t.check(&keys(), t0).is_ok());
        }
        t.record_failure(&keys(), t0);
        assert_eq!(t.check(&keys(), t0), Err(15 * 60));
        assert_eq!(
            t.check(&keys(), t0 + Duration::from_millis(1500)),
            Err(15 * 60 - 1)
        );
        assert!(t.check(&keys(), t0 + 15 * MINUTE).is_ok());
    }

    #[test]
    fn username_lock_applies_from_any_ip() {
        let mut t = Throttle::default();
        let t0 = Instant::now();
        for i in 0..5 {
            t.record_failure(&login_keys(&format!("10.0.0.{i}"), "michael"), t0);
        }
        assert!(t.check(&login_keys("192.168.1.1", "MICHAEL"), t0).is_err());
        assert!(t.check(&login_keys("192.168.1.1", "ann"), t0).is_ok());
    }

    #[test]
    fn quiet_window_forgives_and_reset_keeps_locks() {
        let mut t = Throttle::default();
        let t0 = Instant::now();
        for _ in 0..4 {
            t.record_failure(&keys(), t0);
        }
        let later = t0 + 16 * MINUTE;
        t.record_failure(&keys(), later);
        assert!(t.check(&keys(), later).is_ok(), "old misses were forgiven");

        for _ in 0..4 {
            t.record_failure(&keys(), later);
        }
        assert!(t.check(&keys(), later).is_err());
        t.reset(&keys(), later);
        assert!(
            t.check(&keys(), later).is_err(),
            "a success does not lift a lock"
        );
    }

    #[test]
    fn concurrent_attempts_cannot_outrun_the_limit() {
        let mut t = Throttle::default();
        let t0 = Instant::now();
        // Five admitted at once (none finished yet); the sixth is refused.
        for _ in 0..5 {
            assert!(t.begin(&keys(), t0).is_ok());
        }
        assert_eq!(t.begin(&keys(), t0), Err(1));
        // Same username from another address is refused too.
        assert!(t.begin(&login_keys("10.9.9.9", "michael"), t0).is_err());
        for _ in 0..5 {
            t.finish(&keys(), t0, false);
        }
        assert_eq!(
            t.check(&keys(), t0),
            Err(15 * 60),
            "all five failed: locked"
        );
        assert!(t.in_flight.is_empty());
    }

    #[test]
    fn reservations_count_with_past_failures_and_clear_on_success() {
        let mut t = Throttle::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            t.record_failure(&keys(), t0);
        }
        assert!(t.begin(&keys(), t0).is_ok());
        assert!(t.begin(&keys(), t0).is_ok());
        assert_eq!(t.begin(&keys(), t0), Err(1), "3 failures + 2 in flight");
        t.finish(&keys(), t0, true);
        assert!(t.begin(&keys(), t0).is_ok(), "a success clears the tally");
    }

    #[test]
    fn memory_is_bounded() {
        let mut t = Throttle::new(5, 15 * MINUTE, 15 * MINUTE, 10);
        let t0 = Instant::now();
        for i in 0..50 {
            t.record_failure(&[format!("user:{i}")], t0);
        }
        assert!(t.len() <= 11);
        assert!(!t.is_empty());
    }

    #[test]
    fn login_keys_truncate_and_lowercase() {
        let long = "A".repeat(100);
        let k = login_keys("", &long);
        assert_eq!(k[0], "ip:unknown");
        assert_eq!(k[1], format!("user:{}", "a".repeat(64)));
        assert_eq!(login_keys("1.2.3.4", "").len(), 1);
    }
}
