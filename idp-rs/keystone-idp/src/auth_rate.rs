//! Per-client-IP rate limit for `/auth` (#105, part 2).
//!
//! A fixed window per client IP: at most `limit` `/auth` requests per
//! `window`. The client IP is the one the login throttle uses (the TCP peer,
//! or the rightmost untrusted `X-Forwarded-For` hop from an allowlisted
//! proxy).
//!
//! The counters live in this process's memory, not in the login throttle's
//! table: that table evicts unlocked tallies when it is full, so a flood of
//! fresh `/auth` IPs could push out login failure counts. The map is bounded
//! to `max_keys` IPs, the same way: idle windows are dropped first, then the
//! oldest window that has already reset. A window still counting is never
//! dropped to make room; if every slot is live, a new IP is refused, so
//! rotating IPs cannot reset anyone's count.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

/// The limiter key for a client IP. IPv4 (and IPv4-mapped IPv6) keep the
/// full address. Any other IPv6 address is keyed by its /64 prefix: one
/// host usually holds a whole /64, so keying each address separately would
/// let it rotate addresses to dodge the limit and to fill the key map.
/// A value that is not an IP address is used as it is.
fn limiter_key(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        Err(_) => ip.to_string(),
    }
}

struct Window {
    start_ms: u64,
    count: u32,
}

pub struct AuthRateLimit {
    limit: u32,
    window_ms: u64,
    max_keys: usize,
    windows: HashMap<String, Window>,
}

impl AuthRateLimit {
    pub fn new(limit: u32, window_secs: u64, max_keys: usize) -> Self {
        Self {
            limit,
            window_ms: window_secs.saturating_mul(1000),
            max_keys,
            windows: HashMap::new(),
        }
    }

    /// Count one `/auth` request from `ip`. `Ok(())` when allowed, else
    /// `Err(retry_after_secs)` (at least 1).
    pub fn check(&mut self, ip: &str, now: u64) -> Result<(), u64> {
        let window_ms = self.window_ms;
        let live = |w: &Window| now.saturating_sub(w.start_ms) < window_ms;
        let ip = if ip.is_empty() { "unknown" } else { ip };
        let key = limiter_key(ip);
        let ip = key.as_str();
        if let Some(w) = self.windows.get_mut(ip) {
            if !live(w) {
                w.start_ms = now;
                w.count = 0;
            }
            if w.count >= self.limit {
                return Err(Self::retry_after(w.start_ms, window_ms, now));
            }
            w.count += 1;
            return Ok(());
        }
        if self.windows.len() >= self.max_keys {
            self.windows.retain(|_, w| live(w));
        }
        if self.windows.len() >= self.max_keys {
            // Every tracked IP is inside its window: refuse rather than
            // forget one.
            let earliest = self
                .windows
                .values()
                .map(|w| w.start_ms.saturating_add(self.window_ms))
                .min()
                .unwrap_or(now + 1000);
            return Err(earliest.saturating_sub(now).div_ceil(1000).max(1));
        }
        self.windows.insert(
            ip.to_string(),
            Window {
                start_ms: now,
                count: 1,
            },
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.windows.len()
    }

    fn retry_after(start_ms: u64, window_ms: u64, now: u64) -> u64 {
        start_ms
            .saturating_add(window_ms)
            .saturating_sub(now)
            .div_ceil(1000)
            .max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const T0: u64 = 1_800_000_000_000;

    #[test]
    fn allows_limit_then_refuses_until_window_ends() {
        let mut r = AuthRateLimit::new(30, 60, 10_000);
        for _ in 0..30 {
            assert!(r.check("10.0.0.1", T0).is_ok());
        }
        assert_eq!(r.check("10.0.0.1", T0 + 500), Err(60));
        assert_eq!(r.check("10.0.0.1", T0 + 59_500), Err(1));
        assert!(r.check("10.0.0.1", T0 + 60_000).is_ok());
        // Another IP has its own window.
        assert!(r.check("10.0.0.2", T0).is_ok());
    }

    #[test]
    fn bounded_and_never_forgets_a_live_window() {
        let mut r = AuthRateLimit::new(1, 60, 3);
        for i in 0..3 {
            assert!(r.check(&format!("10.0.0.{i}"), T0).is_ok());
        }
        assert!(r.check("10.9.9.9", T0 + 1).is_err(), "full of live windows");
        assert_eq!(r.tracked(), 3);
        // A known IP is still refused by its own count, not reset.
        assert!(r.check("10.0.0.0", T0 + 2).is_err());
        // After the windows end, room is made.
        assert!(r.check("10.9.9.9", T0 + 60_000).is_ok());
        assert_eq!(r.tracked(), 1);
    }

    #[test]
    fn ipv6_addresses_in_one_slash_64_share_a_bucket() {
        let mut r = AuthRateLimit::new(30, 60, 10_000);
        for i in 0..30 {
            let ip = format!("2001:db8:1:2::{:x}", i + 1);
            assert!(r.check(&ip, T0).is_ok(), "{ip}");
        }
        // 31st request, from yet another address in the same /64.
        assert!(r.check("2001:db8:1:2:ffff:ffff:ffff:ffff", T0).is_err());
        assert_eq!(r.tracked(), 1);
    }

    #[test]
    fn ipv6_different_slash_64s_are_separate() {
        let mut r = AuthRateLimit::new(1, 60, 10_000);
        assert!(r.check("2001:db8:1:2::1", T0).is_ok());
        assert!(r.check("2001:db8:1:2::2", T0).is_err(), "same /64");
        assert!(r.check("2001:db8:1:3::1", T0).is_ok(), "different /64");
        assert!(r.check("2001:db8:2:2::1", T0).is_ok(), "different /64");
        assert_eq!(r.tracked(), 3);
    }

    #[test]
    fn ipv4_mapped_ipv6_is_keyed_as_ipv4() {
        let mut r = AuthRateLimit::new(1, 60, 10_000);
        assert!(r.check("192.0.2.7", T0).is_ok());
        assert!(r.check("::ffff:192.0.2.7", T0).is_err());
        assert!(r.check("::ffff:c000:207", T0).is_err());
        assert_eq!(r.tracked(), 1);
        // A different IPv4 client is separate, and mapped IPv6 is not
        // grouped into a /64 with other mapped addresses.
        assert!(r.check("::ffff:192.0.2.8", T0).is_ok());
        assert_eq!(r.tracked(), 2);
    }
}
