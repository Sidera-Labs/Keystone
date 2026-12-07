//! Trusted reverse proxies (#84): which TCP peers may tell the IdP the
//! client's address through `X-Forwarded-For`.
//!
//! Forwarded headers count only when the socket peer is on the allowlist
//! (`KEYSTONE_TRUSTED_PROXIES`). The client is then the rightmost
//! `X-Forwarded-For` hop that is not itself a trusted proxy: every proxy
//! appends the address it saw, so entries left of the first untrusted hop
//! were written by the client and are never believed. Anything the trusted
//! chain wrote that does not parse falls back to the TCP peer.
//!
//! First-run `/setup` never uses this; it stays on the TCP peer only.

use std::fmt;
use std::net::IpAddr;

use axum::http::HeaderMap;

/// Shortest prefix the allowlist will take. Wider than this (a /1 split, a
/// mapped `::ffff:0:0/97`) is how a `/0` guard is walked around (#90).
const MIN_IPV4_PREFIX: u8 = 8;
const MIN_IPV6_PREFIX: u8 = 32;

/// One allowlist entry: an address and prefix length (a bare IP is /32 or /128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(entry: &str) -> Result<Self, String> {
        let (addr, prefix) = match entry.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (entry, None),
        };
        let raw = addr
            .parse::<IpAddr>()
            .map_err(|_| format!("`{entry}` is not an IP address or CIDR"))?;
        let max = if raw.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => match p.parse::<u8>() {
                Ok(p) if p <= max => p,
                _ => return Err(format!("`{entry}` has an invalid prefix length")),
            },
        };
        let net = normalize(raw);
        // An IPv4-mapped IPv6 entry is stored as IPv4, prefix and all.
        let prefix = if raw.is_ipv6() && net.is_ipv4() {
            prefix
                .checked_sub(96)
                .ok_or_else(|| format!("`{entry}` has an invalid prefix length"))?
        } else {
            prefix
        };
        if prefix == 0 {
            return Err(format!(
                "`{entry}` trusts every address; list only the reverse proxy"
            ));
        }
        // After mapping, IPv4-mapped entries use the IPv4 floor. /8 and /32
        // are wide enough for a real proxy network (10.0.0.0/8 still boots)
        // and tight enough that a /1 split cannot cover the whole family.
        let (min, family) = if net.is_ipv4() {
            (MIN_IPV4_PREFIX, "IPv4")
        } else {
            (MIN_IPV6_PREFIX, "IPv6")
        };
        if prefix < min {
            return Err(format!(
                "`{entry}` is broader than /{min} ({family}); list only the reverse proxy"
            ));
        }
        Ok(Self { net, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, normalize(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX << (32 - u32::from(self.prefix));
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX << (128 - u32::from(self.prefix));
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// `::ffff:a.b.c.d` → `a.b.c.d`, so one client has one throttle key and one
/// allowlist entry matches it however the socket reports it.
pub fn normalize(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// The `KEYSTONE_TRUSTED_PROXIES` allowlist. Empty means forwarded headers
/// are ignored and the client is always the TCP peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    /// Comma- or whitespace-separated IPs and CIDRs. Any bad entry, one
    /// that trusts every address (`/0`), or one broader than /8 (IPv4,
    /// including IPv4-mapped) or /32 (IPv6), is an error: no partial list.
    pub fn parse(value: &str) -> Result<Self, String> {
        value
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|e| !e.is_empty())
            .map(Cidr::parse)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }

    /// The address to key the throttle on for a request from `peer`.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = normalize(peer);
        if !self.contains(peer) {
            return peer;
        }
        // Several X-Forwarded-For lines are one list, in order.
        let mut hops = Vec::new();
        for value in headers.get_all("x-forwarded-for") {
            let Ok(value) = value.to_str() else {
                return peer;
            };
            hops.extend(value.split(','));
        }
        for hop in hops.iter().rev() {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                // Written by (or passed through) the trusted chain and not
                // an address: believe nothing in it.
                return peer;
            };
            let ip = normalize(ip);
            if !self.contains(ip) {
                return ip;
            }
        }
        // No header, or every hop is one of our proxies.
        peer
    }
}

impl fmt::Display for TrustedProxies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let list: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        f.write_str(&list.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn caddy() -> TrustedProxies {
        TrustedProxies::parse("172.30.84.2").unwrap()
    }

    #[test]
    fn parses_ips_and_cidrs() {
        let list = TrustedProxies::parse(" 10.0.0.0/8, 172.30.84.2 fd00::/32\t::1 ").unwrap();
        assert_eq!(
            list.to_string(),
            "10.0.0.0/8,172.30.84.2/32,fd00::/32,::1/128"
        );
        assert!(list.contains(ip("10.200.1.1")));
        assert!(!list.contains(ip("11.0.0.1")));
        assert!(list.contains(ip("fd00:0:1::1")));
        assert!(!list.contains(ip("fd01::1")));
        assert!(TrustedProxies::parse("").unwrap().is_empty());
        assert!(TrustedProxies::parse(" , ").unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_or_trust_everything_entries() {
        for bad in [
            "caddy",
            "10.0.0.1/33",
            "10.0.0.1/",
            "10.0.0.1/x",
            "::1/129",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.1, nope",
            "10.0.0.1:443",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "10.0.0.0/7",
            "::/1",
            "8000::/1",
            "::/31",
            "fd00::/8",
            // Mapped /97 is IPv4 /1 after subtracting 96.
            "::ffff:0:0/97",
            "::ffff:0.0.0.0/100",
        ] {
            assert!(TrustedProxies::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_wide_prefixes_and_names_the_entry_and_limit() {
        let err = TrustedProxies::parse("0.0.0.0/1,128.0.0.0/1").unwrap_err();
        assert!(err.contains("`0.0.0.0/1`"), "{err}");
        assert!(err.contains("/8"), "{err}");
        assert!(err.contains("IPv4"), "{err}");
        let err = TrustedProxies::parse("::/1,8000::/1").unwrap_err();
        assert!(err.contains("`::/1`"), "{err}");
        assert!(err.contains("/32"), "{err}");
        assert!(err.contains("IPv6"), "{err}");
        let err = TrustedProxies::parse("::ffff:0:0/97").unwrap_err();
        assert!(err.contains("`::ffff:0:0/97`"), "{err}");
        assert!(err.contains("/8"), "{err}");
        assert!(err.contains("IPv4"), "{err}");
        // A mapped /104 is IPv4 /8 and is allowed; /8 itself still boots.
        let ok =
            TrustedProxies::parse("172.30.84.2, 10.0.0.0/8, ::ffff:10.0.0.0/104, 2001:db8::/32")
                .unwrap();
        assert!(ok.contains(ip("10.9.9.9")));
        assert!(ok.contains(ip("172.30.84.2")));
        assert!(ok.contains(ip("2001:db8::1")));
    }

    #[test]
    fn untrusted_peer_ignores_forwarded_headers() {
        let p = caddy();
        let peer = ip("203.0.113.9");
        assert_eq!(p.client_ip(peer, &xff(&["127.0.0.1"])), peer);
        assert_eq!(p.client_ip(peer, &xff(&["1.2.3.4, 172.30.84.2"])), peer);
        // No allowlist at all: always the peer.
        let none = TrustedProxies::default();
        assert_eq!(none.client_ip(peer, &xff(&["127.0.0.1"])), peer);
    }

    #[test]
    fn spoofed_leftmost_hop_is_ignored() {
        let p = caddy();
        let proxy = ip("172.30.84.2");
        // The client sent "127.0.0.1"; Caddy appended the real address.
        assert_eq!(
            p.client_ip(proxy, &xff(&["127.0.0.1, 198.51.100.7"])),
            ip("198.51.100.7")
        );
        assert_eq!(
            p.client_ip(proxy, &xff(&["1.2.3.4, 9.9.9.9, 198.51.100.7"])),
            ip("198.51.100.7")
        );
        // Garbage left of the real hop is the client's and is not parsed.
        assert_eq!(
            p.client_ip(proxy, &xff(&["not-an-ip, 198.51.100.7"])),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn multiple_trusted_hops_are_skipped() {
        let p = TrustedProxies::parse("172.30.84.2, 10.1.0.0/16").unwrap();
        let proxy = ip("172.30.84.2");
        assert_eq!(
            p.client_ip(proxy, &xff(&["6.6.6.6, 198.51.100.7, 10.1.2.3, 10.1.9.9"])),
            ip("198.51.100.7")
        );
        // Split across header lines, same answer.
        assert_eq!(
            p.client_ip(proxy, &xff(&["6.6.6.6, 198.51.100.7", "10.1.2.3"])),
            ip("198.51.100.7")
        );
        // Every hop trusted, or no header: the peer.
        assert_eq!(p.client_ip(proxy, &xff(&["10.1.2.3, 10.1.9.9"])), proxy);
        assert_eq!(p.client_ip(proxy, &HeaderMap::new()), proxy);
    }

    #[test]
    fn ipv6_and_mapped_addresses() {
        let p = TrustedProxies::parse("fd00:84::2, 172.30.84.2").unwrap();
        assert_eq!(
            p.client_ip(ip("fd00:84::2"), &xff(&["::1, 2001:db8::7"])),
            ip("2001:db8::7")
        );
        // A mapped peer matches the IPv4 entry; a mapped hop is keyed as IPv4.
        assert_eq!(
            p.client_ip(ip("::ffff:172.30.84.2"), &xff(&["::ffff:198.51.100.7"])),
            ip("198.51.100.7")
        );
        // A mapped trusted hop is skipped like the plain one.
        assert_eq!(
            p.client_ip(
                ip("172.30.84.2"),
                &xff(&["198.51.100.7, ::ffff:172.30.84.2"])
            ),
            ip("198.51.100.7")
        );
        // An untrusted mapped peer is still just the peer, normalized.
        assert_eq!(
            p.client_ip(ip("::ffff:203.0.113.9"), &xff(&["127.0.0.1"])),
            ip("203.0.113.9")
        );
        // A mapped CIDR entry is stored as IPv4.
        let m = TrustedProxies::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(m.to_string(), "10.0.0.0/8");
        assert!(m.contains(ip("10.9.9.9")));
    }

    #[test]
    fn malformed_header_falls_back_to_the_peer() {
        let p = caddy();
        let proxy = ip("172.30.84.2");
        for bad in [
            "",
            " ",
            "1.2.3.4,",
            "198.51.100.7:443",
            "[2001:db8::7]",
            "unknown",
            "1.2.3.4, , ",
            "300.1.1.1",
        ] {
            assert_eq!(p.client_ip(proxy, &xff(&[bad])), proxy, "{bad:?}");
        }
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"198.51.100.7\xff").unwrap(),
        );
        assert_eq!(p.client_ip(proxy, &h), proxy);
    }
}
