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

    fn ipv4_range(&self) -> Option<(u32, u32)> {
        match self.net {
            IpAddr::V4(net) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                let start = u32::from(net) & mask;
                let end = start | !mask;
                Some((start, end))
            }
            IpAddr::V6(_) => None,
        }
    }

    fn ipv6_range(&self) -> Option<(u128, u128)> {
        match self.net {
            IpAddr::V6(net) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                let start = u128::from(net) & mask;
                let end = start | !mask;
                Some((start, end))
            }
            IpAddr::V4(_) => None,
        }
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

fn covers_all_ipv4(cidrs: &[Cidr]) -> bool {
    let mut ranges: Vec<(u32, u32)> = cidrs.iter().filter_map(Cidr::ipv4_range).collect();
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_unstable();
    if ranges[0].0 != 0 {
        return false;
    }
    let mut covered_end = ranges[0].1;
    for &(start, end) in &ranges[1..] {
        if covered_end == u32::MAX {
            return true;
        }
        if start > covered_end.saturating_add(1) {
            return false;
        }
        if end > covered_end {
            covered_end = end;
        }
    }
    covered_end == u32::MAX
}

fn covers_all_ipv6(cidrs: &[Cidr]) -> bool {
    let mut ranges: Vec<(u128, u128)> = cidrs.iter().filter_map(Cidr::ipv6_range).collect();
    if ranges.is_empty() {
        return false;
    }
    ranges.sort_unstable();
    if ranges[0].0 != 0 {
        return false;
    }
    let mut covered_end = ranges[0].1;
    for &(start, end) in &ranges[1..] {
        if covered_end == u128::MAX {
            return true;
        }
        if start > covered_end.saturating_add(1) {
            return false;
        }
        if end > covered_end {
            covered_end = end;
        }
    }
    covered_end == u128::MAX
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
        let cidrs = value
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|e| !e.is_empty())
            .map(Cidr::parse)
            .collect::<Result<Vec<_>, _>>()?;
        if covers_all_ipv4(&cidrs) {
            return Err(
                "allowlist covers every IPv4 address; list only the reverse proxy".into(),
            );
        }
        if covers_all_ipv6(&cidrs) {
            return Err(
                "allowlist covers every IPv6 address; list only the reverse proxy".into(),
            );
        }
        Ok(Self(cidrs))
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

/// Scheme a trusted proxy reports in `X-Forwarded-Proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedProto {
    Http,
    Https,
}

/// One value per header entry, split on commas, trimmed, lowercased.
/// `None` if any value is not valid UTF-8.
fn header_hops(headers: &HeaderMap, name: &str) -> Option<Vec<String>> {
    let mut hops = Vec::new();
    for value in headers.get_all(name) {
        let value = value.to_str().ok()?;
        hops.extend(value.split(',').map(|h| h.trim().to_ascii_lowercase()));
    }
    Some(hops)
}

impl TrustedProxies {
    /// `X-Forwarded-Proto`, only when the TCP peer is an allowlisted proxy
    /// and every entry agrees on `http` or `https`. Anything else (untrusted
    /// peer, missing, malformed, conflicting hops) is `None` (#85).
    pub fn forwarded_proto(&self, peer: IpAddr, headers: &HeaderMap) -> Option<ForwardedProto> {
        if !self.contains(normalize(peer)) {
            return None;
        }
        let hops = header_hops(headers, "x-forwarded-proto")?;
        let mut proto = None;
        for hop in &hops {
            let this = match hop.as_str() {
                "http" => ForwardedProto::Http,
                "https" => ForwardedProto::Https,
                _ => return None,
            };
            if proto.is_some_and(|p| p != this) {
                return None;
            }
            proto = Some(this);
        }
        proto
    }

    /// `X-Forwarded-Host`, only when the TCP peer is an allowlisted proxy
    /// and every entry is the same valid `host[:port]`. Otherwise `None`.
    pub fn forwarded_host(&self, peer: IpAddr, headers: &HeaderMap) -> Option<String> {
        if !self.contains(normalize(peer)) {
            return None;
        }
        let hops = header_hops(headers, "x-forwarded-host")?;
        let first = hops.first()?;
        if !valid_host(first) || hops.iter().any(|h| h != first) {
            return None;
        }
        Some(first.clone())
    }
}

/// `host` or `host:port`: letters, digits, `-`, `.`, `_`, or a bracketed
/// IPv6 literal, with an optional numeric port. No userinfo, path or spaces.
fn valid_host(value: &str) -> bool {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after.strip_prefix(':') {
            Some(p) => ("", Some(p)),
            None if after.is_empty() => ("", None),
            None => return false,
        }
    } else {
        match value.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (value, None),
        }
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return false;
        }
    }
    // A bracketed IPv6 literal was validated above and leaves `host` empty.
    let bracketed = value.starts_with('[');
    (bracketed || !host.is_empty())
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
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

    fn hdr(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn forwarded_proto_and_host_only_from_a_trusted_peer() {
        let p = caddy();
        let proxy = ip("172.30.84.2");
        let stranger = ip("203.0.113.9");
        let h = hdr(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "idp.example.com"),
        ]);
        assert_eq!(p.forwarded_proto(proxy, &h), Some(ForwardedProto::Https));
        assert_eq!(
            p.forwarded_host(proxy, &h).as_deref(),
            Some("idp.example.com")
        );
        // Untrusted peer: ignored even with a well-formed value.
        assert_eq!(p.forwarded_proto(stranger, &h), None);
        assert_eq!(p.forwarded_host(stranger, &h), None);
        // No allowlist at all.
        let none = TrustedProxies::default();
        assert_eq!(none.forwarded_proto(proxy, &h), None);
        assert_eq!(none.forwarded_host(proxy, &h), None);
        // Mapped peer matches the IPv4 entry.
        assert_eq!(
            p.forwarded_proto(ip("::ffff:172.30.84.2"), &h),
            Some(ForwardedProto::Https)
        );
    }

    #[test]
    fn forwarded_proto_and_host_reject_conflicts_and_garbage() {
        let p = caddy();
        let proxy = ip("172.30.84.2");
        for bad in ["", "ftp", "https, http", "https,", "http s"] {
            let h = hdr(&[("x-forwarded-proto", bad)]);
            assert_eq!(p.forwarded_proto(proxy, &h), None, "{bad:?}");
        }
        let h = hdr(&[
            ("x-forwarded-proto", "HTTPS"),
            ("x-forwarded-proto", "https"),
        ]);
        assert_eq!(p.forwarded_proto(proxy, &h), Some(ForwardedProto::Https));
        for bad in [
            "",
            "idp.example.com, evil.example",
            "user@idp.example.com",
            "idp.example.com/path",
            "idp.example.com:99999",
            "[::1",
            "idp example",
        ] {
            let h = hdr(&[("x-forwarded-host", bad)]);
            assert_eq!(p.forwarded_host(proxy, &h), None, "{bad:?}");
        }
        for ok in [
            "idp.example.com",
            "idp.example.com:8443",
            "[2001:db8::1]:443",
            "[::1]",
        ] {
            let h = hdr(&[("x-forwarded-host", ok)]);
            assert_eq!(p.forwarded_host(proxy, &h).as_deref(), Some(ok), "{ok}");
        }
    }

    #[test]
    fn refuses_256_ipv4_slash8_entries_covering_all_ipv4() {
        let all_slash8: Vec<String> = (0u16..=255).map(|o| format!("{o}.0.0.0/8")).collect();
        let err = TrustedProxies::parse(&all_slash8.join(",")).unwrap_err();
        assert!(err.contains("covers every"), "{err}");
        assert!(err.contains("IPv4"), "{err}");

        // Out-of-order, overlapping, and IPv4-mapped entries together covering all IPv4.
        let mut mixed: Vec<String> = (0u16..=253).rev().map(|o| format!("{o}.0.0.0/8")).collect();
        mixed.push("10.0.0.0/16".into()); // duplicate/overlap
        mixed.push("254.0.0.0/9".into());
        mixed.push("254.128.0.0/9".into());
        mixed.push("::ffff:255.0.0.0/104".into());
        let err = TrustedProxies::parse(&mixed.join(",")).unwrap_err();
        assert!(err.contains("covers every"), "{err}");
        assert!(err.contains("IPv4"), "{err}");

        // Missing one /8 (255 of 256) is a partial allowlist and still parses.
        let partial: Vec<String> = (0u16..=254).map(|o| format!("{o}.0.0.0/8")).collect();
        assert!(TrustedProxies::parse(&partial.join(",")).is_ok());

        // Typical valid allowlist still parses.
        assert!(TrustedProxies::parse("172.30.84.2,10.0.0.0/8").is_ok());
    }

    #[test]
    fn full_space_coverage_helpers_handle_v4_and_v6_splits() {
        let c = |addr: &str, prefix: u8| Cidr {
            net: normalize(ip(addr)),
            prefix,
        };

        // Single full-space CIDRs.
        assert!(covers_all_ipv4(&[c("0.0.0.0", 0)]));
        assert!(covers_all_ipv6(&[c("::", 0)]));

        // /1 splits.
        assert!(covers_all_ipv4(&[c("0.0.0.0", 1), c("128.0.0.0", 1)]));
        assert!(covers_all_ipv6(&[c("::", 1), c("8000::", 1)]));

        // Overlapping / adjacent multi-CIDR IPv6 covering.
        assert!(covers_all_ipv6(&[
            c("8000::", 2),
            c("::", 2),
            c("c000::", 3),
            c("2000::", 3), // overlaps ::/2
            c("4000::", 2),
            c("e000::", 3),
        ]));

        // Partial IPv6 ranges (gap in middle, missing start, missing end).
        assert!(!covers_all_ipv6(&[c("::", 2), c("8000::", 1)]));
        assert!(!covers_all_ipv6(&[c("4000::", 2), c("8000::", 1)]));
        assert!(!covers_all_ipv6(&[
            c("::", 1),
            c("8000::", 2),
            c("c000::", 3),
            c("e000::", 4),
        ]));
        assert!(!covers_all_ipv6(&[c("2001:db8::", 32)]));
        assert!(!covers_all_ipv4(&[c("10.0.0.0", 8), c("172.30.84.2", 32)]));
    }
}
