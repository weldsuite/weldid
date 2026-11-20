//! The client IP, for rate limits and the audit trail only (rule 1). With
//! `trusted_proxy_hops = n`, the n-th `X-Forwarded-For` entry from the
//! right is the client: each trusted proxy appends the address it received
//! the request from. With 0 the socket peer is the client. Never used for
//! URLs or authentication; `Forwarded`, `X-Forwarded-Host` and
//! `X-Forwarded-Proto` are never read.

use std::net::IpAddr;

use http::HeaderMap;

/// The client IP of a request, when it could be worked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub Option<IpAddr>);

impl ClientIp {
    /// The rate-limit key of the client: an IPv4 address as text, an IPv6
    /// address by its /64, or `"unknown"`. A /64 is one subscriber's
    /// network (RFC 6177): whoever has one has 2^64 addresses, so a key per
    /// address would let them pick a fresh one for every request and never
    /// meet a per-IP limit. An IPv4-mapped IPv6 address is its IPv4.
    pub fn key(&self) -> String {
        match self.0 {
            None => "unknown".to_owned(),
            Some(IpAddr::V4(v4)) => v4.to_string(),
            Some(IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return v4.to_string();
                }
                let [a, b, c, d, ..] = v6.segments();
                format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
            }
        }
    }
}

/// One `X-Forwarded-For` entry as an IP: bare, or with a port
/// (`1.2.3.4:5`, `[::1]:5`), which some proxies add.
fn parse_entry(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = entry.parse::<std::net::SocketAddr>() {
        return Some(addr.ip());
    }
    entry
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse().ok())
}

/// The client IP: the `hops`-th entry from the right of all
/// `X-Forwarded-For` values (in order), the leftmost when there are fewer
/// entries than hops, the peer when `hops` is 0 or the header is missing.
/// An entry that isn't an IP gives the peer.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, hops: u8) -> Option<IpAddr> {
    if hops == 0 {
        return peer;
    }
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    if entries.is_empty() {
        return peer;
    }
    let index = entries.len().saturating_sub(usize::from(hops));
    entries
        .get(index)
        .and_then(|entry| parse_entry(entry))
        .or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append("x-forwarded-for", value.parse().unwrap());
        }
        map
    }

    #[allow(clippy::unnecessary_wraps, reason = "compared with Option results")]
    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn trusts_exactly_the_configured_hops() {
        let peer = ip("10.0.0.9");
        let forged = headers(&["6.6.6.6, 203.0.113.7"]);
        // One proxy (Traefik): the rightmost entry is what it saw.
        assert_eq!(client_ip(&forged, peer, 1), ip("203.0.113.7"));
        // Two proxies: one further left.
        assert_eq!(client_ip(&forged, peer, 2), ip("6.6.6.6"));
        // Fewer entries than hops: the leftmost.
        assert_eq!(client_ip(&forged, peer, 5), ip("6.6.6.6"));
        // None trusted: the socket peer, whatever the header says.
        assert_eq!(client_ip(&forged, peer, 0), peer);
        // Several headers are one list.
        assert_eq!(
            client_ip(&headers(&["6.6.6.6", "198.51.100.1, 203.0.113.7"]), peer, 2),
            ip("198.51.100.1")
        );
    }

    #[test]
    fn odd_entries() {
        let peer = ip("10.0.0.9");
        assert_eq!(client_ip(&HeaderMap::new(), peer, 1), peer);
        assert_eq!(client_ip(&headers(&["not-an-ip"]), peer, 1), peer);
        assert_eq!(
            client_ip(&headers(&["203.0.113.7:4711"]), peer, 1),
            ip("203.0.113.7")
        );
        assert_eq!(
            client_ip(&headers(&["[2001:db8::1]:4711"]), peer, 1),
            ip("2001:db8::1")
        );
        assert_eq!(
            client_ip(&headers(&["2001:db8::1"]), peer, 1),
            ip("2001:db8::1")
        );
        assert_eq!(
            client_ip(&headers(&[" , 203.0.113.7 ,"]), None, 1),
            ip("203.0.113.7")
        );
        assert_eq!(ClientIp(None).key(), "unknown");
    }

    #[test]
    fn rate_limit_keys_take_ipv6_by_its_64() {
        let key = |text: &str| ClientIp(ip(text)).key();
        assert_eq!(key("203.0.113.7"), "203.0.113.7");
        // Every address of one /64 is one key; the next /64 is another.
        assert_eq!(key("2001:db8:1:2::1"), "2001:db8:1:2::/64");
        assert_eq!(
            key("2001:db8:1:2:ffff:ffff:ffff:ffff"),
            key("2001:db8:1:2::1")
        );
        assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"));
        // An IPv4-mapped address is the IPv4 it carries.
        assert_eq!(key("::ffff:203.0.113.7"), "203.0.113.7");
    }
}
