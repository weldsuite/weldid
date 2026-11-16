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
    /// The IP as text, or `"unknown"` (a rate-limit key).
    pub fn key(&self) -> String {
        self.0
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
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
}
