//! The one outbound HTTP client (rule 11, server-side request forgery).
//!
//! WeldID makes outbound requests only to identity providers (discovery,
//! JWKS and token calls) and, when an install turns them on, for client ID
//! metadata documents (an MCP client's `https://` client id, fetched with
//! [`SafeHttpClient::get_document`] and a smaller size limit) and the key
//! set of a document that declares `private_key_jwt` (its `jwks_uri`, on
//! the document's own origin; the same method), and to the address API the
//! operator configured (`[new_addresses]`,
//! [`SafeHttpClient::post_json`]). Every one goes through
//! [`SafeHttpClient`], which:
//!
//! - allows `https` only, and refuses URLs with credentials;
//! - refuses a host that is an internal IP literal, and resolves every name
//!   itself, refusing the name when **any** address it resolves to is
//!   internal. The check runs on the resolved addresses, which are the ones
//!   the connection then uses, so DNS rebinding between check and connect is
//!   not possible;
//! - follows no redirects (a 3xx is returned as a status and treated as a
//!   failure by every caller), uses no proxy (a proxy would resolve names
//!   where WeldID can't check them) and never retries;
//! - limits connecting to 5 seconds, the whole request to 10 seconds and
//!   the response body to 1 MiB, and asks for no compression;
//! - sends a fixed `User-Agent`.
//!
//! "Internal" is everything [`is_forbidden_address`] lists. The Helm
//! chart's `NetworkPolicy` limits egress as a second layer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use url::{Host, Url};

use crate::error::{FederationError, Result};

/// Time allowed to open a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Time allowed for a whole request, body included.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest response body read; a larger one fails the request.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// The `User-Agent` of every outbound request.
pub const USER_AGENT: &str = concat!("WeldID/", env!("CARGO_PKG_VERSION"), " (federation)");

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What a client may reach. Production: https and public addresses only.
#[derive(Clone, Copy, Debug)]
struct Policy {
    allow_http: bool,
    allow_loopback: bool,
}

impl Policy {
    const STRICT: Policy = Policy {
        allow_http: false,
        allow_loopback: false,
    };

    fn allows(self, ip: IpAddr) -> bool {
        !is_forbidden_address(ip) || (self.allow_loopback && is_loopback(ip))
    }
}

/// The outbound HTTP client for identity providers. Cloning is cheap and
/// shares the connection pool.
#[derive(Clone)]
pub struct SafeHttpClient {
    client: reqwest::Client,
    policy: Policy,
}

impl std::fmt::Debug for SafeHttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeHttpClient")
            .field("allow_http", &self.policy.allow_http)
            .field("allow_loopback", &self.policy.allow_loopback)
            .finish_non_exhaustive()
    }
}

/// A response: its status and its body (at most [`MAX_RESPONSE_BYTES`]).
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// A fetched document ([`SafeHttpClient::get_document`]): status, the
/// headers a cache and a type check need, and the body.
#[derive(Debug, Clone)]
pub struct DocumentResponse {
    pub status: u16,
    /// `Content-Type`, when it was one readable value.
    pub content_type: Option<String>,
    /// `Cache-Control`, when it was one readable value.
    pub cache_control: Option<String>,
    pub body: Vec<u8>,
}

impl SafeHttpClient {
    /// The production client: https only, public addresses only.
    pub fn new() -> Result<SafeHttpClient> {
        SafeHttpClient::build(Policy::STRICT, Lookup::System)
    }

    /// A client for tests against a mock identity provider on this machine:
    /// it also allows `http` and loopback addresses (127.0.0.0/8, `::1`).
    /// Every other internal range stays refused. Only built with the
    /// `testing` feature or in this crate's own tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn insecure_for_tests() -> Result<SafeHttpClient> {
        SafeHttpClient::build(
            Policy {
                allow_http: true,
                allow_loopback: true,
            },
            Lookup::System,
        )
    }

    fn build(policy: Policy, lookup: Lookup) -> Result<SafeHttpClient> {
        let client = reqwest::Client::builder()
            .dns_resolver(GuardedResolver { policy, lookup })
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .https_only(!policy.allow_http)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| FederationError::HttpClient)?;
        Ok(SafeHttpClient { client, policy })
    }

    /// Checks a URL before any request: scheme, credentials, and a host that
    /// is an IP literal. Names are checked after DNS, when connecting.
    pub fn check_url(&self, url: &Url) -> Result<()> {
        match url.scheme() {
            "https" => {}
            "http" if self.policy.allow_http => {}
            _ => return Err(FederationError::UrlRefused("only https is allowed")),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(FederationError::UrlRefused("URL carries credentials"));
        }
        let ip = match url.host() {
            None => return Err(FederationError::UrlRefused("URL has no host")),
            Some(Host::Domain(_)) => return Ok(()),
            Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        };
        if self.policy.allows(ip) {
            Ok(())
        } else {
            Err(FederationError::AddressRefused)
        }
    }

    /// `GET url`, asking for JSON.
    pub async fn get(&self, url: &Url) -> Result<HttpResponse> {
        self.check_url(url)?;
        let request = self
            .client
            .get(url.clone())
            .header(ACCEPT, "application/json");
        let (status, _, body) = read(request, MAX_RESPONSE_BYTES).await?;
        Ok(HttpResponse { status, body })
    }

    /// `GET url`, asking for JSON, reading at most `max_bytes` (and never
    /// more than [`MAX_RESPONSE_BYTES`]): a client ID metadata document,
    /// whose URL the client chose, or the key set its `jwks_uri` names.
    /// Every other rule of this client applies.
    pub async fn get_document(&self, url: &Url, max_bytes: usize) -> Result<DocumentResponse> {
        self.check_url(url)?;
        let request = self
            .client
            .get(url.clone())
            .header(ACCEPT, "application/json");
        let (status, headers, body) = read(request, max_bytes.min(MAX_RESPONSE_BYTES)).await?;
        let single = |name: reqwest::header::HeaderName| {
            let mut values = headers.get_all(name).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value.to_str().ok().map(str::to_owned),
                _ => None,
            }
        };
        Ok(DocumentResponse {
            status,
            content_type: single(CONTENT_TYPE),
            cache_control: single(reqwest::header::CACHE_CONTROL),
            body,
        })
    }

    /// `GET url`, asking for SAML metadata (XML), reading at most
    /// `max_bytes` (and never more than [`MAX_RESPONSE_BYTES`]): an
    /// identity provider's metadata, whose URL a workspace admin gave.
    /// Every other rule of this client applies.
    pub async fn get_saml_metadata(&self, url: &Url, max_bytes: usize) -> Result<HttpResponse> {
        self.check_url(url)?;
        let request = self.client.get(url.clone()).header(
            ACCEPT,
            "application/samlmetadata+xml, application/xml;q=0.9, text/xml;q=0.8",
        );
        let (status, _, body) = read(request, max_bytes.min(MAX_RESPONSE_BYTES)).await?;
        Ok(HttpResponse { status, body })
    }

    /// `POST url` with a JSON body and a bearer token, reading at most
    /// `max_bytes` (and never more than [`MAX_RESPONSE_BYTES`]).
    pub async fn post_json(
        &self,
        url: &Url,
        body: Vec<u8>,
        bearer: &str,
        max_bytes: usize,
    ) -> Result<HttpResponse> {
        self.check_url(url)?;
        let header = zeroize::Zeroizing::new(format!("Bearer {bearer}"));
        let mut authorization = HeaderValue::from_str(&header)
            .map_err(|_| FederationError::InvalidConfig("the token can't be sent in a header"))?;
        authorization.set_sensitive(true);
        let request = self
            .client
            .post(url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, authorization)
            .body(body);
        let (status, _, body) = read(request, max_bytes.min(MAX_RESPONSE_BYTES)).await?;
        Ok(HttpResponse { status, body })
    }

    /// `POST url` with a form body. `basic_auth` is a client id and secret
    /// for `client_secret_basic`: both are form-encoded before the base64
    /// step, as RFC 6749 section 2.3.1 requires.
    pub async fn post_form(
        &self,
        url: &Url,
        form: &[(&str, &str)],
        basic_auth: Option<(&str, &str)>,
    ) -> Result<HttpResponse> {
        self.check_url(url)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut request = self
            .client
            .post(url.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(body);
        if let Some((id, secret)) = basic_auth {
            let id: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
            let secret = zeroize::Zeroizing::new(
                url::form_urlencoded::byte_serialize(secret.as_bytes()).collect::<String>(),
            );
            let credentials = zeroize::Zeroizing::new(format!("{id}:{}", secret.as_str()));
            let header = zeroize::Zeroizing::new(format!(
                "Basic {}",
                STANDARD.encode(credentials.as_bytes())
            ));
            let mut value = HeaderValue::from_str(&header).map_err(|_| {
                FederationError::InvalidConfig("client credentials can't be sent in a header")
            })?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        let (status, _, body) = read(request, MAX_RESPONSE_BYTES).await?;
        Ok(HttpResponse { status, body })
    }
}

/// Sends a request and reads its status, headers and body, at most
/// `max_bytes` of body.
async fn read(
    request: reqwest::RequestBuilder,
    max_bytes: usize,
) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
    let mut response = request.send().await.map_err(|err| map_error(&err))?;
    let status = response.status().as_u16();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(FederationError::ResponseTooLarge);
    }
    let headers = response.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| map_error(&err))? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FederationError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, headers, body))
}

/// Maps a reqwest error to a fixed variant; its text (which can name hosts
/// and addresses) is dropped.
fn map_error(err: &reqwest::Error) -> FederationError {
    if refused_by_resolver(err) {
        FederationError::AddressRefused
    } else if err.is_timeout() {
        FederationError::Timeout
    } else if err.is_connect() {
        FederationError::Connect
    } else {
        FederationError::Request
    }
}

/// True when the resolver refused the name somewhere in `err`'s chain.
fn refused_by_resolver(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(err) = current {
        if err.is::<AddressRefused>() {
            return true;
        }
        current = err.source();
    }
    false
}

/// The resolver's refusal, found again in the error chain by
/// [`refused_by_resolver`].
#[derive(Debug, thiserror::Error)]
#[error("address refused")]
struct AddressRefused;

/// Where names are looked up.
#[derive(Clone)]
enum Lookup {
    /// The operating system's resolver.
    System,
    /// Fixed answers, so tests can make a name resolve anywhere.
    #[cfg(test)]
    Static(std::sync::Arc<std::collections::HashMap<String, Vec<IpAddr>>>),
}

impl Lookup {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        match self {
            Lookup::System => Ok(tokio::net::lookup_host((host, 0))
                .await?
                .map(|addr| addr.ip())
                .collect()),
            #[cfg(test)]
            Lookup::Static(answers) => answers
                .get(host)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such name")),
        }
    }
}

/// Resolves a name and refuses it when any of its addresses is internal.
/// Refusing the whole answer (rather than dropping the bad addresses) means
/// a name can't smuggle an internal address in next to a public one.
struct GuardedResolver {
    policy: Policy,
    lookup: Lookup,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy;
        let lookup = self.lookup.clone();
        Box::pin(async move {
            let ips = lookup
                .lookup(&host)
                .await
                .map_err(|err| Box::new(err) as BoxError)?;
            if ips.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no addresses",
                )) as BoxError);
            }
            if !ips.iter().all(|ip| policy.allows(*ip)) {
                return Err(Box::new(AddressRefused) as BoxError);
            }
            // Port 0: reqwest puts in the URL's port (or the scheme's).
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// True for every address WeldID never connects to:
///
/// - IPv4: `0.0.0.0/8` (unspecified, "this network"), `10.0.0.0/8`,
///   `100.64.0.0/10` (carrier-grade NAT), `127.0.0.0/8` (loopback),
///   `169.254.0.0/16` (link-local, cloud metadata at `169.254.169.254`),
///   `172.16.0.0/12`, `192.0.0.0/24` (IETF protocol assignments), the
///   documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and
///   `203.0.113.0/24`, `192.88.99.0/24` (6to4 relays), `192.168.0.0/16`,
///   `198.18.0.0/15` (benchmarking), `224.0.0.0/4` (multicast) and
///   `240.0.0.0/4` (reserved, with `255.255.255.255` broadcast).
/// - IPv6: everything outside `2000::/3` (global unicast), which covers
///   `::`, `::1`, the IPv4-compatible `::/96`, the IPv4-translated
///   `::ffff:0:0:0/96`, `100::/64` (discard), `fc00::/7` (unique local),
///   `fe80::/10` (link-local), `fec0::/10` (site-local) and `ff00::/8`
///   (multicast); and inside it `2001::/32` (Teredo), `2001:db8::/32` and
///   `3fff::/20` (documentation) and `2002::/16` (6to4), whose tunnels can
///   reach any IPv4 address.
/// - IPv4 inside IPv6: `::ffff:0:0/96` (IPv4-mapped) and `64:ff9b::/96`
///   (NAT64) are judged by the IPv4 address they carry, so
///   `::ffff:127.0.0.1` is loopback and a NAT64 address of a public host
///   (IPv6-only clusters) is allowed. The local-use NAT64 prefix
///   `64:ff9b:1::/48` is refused.
pub fn is_forbidden_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_forbidden_v4(ip),
        IpAddr::V6(ip) => is_forbidden_v6(ip),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_v4(ip) {
        return is_forbidden_v4(v4);
    }
    let s = ip.segments();
    // Only 2000::/3 is global unicast; everything else is internal or
    // special (loopback, unspecified, compatible, ULA, link-local, ...).
    if s[0] & 0xe000 != 0x2000 {
        return true;
    }
    // Teredo 2001::/32, documentation 2001:db8::/32, 6to4 2002::/16,
    // documentation 3fff::/20.
    let teredo = s[0] == 0x2001 && s[1] == 0;
    let documentation = (s[0] == 0x2001 && s[1] == 0x0db8) || (s[0] == 0x3fff && s[1] < 0x1000);
    let six_to_four = s[0] == 0x2002;
    teredo || documentation || six_to_four
}

/// The IPv4 address an IPv4-mapped (`::ffff:a.b.c.d`) or well-known NAT64
/// (`64:ff9b::a.b.c.d`) address carries.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let mapped = s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff;
    let nat64 = s[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    if mapped || nat64 {
        let [.., o1, o2, o3, o4] = ip.octets();
        Some(Ipv4Addr::new(o1, o2, o3, o4))
    } else {
        None
    }
}

/// Loopback, in any of its spellings (127.0.0.0/8, `::1`, `::ffff:127.x`).
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback() || embedded_v4(ip).is_some_and(|v4| v4.is_loopback()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn rule_11_refuses_every_internal_ipv4_range() {
        for (ip, range) in [
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "this network"),
            ("10.0.0.1", "private 10/8"),
            ("10.255.255.255", "private 10/8"),
            ("100.64.0.1", "CGNAT 100.64/10"),
            ("100.127.255.254", "CGNAT 100.64/10"),
            ("127.0.0.1", "loopback"),
            ("127.255.255.254", "loopback"),
            ("169.254.169.254", "link-local, cloud metadata"),
            ("169.254.0.1", "link-local"),
            ("172.16.0.1", "private 172.16/12"),
            ("172.31.255.255", "private 172.16/12"),
            ("192.0.0.8", "IETF protocol assignments"),
            ("192.0.2.1", "documentation"),
            ("192.88.99.1", "6to4 relay"),
            ("192.168.0.1", "private 192.168/16"),
            ("192.168.255.255", "private 192.168/16"),
            ("198.18.0.1", "benchmarking"),
            ("198.19.255.255", "benchmarking"),
            ("198.51.100.7", "documentation"),
            ("203.0.113.9", "documentation"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.250", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "broadcast"),
        ] {
            assert!(
                is_forbidden_address(v4(ip)),
                "{ip} ({range}) must be refused"
            );
        }
    }

    #[test]
    fn rule_11_refuses_every_internal_ipv6_range() {
        for (ip, range) in [
            ("::", "unspecified"),
            ("::1", "loopback"),
            ("fc00::1", "unique local"),
            ("fd12:3456:789a::1", "unique local"),
            ("fe80::1", "link-local"),
            ("febf::1", "link-local"),
            ("fec0::1", "site-local"),
            ("ff02::1", "multicast"),
            ("ff05::2", "multicast"),
            ("100::1", "discard"),
            ("2001:db8::1", "documentation"),
            ("3fff::1", "documentation"),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "Teredo"),
            ("2002:c000:0204::1", "6to4"),
            ("2002:7f00:1::1", "6to4 of loopback"),
            ("64:ff9b:1::a00:1", "local-use NAT64"),
            ("4000::1", "outside global unicast"),
        ] {
            assert!(
                is_forbidden_address(v6(ip)),
                "{ip} ({range}) must be refused"
            );
        }
    }

    #[test]
    fn rule_11_refuses_ipv4_mapped_and_compatible_forms() {
        for ip in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            // IPv4-compatible (deprecated): refused whatever they carry.
            "::127.0.0.1",
            "::10.0.0.1",
            "::169.254.169.254",
            "::8.8.8.8",
            // IPv4-translated (RFC 2765).
            "::ffff:0:7f00:1",
            "::ffff:0:808:808",
            // NAT64 of internal addresses.
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::c0a8:101",
        ] {
            assert!(is_forbidden_address(v6(ip)), "{ip} must be refused");
        }
    }

    #[test]
    fn rule_11_allows_public_addresses() {
        for ip in [
            v4("8.8.8.8"),
            v4("1.1.1.1"),
            v4("142.250.74.110"),
            v4("100.63.255.255"),
            v4("100.128.0.1"),
            v4("172.15.255.255"),
            v4("172.32.0.1"),
            v4("223.255.255.255"),
            v6("2606:4700:4700::1111"),
            v6("2a00:1450:4001:80b::200e"),
            v6("::ffff:8.8.8.8"),
            v6("64:ff9b::808:808"),
        ] {
            assert!(!is_forbidden_address(ip), "{ip} must be allowed");
        }
    }

    #[test]
    fn rule_11_test_client_allows_loopback_but_nothing_else_internal() {
        let policy = Policy {
            allow_http: true,
            allow_loopback: true,
        };
        assert!(policy.allows(v4("127.0.0.1")));
        assert!(policy.allows(v6("::1")));
        assert!(policy.allows(v6("::ffff:127.0.0.1")));
        assert!(!policy.allows(v4("10.0.0.1")));
        assert!(!policy.allows(v4("169.254.169.254")));
        assert!(!policy.allows(v6("fe80::1")));
        assert!(!Policy::STRICT.allows(v4("127.0.0.1")));
        assert!(!Policy::STRICT.allows(v6("::1")));
    }

    #[test]
    fn rule_11_refuses_internal_ip_literal_hosts() {
        let client = SafeHttpClient::new().unwrap();
        for url in [
            "https://127.0.0.1/",
            "https://127.0.0.1:8443/token",
            "https://[::1]/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:7f00:1]/",
            "https://10.1.2.3/",
            "https://[fd00::1]/",
            "https://0.0.0.0/",
            // The URL parser reads these as 127.0.0.1, so they are IP literals too.
            "https://2130706433/",
            "https://0x7f.1/",
            "https://127.1/",
        ] {
            let url = Url::parse(url).unwrap();
            assert_eq!(
                client.check_url(&url),
                Err(FederationError::AddressRefused),
                "{url}"
            );
        }
        assert_eq!(
            client.check_url(&Url::parse("https://8.8.8.8/").unwrap()),
            Ok(())
        );
        assert_eq!(
            client.check_url(&Url::parse("https://accounts.google.com/").unwrap()),
            Ok(())
        );
    }

    #[test]
    fn rule_11_refuses_plain_http_other_schemes_and_credentials() {
        let client = SafeHttpClient::new().unwrap();
        for url in [
            "http://accounts.google.com/",
            "ftp://accounts.google.com/",
            "file:///etc/passwd",
            "https://user:pass@accounts.google.com/",
            "https://user@accounts.google.com/",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(
                matches!(client.check_url(&url), Err(FederationError::UrlRefused(_))),
                "{url}"
            );
        }
    }

    fn client_resolving(answers: &[(&str, &[IpAddr])]) -> SafeHttpClient {
        let answers: HashMap<String, Vec<IpAddr>> = answers
            .iter()
            .map(|(name, ips)| ((*name).to_owned(), ips.to_vec()))
            .collect();
        SafeHttpClient::build(Policy::STRICT, Lookup::Static(Arc::new(answers))).unwrap()
    }

    #[tokio::test]
    async fn rule_11_name_resolving_to_internal_address_is_refused_after_dns() {
        for ip in [
            v4("10.0.0.1"),
            v4("127.0.0.1"),
            v4("169.254.169.254"),
            v4("100.64.1.1"),
            v6("::1"),
            v6("::ffff:127.0.0.1"),
            v6("fd00::5"),
            v6("fe80::1"),
        ] {
            let client = client_resolving(&[("idp.example", &[ip])]);
            let url = Url::parse("https://idp.example/.well-known/openid-configuration").unwrap();
            assert_eq!(client.check_url(&url), Ok(()), "names pass the URL check");
            assert_eq!(
                client.get(&url).await.unwrap_err(),
                FederationError::AddressRefused,
                "idp.example -> {ip}"
            );
        }
    }

    #[tokio::test]
    async fn rule_11_name_with_one_internal_address_among_public_ones_is_refused() {
        let client = client_resolving(&[(
            "idp.example",
            &[v4("8.8.8.8"), v4("10.0.0.1"), v6("2606:4700:4700::1111")],
        )]);
        let url = Url::parse("https://idp.example/jwks").unwrap();
        assert_eq!(
            client.get(&url).await.unwrap_err(),
            FederationError::AddressRefused
        );
    }

    #[tokio::test]
    async fn rule_11_localhost_is_refused_after_dns() {
        let client = SafeHttpClient::new().unwrap();
        let url = Url::parse("https://localhost/").unwrap();
        assert_eq!(
            client.get(&url).await.unwrap_err(),
            FederationError::AddressRefused
        );
    }

    #[test]
    fn debug_shows_the_policy_only() {
        let client = SafeHttpClient::new().unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("allow_http: false"), "{debug}");
    }
}
