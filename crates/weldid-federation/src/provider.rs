//! Providers: what WeldID knows about one outside identity provider, and
//! the issuer rules derived from it.

use std::str::FromStr;

use url::{Host, Url};
use weldid_core::config::Secret;

use crate::error::{FederationError, Result};

/// The tenant of Microsoft personal accounts (Outlook.com, Xbox, ...). Its
/// tokens carry this `tid`.
pub const MICROSOFT_CONSUMERS_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// One outside identity provider WeldID signs people in with.
#[derive(Clone, Debug)]
pub struct ProviderConfig {
    /// Stable id of the provider in this install (`google`, `microsoft`,
    /// `apple`, `acme-sso`): `[a-z0-9]` then up to 63 of `[a-z0-9_-]`. It
    /// names the callback route and is part of every linked identity, so it
    /// never changes once people have signed in with it.
    pub id: String,
    pub kind: ProviderKind,
    /// WeldID's client id at the provider (Apple: the Services ID).
    pub client_id: String,
    /// WeldID's client secret at the provider. Required for Google and
    /// Microsoft, refused for Apple (whose secret is signed per request from
    /// the `.p8` key), optional for a generic provider (without one, WeldID
    /// is a public client and relies on PKCE).
    pub client_secret: Option<Secret>,
    /// Scopes to ask for. Empty means the default of the kind: `openid
    /// email profile`, or for Apple `name email`. `openid` is added when
    /// missing, except for Apple, which returns an ID token without it.
    pub scopes: Vec<String>,
}

/// The kind of provider; it decides the URLs, the issuer rule, the client
/// authentication and how far `email_verified` is trusted.
#[derive(Clone, Debug)]
pub enum ProviderKind {
    Google,
    Microsoft {
        tenant: MicrosoftTenant,
    },
    Apple {
        /// The Apple Developer team id (10 characters), `iss` of the client
        /// secret.
        team_id: String,
        /// The id of the Sign in with Apple key (10 characters), `kid` of
        /// the client secret.
        key_id: String,
        /// The `.p8` key: an EC P-256 private key in PKCS#8 PEM.
        private_key_pem: Secret,
    },
    /// Any OpenID Connect provider, found through discovery from its issuer.
    GenericOidc {
        /// The issuer URL, exactly as the provider writes it in `iss`.
        issuer: String,
    },
}

/// Which Microsoft accounts a Microsoft provider accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MicrosoftTenant {
    /// Work, school and personal accounts.
    Common,
    /// Work and school accounts of any tenant.
    Organizations,
    /// Personal accounts only.
    Consumers,
    /// One tenant, by its id (a lowercase GUID).
    Tenant(String),
}

impl MicrosoftTenant {
    /// The path segment of the Microsoft endpoints.
    pub fn as_str(&self) -> &str {
        match self {
            MicrosoftTenant::Common => "common",
            MicrosoftTenant::Organizations => "organizations",
            MicrosoftTenant::Consumers => "consumers",
            MicrosoftTenant::Tenant(id) => id,
        }
    }
}

impl FromStr for MicrosoftTenant {
    type Err = FederationError;

    /// `common`, `organizations`, `consumers` or a tenant id (a GUID, any
    /// case). A domain name is refused: the issuer check needs the id.
    fn from_str(value: &str) -> Result<MicrosoftTenant> {
        match value {
            "common" => Ok(MicrosoftTenant::Common),
            "organizations" => Ok(MicrosoftTenant::Organizations),
            "consumers" => Ok(MicrosoftTenant::Consumers),
            _ => {
                let id = value.to_ascii_lowercase();
                if is_guid(&id) {
                    Ok(MicrosoftTenant::Tenant(id))
                } else {
                    Err(FederationError::InvalidConfig(
                        "Microsoft tenant must be common, organizations, consumers or a tenant id",
                    ))
                }
            }
        }
    }
}

/// The origins of the built-in providers. Production uses [`Default`];
/// tests point them at a mock with `Federation::with_origins`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WellKnownOrigins {
    /// Google's issuer, `https://accounts.google.com`.
    pub google: String,
    /// The Microsoft identity platform, `https://login.microsoftonline.com`.
    pub microsoft: String,
    /// Apple's issuer, `https://appleid.apple.com` (also the `aud` of the
    /// client secret).
    pub apple: String,
}

impl Default for WellKnownOrigins {
    fn default() -> WellKnownOrigins {
        WellKnownOrigins {
            google: "https://accounts.google.com".to_owned(),
            microsoft: "https://login.microsoftonline.com".to_owned(),
            apple: "https://appleid.apple.com".to_owned(),
        }
    }
}

/// Where a provider's discovery document is, what its `issuer` must say,
/// and which `iss` values its ID tokens may carry.
#[derive(Debug, Clone)]
pub(crate) struct Authority {
    pub(crate) discovery_url: Url,
    pub(crate) discovery_issuer: String,
    pub(crate) issuer: IssuerRule,
}

#[derive(Debug, Clone)]
pub(crate) enum IssuerRule {
    /// `iss` equals one of these strings; the first is the canonical form
    /// that a [`crate::FederatedIdentity`] carries.
    Exact(Vec<String>),
    /// Microsoft: `iss` equals `{origin}/{tid}/v2.0`, where `tid` is the
    /// token's tenant claim and must be accepted by `tenants`.
    Microsoft { origin: String, tenants: TenantRule },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TenantRule {
    Any,
    AnyButConsumers,
    Exactly(String),
}

impl TenantRule {
    pub(crate) fn accepts(&self, tid: &str) -> bool {
        match self {
            TenantRule::Any => true,
            TenantRule::AnyButConsumers => tid != MICROSOFT_CONSUMERS_TENANT,
            TenantRule::Exactly(expected) => tid == expected,
        }
    }
}

const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

impl ProviderConfig {
    /// Checks the configuration. The server calls it when it loads the
    /// configuration; [`crate::Federation`] calls it again on every use.
    pub fn validate(&self) -> Result<()> {
        let id_ok = self.id.len() <= 64
            && self
                .id
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !id_ok {
            return Err(FederationError::InvalidConfig(
                "provider id must be [a-z0-9] then up to 63 of [a-z0-9_-]",
            ));
        }
        if self.client_id.is_empty()
            || self.client_id.len() > 512
            || !self.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(FederationError::InvalidConfig(
                "client_id must be 1 to 512 visible ASCII characters",
            ));
        }
        if self.scopes.len() > 20 || !self.scopes.iter().all(|s| is_scope_token(s)) {
            return Err(FederationError::InvalidConfig(
                "scopes must be at most 20 RFC 6749 scope tokens",
            ));
        }
        if let Some(secret) = &self.client_secret
            && (secret.expose().is_empty() || secret.expose().len() > 1024)
        {
            return Err(FederationError::InvalidConfig(
                "client_secret must be 1 to 1024 bytes",
            ));
        }
        match &self.kind {
            ProviderKind::Google => self.require_secret(),
            ProviderKind::Microsoft { tenant } => {
                if let MicrosoftTenant::Tenant(id) = tenant
                    && !is_guid(id)
                {
                    return Err(FederationError::InvalidConfig(
                        "Microsoft tenant id must be a lowercase GUID",
                    ));
                }
                self.require_secret()
            }
            ProviderKind::Apple {
                team_id,
                key_id,
                private_key_pem,
            } => {
                if self.client_secret.is_some() {
                    return Err(FederationError::InvalidConfig(
                        "Apple takes no client_secret: it is signed from the .p8 key",
                    ));
                }
                if !is_apple_id(team_id) || !is_apple_id(key_id) {
                    return Err(FederationError::InvalidConfig(
                        "Apple team_id and key_id are 10 characters of [A-Z0-9]",
                    ));
                }
                crate::apple::check_private_key(private_key_pem)
            }
            ProviderKind::GenericOidc { issuer } => check_issuer(issuer),
        }
    }

    fn require_secret(&self) -> Result<()> {
        if self.client_secret.is_some() {
            Ok(())
        } else {
            Err(FederationError::InvalidConfig(
                "this provider needs a client_secret",
            ))
        }
    }

    /// The scopes sent in the authorization request.
    pub(crate) fn effective_scopes(&self) -> Vec<String> {
        let apple = matches!(self.kind, ProviderKind::Apple { .. });
        let mut scopes = if self.scopes.is_empty() {
            let defaults: &[&str] = if apple {
                &["name", "email"]
            } else {
                &["openid", "email", "profile"]
            };
            defaults.iter().map(|s| (*s).to_owned()).collect()
        } else {
            self.scopes.clone()
        };
        if !apple && !scopes.iter().any(|s| s == "openid") {
            scopes.insert(0, "openid".to_owned());
        }
        scopes
    }

    /// The discovery URL and issuer rules of this provider.
    pub(crate) fn authority(&self, origins: &WellKnownOrigins) -> Result<Authority> {
        match &self.kind {
            ProviderKind::Google => {
                let issuer = origins.google.clone();
                // Google documents `iss` as `https://accounts.google.com` or
                // `accounts.google.com`: both fixed strings, never a pattern.
                let bare = Url::parse(&issuer)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_owned))
                    .ok_or(FederationError::InvalidConfig("invalid Google origin"))?;
                Ok(Authority {
                    discovery_url: discovery_url(&issuer)?,
                    discovery_issuer: issuer.clone(),
                    issuer: IssuerRule::Exact(vec![issuer, bare]),
                })
            }
            ProviderKind::Apple { .. } => exact_authority(&origins.apple),
            ProviderKind::GenericOidc { issuer } => exact_authority(issuer),
            ProviderKind::Microsoft { tenant } => {
                let origin = origins.microsoft.trim_end_matches('/').to_owned();
                let base = format!("{origin}/{}/v2.0", tenant.as_str());
                let (discovery_issuer, tenants) = match tenant {
                    // Multi-tenant documents publish a template, filled in
                    // per token from its `tid`.
                    MicrosoftTenant::Common => {
                        (format!("{origin}/{{tenantid}}/v2.0"), TenantRule::Any)
                    }
                    MicrosoftTenant::Organizations => (
                        format!("{origin}/{{tenantid}}/v2.0"),
                        TenantRule::AnyButConsumers,
                    ),
                    MicrosoftTenant::Consumers => (
                        format!("{origin}/{MICROSOFT_CONSUMERS_TENANT}/v2.0"),
                        TenantRule::Exactly(MICROSOFT_CONSUMERS_TENANT.to_owned()),
                    ),
                    MicrosoftTenant::Tenant(id) => (
                        format!("{origin}/{id}/v2.0"),
                        TenantRule::Exactly(id.clone()),
                    ),
                };
                Ok(Authority {
                    discovery_url: discovery_url(&base)?,
                    discovery_issuer,
                    issuer: IssuerRule::Microsoft { origin, tenants },
                })
            }
        }
    }
}

fn exact_authority(issuer: &str) -> Result<Authority> {
    Ok(Authority {
        discovery_url: discovery_url(issuer)?,
        discovery_issuer: issuer.to_owned(),
        issuer: IssuerRule::Exact(vec![issuer.to_owned()]),
    })
}

/// OpenID Connect Discovery 1.0 section 4: a terminating `/` of the issuer
/// is removed before the well-known path is appended.
fn discovery_url(issuer: &str) -> Result<Url> {
    Url::parse(&format!("{}{DISCOVERY_PATH}", issuer.trim_end_matches('/')))
        .map_err(|_| FederationError::InvalidConfig("issuer is not a valid URL"))
}

/// A generic issuer: an absolute https URL (http only on a loopback host,
/// for local development and tests) without credentials, query or fragment.
/// The outbound client still refuses internal addresses when it is used.
fn check_issuer(issuer: &str) -> Result<()> {
    let url = Url::parse(issuer)
        .map_err(|_| FederationError::InvalidConfig("issuer must be an absolute URL"))?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host().is_some_and(|host| is_loopback_host(&host)),
        _ => false,
    };
    if !scheme_ok {
        return Err(FederationError::InvalidConfig("issuer must use https"));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(FederationError::InvalidConfig(
            "issuer must not have credentials, a query or a fragment",
        ));
    }
    Ok(())
}

pub(crate) fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// A lowercase GUID: 8-4-4-4-12 hex digits.
pub(crate) fn is_guid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

fn is_apple_id(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// RFC 6749 section 3.3: `1*( %x21 / %x23-5B / %x5D-7E )`, capped at 128.
fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 128
        && scope
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn google() -> ProviderConfig {
        ProviderConfig {
            id: "google".to_owned(),
            kind: ProviderKind::Google,
            client_id: "123.apps.googleusercontent.com".to_owned(),
            client_secret: Some(Secret::new("secret".to_owned())),
            scopes: Vec::new(),
        }
    }

    #[test]
    fn microsoft_tenant_parses_names_and_guids_only() {
        assert_eq!("common".parse(), Ok(MicrosoftTenant::Common));
        assert_eq!("organizations".parse(), Ok(MicrosoftTenant::Organizations));
        assert_eq!("consumers".parse(), Ok(MicrosoftTenant::Consumers));
        assert_eq!(
            "72F988BF-86F1-41AF-91AB-2D7CD011DB47".parse(),
            Ok(MicrosoftTenant::Tenant(
                "72f988bf-86f1-41af-91ab-2d7cd011db47".to_owned()
            ))
        );
        for bad in [
            "contoso.onmicrosoft.com",
            "../common",
            "72f988bf-86f1-41af-91ab-2d7cd011db4",
            "72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
            "",
        ] {
            assert!(bad.parse::<MicrosoftTenant>().is_err(), "{bad}");
        }
    }

    #[test]
    fn validate_checks_ids_secrets_and_scopes() {
        assert_eq!(google().validate(), Ok(()));
        let mut p = google();
        p.id = "Google".to_owned();
        assert!(p.validate().is_err());
        let mut p = google();
        p.client_secret = None;
        assert!(p.validate().is_err());
        let mut p = google();
        p.scopes = vec!["openid".to_owned(), "bad scope".to_owned()];
        assert!(p.validate().is_err());
        let mut p = google();
        p.client_id = "id\nwith newline".to_owned();
        assert!(p.validate().is_err());
        let mut p = google();
        p.kind = ProviderKind::Microsoft {
            tenant: MicrosoftTenant::Tenant("not-a-guid".to_owned()),
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn generic_issuer_must_be_https() {
        let mut p = google();
        for (issuer, ok) in [
            ("https://idp.example.com", true),
            ("https://idp.example.com/realms/acme", true),
            ("http://127.0.0.1:8080/realms/acme", true),
            ("http://idp.example.com", false),
            ("https://idp.example.com/?x=1", false),
            ("https://user@idp.example.com", false),
            ("idp.example.com", false),
        ] {
            p.kind = ProviderKind::GenericOidc {
                issuer: issuer.to_owned(),
            };
            assert_eq!(p.validate().is_ok(), ok, "{issuer}");
        }
    }

    #[test]
    fn scopes_default_per_kind_and_always_include_openid() {
        assert_eq!(google().effective_scopes(), ["openid", "email", "profile"]);
        let mut p = google();
        p.scopes = vec!["email".to_owned()];
        assert_eq!(p.effective_scopes(), ["openid", "email"]);
    }

    #[test]
    fn microsoft_authorities() {
        let origins = WellKnownOrigins::default();
        let mut p = google();
        p.kind = ProviderKind::Microsoft {
            tenant: MicrosoftTenant::Common,
        };
        let a = p.authority(&origins).unwrap();
        assert_eq!(
            a.discovery_url.as_str(),
            "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"
        );
        assert_eq!(
            a.discovery_issuer,
            "https://login.microsoftonline.com/{tenantid}/v2.0"
        );
        p.kind = ProviderKind::Microsoft {
            tenant: MicrosoftTenant::Consumers,
        };
        let a = p.authority(&origins).unwrap();
        assert_eq!(
            a.discovery_issuer,
            format!("https://login.microsoftonline.com/{MICROSOFT_CONSUMERS_TENANT}/v2.0")
        );
    }

    #[test]
    fn google_accepts_its_two_documented_issuer_spellings() {
        let a = google().authority(&WellKnownOrigins::default()).unwrap();
        let IssuerRule::Exact(issuers) = a.issuer else {
            panic!("Google has an exact issuer rule");
        };
        assert_eq!(
            issuers,
            ["https://accounts.google.com", "accounts.google.com"]
        );
    }

    #[test]
    fn tenant_rules() {
        assert!(TenantRule::Any.accepts(MICROSOFT_CONSUMERS_TENANT));
        assert!(!TenantRule::AnyButConsumers.accepts(MICROSOFT_CONSUMERS_TENANT));
        assert!(TenantRule::AnyButConsumers.accepts("72f988bf-86f1-41af-91ab-2d7cd011db47"));
        assert!(!TenantRule::Exactly("a".to_owned()).accepts("b"));
    }
}
