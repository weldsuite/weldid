//! Configuration: `weldid.toml` plus secrets from the environment. See
//! ARCHITECTURE.md ("Configuration").
//!
//! Parsing and validation happen together in [`Config::from_toml_str`]; the
//! server refuses to start on an invalid config and `weldid check-config`
//! prints why. Unknown keys are errors, so a typo (`mfa_policy` for `mfa`)
//! fails loudly instead of silently falling back to a default. Error
//! messages name fields and variables, never secret values.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use time::Duration;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::assessment::{MfaPolicy, Policy};
use crate::crypto::MasterKey;
use crate::email::NormalizedEmail;
use crate::error::{Error, Result};
use crate::issuer::Issuer;
use crate::password::PasswordPolicy;

/// The validated configuration.
#[derive(Debug)]
pub struct Config {
    /// Scheme and authority only (`https://auth.example.com`), no trailing
    /// slash: the only source of absolute URLs, and the origin POSTs must
    /// come from.
    pub public_url: String,
    pub listen: SocketAddr,
    pub ops_listen: SocketAddr,
    /// How many `X-Forwarded-For` hops to trust when working out the client
    /// IP (for rate limits and audit only). 0 trusts none.
    pub trusted_proxy_hops: u8,
    pub branding: BrandingConfig,
    pub mail: MailConfig,
    pub passkeys: PasskeysConfig,
    pub sessions: SessionsConfig,
    pub tokens: TokensConfig,
    pub issuers: IssuersConfig,
    pub clients: Vec<ClientConfig>,
    /// `[[social]]`: the social sign-in providers enabled per issuer, with
    /// their secrets (see [`crate::social`]).
    pub social: Vec<crate::social::SocialConfig>,
    /// `[registration.platform]`: clients that register themselves (RFC
    /// 7591) or name a client ID metadata document. The platform issuer's
    /// only; the staff issuer never takes them ([`Config::registration_of`]).
    pub registration: RegistrationConfig,
    /// `[security_txt]`: what `/.well-known/security.txt` (RFC 9116) says.
    pub security_txt: SecurityTxtConfig,
    /// `[new_addresses]`: people without an email address can choose one at
    /// sign-up. The platform issuer's only.
    pub new_addresses: Option<NewAddressesConfig>,
    pub secrets: Secrets,
    /// `host[:port]` of `public_url`, as it appears in a `Host` header.
    public_host: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandingConfig {
    pub product_name: String,
    /// `#rgb` or `#rrggbb`. Validated because it is written into CSS.
    pub accent: Option<String>,
    /// A file inside the image, served as the logo. Never uploaded.
    pub logo_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailConfig {
    /// `Name <address>` or a bare address.
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeysConfig {
    /// `WebAuthn` relying party id: the public host or a registrable parent
    /// of it. Passkeys are bound to it, so it must not change once users
    /// have registered any. Defaults to the public host.
    pub rp_id: String,
}

/// Browser session lifetimes, in whole days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionsConfig {
    pub idle_days: u32,
    pub absolute_days: u32,
}

impl Default for SessionsConfig {
    fn default() -> SessionsConfig {
        SessionsConfig {
            idle_days: 7,
            absolute_days: 30,
        }
    }
}

impl SessionsConfig {
    pub fn idle(&self) -> Duration {
        Duration::days(i64::from(self.idle_days))
    }

    pub fn absolute(&self) -> Duration {
        Duration::days(i64::from(self.absolute_days))
    }
}

/// Token lifetimes: access tokens in minutes, refresh tokens in days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokensConfig {
    pub access_token_minutes: u32,
    pub refresh_idle_days: u32,
    pub refresh_absolute_days: u32,
    /// How long after a refresh token was rotated the same client may
    /// present it again and get another rotation, instead of the family
    /// being revoked as reuse: two tabs that refresh at the same moment must
    /// not sign the person out. 0 turns the grace off; at most
    /// [`TokensConfig::MAX_REFRESH_REUSE_GRACE_SECONDS`].
    pub refresh_reuse_grace_seconds: u32,
    /// How long after a refresh token was rotated the same client may
    /// present it again while no token issued for it was ever used: the
    /// reply to the refresh got lost, and the old token is all the app has.
    /// It gets a new token, the unused ones are superseded. Longer than the
    /// grace, because an app first waits for its own timeout and a phone
    /// for its network. 0 turns it off; at most
    /// [`TokensConfig::MAX_REFRESH_LOST_REPLY_MINUTES`].
    pub refresh_lost_reply_minutes: u32,
}

impl Default for TokensConfig {
    fn default() -> TokensConfig {
        TokensConfig {
            access_token_minutes: 10,
            refresh_idle_days: 30,
            refresh_absolute_days: 90,
            refresh_reuse_grace_seconds: 10,
            refresh_lost_reply_minutes: 10,
        }
    }
}

impl TokensConfig {
    /// The longest reuse grace: a stolen refresh token replayed inside the
    /// window gets a fresh token instead of revoking the family, so it stays
    /// short.
    pub const MAX_REFRESH_REUSE_GRACE_SECONDS: u32 = 60;

    /// The longest retry after a lost reply: until the app refreshes again,
    /// a copy of its previous refresh token works this long.
    pub const MAX_REFRESH_LOST_REPLY_MINUTES: u32 = 60;

    pub fn access_token(&self) -> Duration {
        Duration::minutes(i64::from(self.access_token_minutes))
    }

    pub fn refresh_idle(&self) -> Duration {
        Duration::days(i64::from(self.refresh_idle_days))
    }

    pub fn refresh_absolute(&self) -> Duration {
        Duration::days(i64::from(self.refresh_absolute_days))
    }

    /// The refresh lifetimes of `client`: its own when it has them,
    /// otherwise these.
    pub fn refresh_for(&self, client: &ClientConfig) -> RefreshLifetimes {
        client.refresh_lifetimes.unwrap_or(RefreshLifetimes {
            idle_days: self.refresh_idle_days,
            absolute_days: self.refresh_absolute_days,
        })
    }

    /// The refresh reuse grace window (zero when off).
    pub fn refresh_reuse_grace(&self) -> Duration {
        Duration::seconds(i64::from(self.refresh_reuse_grace_seconds))
    }

    /// The window for a retry after a lost reply (zero when off).
    pub fn refresh_lost_reply(&self) -> Duration {
        Duration::minutes(i64::from(self.refresh_lost_reply_minutes))
    }
}

/// One issuer's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerPolicy {
    pub self_registration: bool,
    pub mfa: MfaPolicy,
    pub password_min_length: usize,
}

impl IssuerPolicy {
    /// ARCHITECTURE.md defaults: platform has open sign-up and optional
    /// MFA; staff has neither, because staff accounts reach every workspace.
    pub fn default_for(issuer: Issuer) -> IssuerPolicy {
        match issuer {
            Issuer::Platform => IssuerPolicy {
                self_registration: true,
                mfa: MfaPolicy::Optional,
                password_min_length: 10,
            },
            Issuer::Staff => IssuerPolicy {
                self_registration: false,
                mfa: MfaPolicy::Required,
                password_min_length: 12,
            },
        }
    }

    /// The policy the assessment applies. Verified email is always
    /// required: an address nobody proved control of must not be able to
    /// receive tokens that carry it.
    pub fn assessment_policy(&self) -> Policy {
        Policy {
            mfa: self.mfa,
            require_verified_email: true,
        }
    }

    pub fn password_policy(&self) -> PasswordPolicy {
        PasswordPolicy::new(self.password_min_length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuersConfig {
    pub platform: IssuerPolicy,
    pub staff: IssuerPolicy,
}

impl IssuersConfig {
    pub fn get(&self, issuer: Issuer) -> &IssuerPolicy {
        match issuer {
            Issuer::Platform => &self.platform,
            Issuer::Staff => &self.staff,
        }
    }
}

/// `[security_txt]`: the contacts and policy `/.well-known/security.txt`
/// (RFC 9116) names. Without the section, WeldID's own: its private
/// vulnerability reporting and SECURITY.md. An operator lists their own
/// security contact first, so reports about their install reach them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityTxtConfig {
    /// `Contact:` lines, in order: `mailto:` an address, or an https URL.
    pub contacts: Vec<String>,
    /// `Policy:`, an https URL.
    pub policy: String,
}

impl SecurityTxtConfig {
    /// Where WeldID's SECURITY.md asks for reports.
    pub const WELDID_REPORTING: &'static str =
        "https://github.com/weldsuite/weldid/security/advisories/new";
    /// WeldID's security policy.
    pub const WELDID_POLICY: &'static str =
        "https://github.com/weldsuite/weldid/blob/main/SECURITY.md";
    /// The most `Contact:` lines.
    pub const MAX_CONTACTS: usize = 5;
}

impl Default for SecurityTxtConfig {
    fn default() -> SecurityTxtConfig {
        SecurityTxtConfig {
            contacts: vec![Self::WELDID_REPORTING.to_owned()],
            policy: Self::WELDID_POLICY.to_owned(),
        }
    }
}

/// `[new_addresses]`: somebody without an email address chooses a new one on
/// the install's own mail domain at sign-up, and gets a recovery code in place
/// of emailed ones. The mail service behind the domain keeps the addresses and
/// the codes' hashes: WeldID asks it, with a token it signs, which names are
/// free and whether a code is right. Off without the section. See
/// ARCHITECTURE.md ("New addresses").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAddressesConfig {
    /// The mail domain (`example.com`), lower case.
    pub domain: String,
    /// The mail service's address API, without a trailing slash.
    pub url: String,
}

impl NewAddressesConfig {
    /// `aud` of the tokens WeldID signs for the address API. No client may
    /// ask for access tokens with it.
    pub const AUDIENCE: &'static str = "weldid-new-addresses";

    /// Whether `email_normalized` is on the domain.
    pub fn covers(&self, email_normalized: &str) -> bool {
        email_normalized
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain == self.domain)
    }
}

/// `[registration.platform]`: clients WeldID learns at runtime, for MCP
/// clients (Claude, Cursor, …) that discover the platform issuer through
/// the MCP server's protected-resource metadata. Off unless an install turns
/// it on. Such a client is always public (PKCE, no secret), gets only the
/// code and refresh grants, at most [`RegistrationConfig::scopes`], tokens
/// for [`RegistrationConfig::audience`], and is never first-party: every
/// person is asked for consent. See ARCHITECTURE.md ("Registered clients").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationConfig {
    /// RFC 7591 dynamic registration at `P/register` (`dcr_…` client ids).
    pub dynamic: bool,
    /// Client ID metadata documents: an `https://` client id names a JSON
    /// document WeldID fetches (through the SSRF-safe client) and checks.
    pub metadata_documents: bool,
    /// The scopes such a client may ask for.
    pub scopes: Vec<String>,
    /// `aud` of its access tokens: the API the MCP server accepts.
    pub audience: Vec<String>,
    /// A registered (`dcr_…`) client nobody used for this many days is
    /// deleted, with the grants people gave it.
    pub unused_days: u32,
    /// RFC 8707 resource indicators the platform issuer accepts (the MCP
    /// server's URL), in canonical form: an entry ending in `/` covers
    /// every resource under it, any other only itself. A token asked for one
    /// gets [`RegistrationConfig::audience`] as its `aud`. Empty: every
    /// `resource` is `invalid_target`. Read whether or not registration is
    /// on (a config client may send one too).
    pub resources: Vec<String>,
    /// The relying party's tenant selection page (ARCHITECTURE.md,
    /// "Tenant selection"): an authorization request for a resource goes
    /// there, with `challenge=` added to its query, after the consent check
    /// and before its code; the tenant chosen there goes into the access
    /// tokens of the grant (`tenant`). `None` (the default, or `""`): no
    /// such step. An absolute https URL without credentials or fragment
    /// (http only to a loopback host). Read whether or not registration is
    /// on.
    pub tenant_selection_url: Option<String>,
}

impl Default for RegistrationConfig {
    fn default() -> RegistrationConfig {
        RegistrationConfig {
            dynamic: false,
            metadata_documents: false,
            scopes: RegistrationConfig::DEFAULT_SCOPES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect(),
            audience: vec![RegistrationConfig::DEFAULT_AUDIENCE.to_owned()],
            unused_days: 30,
            resources: Vec::new(),
            tenant_selection_url: None,
        }
    }
}

impl RegistrationConfig {
    pub const DEFAULT_SCOPES: [&'static str; 4] = ["openid", "profile", "email", "offline_access"];
    /// The platform API's audience (the MCP server accepts it).
    pub const DEFAULT_AUDIENCE: &'static str = "weldsuite-api";
    /// The admin API's audience, which a registered client never gets.
    pub const ADMIN_AUDIENCE: &'static str = "weldid-admin";

    /// Registration or metadata documents are on.
    pub fn enabled(&self) -> bool {
        self.dynamic || self.metadata_documents
    }

    /// How long a registered client may go unused before it is deleted.
    pub fn unused(&self) -> Duration {
        Duration::days(i64::from(self.unused_days))
    }

    /// `resource` (as a client sent it) is one of [`RegistrationConfig::resources`]:
    /// an absolute http(s) URI without a fragment whose canonical form
    /// (lowercase scheme and host, `/` for an empty path) is an entry, or
    /// starts with an entry that ends in `/`.
    pub fn allows_resource(&self, resource: &str) -> bool {
        let Some(canonical) = canonical_resource(resource) else {
            return false;
        };
        self.resources.iter().any(|allowed| {
            canonical == *allowed
                || (allowed.ends_with('/') && canonical.starts_with(allowed.as_str()))
        })
    }
}

/// A resource indicator in canonical form, when it is one WeldID can
/// compare: an absolute `https` URI (or `http` to a loopback host, for
/// development) without credentials or a fragment, and without `.` or `..`
/// segments (which parsing would remove).
pub fn canonical_resource(resource: &str) -> Option<String> {
    if resource.len() > 2_000
        || resource
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let url = Url::parse(resource).ok()?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host().is_some_and(|host| is_loopback(&host)),
        _ => false,
    };
    let segments_ok = !resource.split(['/', '?']).skip(3).any(|segment| {
        segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case("%2e")
            || segment.eq_ignore_ascii_case("%2e%2e")
    });
    (scheme_ok
        && segments_ok
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then(|| url.as_str().to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// Can't keep a secret (SPA, mobile app): PKCE only.
    Public,
    /// Authenticates to the token endpoint.
    Confidential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    PrivateKeyJwt,
    ClientSecretBasic,
    /// The secret as `client_secret` in the form body (OIDC Core 9). Each
    /// client has one method and authenticates only with it, so a
    /// `client_secret_basic` client's secret is never accepted in a body.
    ClientSecretPost,
}

impl ClientAuthMethod {
    /// The methods with a shared secret (`WELDID_CLIENT_SECRET_<ID>`).
    pub fn uses_secret(self) -> bool {
        matches!(
            self,
            ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost
        )
    }

    /// The name in the config and in discovery.
    pub fn as_str(self) -> &'static str {
        match self {
            ClientAuthMethod::PrivateKeyJwt => "private_key_jwt",
            ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
            ClientAuthMethod::ClientSecretPost => "client_secret_post",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    AuthorizationCode,
    RefreshToken,
    ClientCredentials,
}

/// The algorithm of the ID tokens a client gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum IdTokenAlg {
    /// The default: OIDC Core 15.1 requires every provider to support it,
    /// and some relying parties accept nothing else.
    #[default]
    RS256,
    ES256,
}

impl IdTokenAlg {
    /// The JOSE `alg` value.
    pub fn as_str(self) -> &'static str {
        match self {
            IdTokenAlg::RS256 => "RS256",
            IdTokenAlg::ES256 => "ES256",
        }
    }
}

/// A JWK Set of public keys (for `private_key_jwt`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jwks {
    pub keys: Vec<serde_json::Map<String, serde_json::Value>>,
}

/// A registered client.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientConfig {
    pub issuer: Issuer,
    pub id: String,
    /// What the sign-in pages call the client ("Sign in to continue to
    /// {name}"). Without one, the pages name no client.
    pub name: Option<String>,
    pub kind: ClientKind,
    /// `None` exactly when the client is public.
    pub auth_method: Option<ClientAuthMethod>,
    /// Set exactly when `auth_method` is `private_key_jwt`.
    pub jwks: Option<Jwks>,
    /// Compared as exact strings.
    pub redirect_uris: Vec<String>,
    /// Compared as exact strings.
    pub post_logout_redirect_uris: Vec<String>,
    pub grant_types: Vec<GrantType>,
    pub scopes: Vec<String>,
    /// `aud` of the access tokens this client gets.
    pub audience: Vec<String>,
    /// Skips the consent screen.
    pub first_party: bool,
    /// PKCE (S256) on every authorization request. Always true for public
    /// clients, which have nothing else protecting their codes; a
    /// confidential client may turn it off (only the conformance suite's
    /// clients do).
    pub require_pkce: bool,
    pub id_token_alg: IdTokenAlg,
    /// A native app's own refresh token lifetimes (`refresh_idle_days`,
    /// `refresh_absolute_days`), in place of `[tokens]`'s. With them, its
    /// refresh tokens also outlive the expiry of the browser session they
    /// were issued in: a phone's browser going idle doesn't sign the app
    /// out. Revoking that session (signing out, a password reset, "sign out
    /// everywhere") still ends them. Only for public clients whose redirect
    /// URIs are all custom schemes or loopback `http` (RFC 8252).
    pub refresh_lifetimes: Option<RefreshLifetimes>,
    /// Whether the sign-in page links to sign-up in this client's sign-ins,
    /// where the issuer has self-registration. Off for an app that may not
    /// offer accounts (App Store guideline 3.1.1). It hides the link only:
    /// `prompt=create` and the sign-up page keep working.
    pub sign_up_link: bool,
}

/// Refresh token lifetimes, in whole days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshLifetimes {
    /// Unused this long, a refresh token expires; each rotation restarts it.
    pub idle_days: u32,
    /// The longest a refresh family lasts, from the sign-in that started it.
    pub absolute_days: u32,
}

impl RefreshLifetimes {
    pub fn idle(&self) -> Duration {
        Duration::days(i64::from(self.idle_days))
    }

    pub fn absolute(&self) -> Duration {
        Duration::days(i64::from(self.absolute_days))
    }
}

impl ClientConfig {
    pub fn is_public(&self) -> bool {
        self.kind == ClientKind::Public
    }

    /// Its refresh tokens end on their own expiry, not when the browser
    /// session they were issued in expires (see
    /// [`ClientConfig::refresh_lifetimes`]).
    pub fn refresh_outlives_session(&self) -> bool {
        self.refresh_lifetimes.is_some()
    }

    pub fn allows_grant(&self, grant: GrantType) -> bool {
        self.grant_types.contains(&grant)
    }

    /// Exact string match: no normalisation, no prefix or wildcard matching,
    /// which is where most redirect-URI vulnerabilities come from.
    pub fn has_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris
            .iter()
            .any(|registered| registered == uri)
    }

    /// Exact string match, as for redirect URIs.
    pub fn has_post_logout_redirect_uri(&self, uri: &str) -> bool {
        self.post_logout_redirect_uris
            .iter()
            .any(|registered| registered == uri)
    }

    pub fn allows_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|allowed| allowed == scope)
    }

    /// The environment variable holding this client's secret:
    /// `WELDID_CLIENT_SECRET_` + the id uppercased, non-alphanumerics as `_`.
    pub fn secret_env_var(&self) -> String {
        client_secret_env_var(&self.id)
    }
}

fn client_secret_env_var(client_id: &str) -> String {
    let suffix: String = client_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("WELDID_CLIENT_SECRET_{suffix}")
}

/// A secret string from the environment. Wiped from memory on drop;
/// `Debug` prints a placeholder and there is no `Display`, so it can't end
/// up in a log line by accident.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Secret {
        Secret(Zeroizing::new(value))
    }

    /// The value. Use it where it is needed (a connection, a comparison),
    /// never in a message.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Secrets from the environment.
pub struct Secrets {
    /// `WELDID_DATABASE_URL`.
    pub database_url: Secret,
    /// `WELDID_MASTER_KEY`.
    pub master_key: MasterKey,
    /// `WELDID_SMTP_URL`.
    pub smtp_url: Secret,
    /// `WELDID_VALKEY_URL`; without it rate limits are per replica.
    pub valkey_url: Option<Secret>,
    /// Raw `client_secret_basic` and `client_secret_post` secrets. The
    /// server hashes them at start and keeps only the hashes.
    by_client: HashMap<(Issuer, String), Secret>,
}

impl Secrets {
    /// The secret of a `client_secret_basic` or `client_secret_post` client.
    pub fn client_secret(&self, issuer: Issuer, client_id: &str) -> Option<&Secret> {
        self.by_client.get(&(issuer, client_id.to_owned()))
    }

    /// Every client secret, for hashing at start.
    pub fn client_secrets(&self) -> impl Iterator<Item = (Issuer, &str, &Secret)> {
        self.by_client
            .iter()
            .map(|((issuer, id), secret)| (*issuer, id.as_str(), secret))
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut client_ids: Vec<String> = self
            .by_client
            .keys()
            .map(|(issuer, id)| format!("{issuer}/{id}"))
            .collect();
        client_ids.sort();
        f.debug_struct("Secrets")
            .field("database_url", &self.database_url)
            .field("master_key", &self.master_key)
            .field("smtp_url", &self.smtp_url)
            .field("valkey_url", &self.valkey_url)
            .field("client_secrets_for", &client_ids)
            .finish()
    }
}

impl Config {
    /// Parses `weldid.toml`, applies defaults, loads secrets through `env`
    /// (the process environment in production, a map in tests) and
    /// validates everything. All problems are reported at once.
    pub fn from_toml_str(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Config> {
        let raw: RawConfig =
            toml::from_str(text).map_err(|e| Error::Config(describe_toml_error(text, &e)))?;
        let mut problems = Problems::default();

        let public = validate_public_url(&raw.public_url, &mut problems);
        let (public_host, host_only) = public.unwrap_or_default();

        if raw.listen == raw.ops_listen {
            problems.push("listen and ops_listen must differ: the ops listener has no Host check");
        }
        if raw.trusted_proxy_hops > 10 {
            problems.push("trusted_proxy_hops must be at most 10");
        }

        let branding = validate_branding(&raw.branding, &mut problems);
        validate_mail(&raw.mail, &mut problems);
        let passkeys = validate_passkeys(raw.passkeys, &host_only, &mut problems);
        validate_lifetimes(raw.sessions, raw.tokens, &mut problems);
        let issuers = resolve_issuers(raw.issuers, &mut problems);
        let clients = validate_clients(raw.clients, &mut problems);
        let registration = resolve_registration(raw.registration, &mut problems);
        let security_txt = validate_security_txt(raw.security_txt, &mut problems);
        let new_addresses = validate_new_addresses(raw.new_addresses, &mut problems);
        if clients
            .iter()
            .flat_map(|client| client.audience.iter().chain([&client.id]))
            .chain(&registration.audience)
            .any(|audience| audience == NewAddressesConfig::AUDIENCE)
        {
            problems.push(format!(
                "{:?} is for WeldID's own calls to the address API: no client's id or audience",
                NewAddressesConfig::AUDIENCE
            ));
        }
        let secrets = load_secrets(&clients, env, &mut problems);
        let (social, social_problems) = crate::social::resolve(raw.social, env);
        for problem in social_problems {
            problems.push(problem);
        }

        problems.into_result()?;
        let secrets =
            secrets.ok_or_else(|| Error::Config("secrets could not be loaded".to_owned()))?;
        Ok(Config {
            public_url: raw.public_url,
            listen: raw.listen,
            ops_listen: raw.ops_listen,
            trusted_proxy_hops: raw.trusted_proxy_hops,
            branding,
            mail: raw.mail,
            passkeys,
            sessions: raw.sessions,
            tokens: raw.tokens,
            issuers,
            clients,
            social,
            registration,
            security_txt,
            new_addresses,
            secrets,
            public_host,
        })
    }

    /// Parses with secrets from the process environment.
    pub fn from_toml_str_with_process_env(text: &str) -> Result<Config> {
        Config::from_toml_str(text, &|name| std::env::var(name).ok())
    }

    /// `host[:port]` of `public_url`, as a `Host` header carries it. Requests
    /// for any other host are refused (421).
    pub fn public_host(&self) -> &str {
        &self.public_host
    }

    /// The issuer URL (`iss`): `public_url` plus the issuer's path prefix.
    pub fn issuer_url(&self, issuer: Issuer) -> String {
        issuer.url(&self.public_url)
    }

    pub fn client(&self, issuer: Issuer, client_id: &str) -> Option<&ClientConfig> {
        self.clients
            .iter()
            .find(|client| client.issuer == issuer && client.id == client_id)
    }

    pub fn clients_of(&self, issuer: Issuer) -> impl Iterator<Item = &ClientConfig> {
        self.clients
            .iter()
            .filter(move |client| client.issuer == issuer)
    }

    /// The ids of `issuer`'s clients whose refresh tokens outlive the expiry
    /// of their session ([`ClientConfig::refresh_outlives_session`]): a
    /// session such a token still needs is kept, and listed as signed in.
    pub fn session_keeping_clients(&self, issuer: Issuer) -> Vec<&str> {
        self.clients_of(issuer)
            .filter(|client| client.refresh_outlives_session())
            .map(|client| client.id.as_str())
            .collect()
    }

    pub fn issuer_policy(&self, issuer: Issuer) -> &IssuerPolicy {
        self.issuers.get(issuer)
    }

    /// The social sign-in providers enabled for `issuer`, in config order.
    pub fn social_of(&self, issuer: Issuer) -> impl Iterator<Item = &crate::social::SocialConfig> {
        self.social
            .iter()
            .filter(move |provider| provider.issuer == issuer)
    }

    /// The registration rules of `issuer` when it takes clients it doesn't
    /// know from this file (registration or metadata documents on): the
    /// platform issuer's, when enabled. Never the staff issuer.
    pub fn registration_of(&self, issuer: Issuer) -> Option<&RegistrationConfig> {
        (issuer == Issuer::Platform && self.registration.enabled()).then_some(&self.registration)
    }
}

// ---- Raw TOML ----------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    public_url: String,
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default = "default_ops_listen")]
    ops_listen: SocketAddr,
    #[serde(default)]
    trusted_proxy_hops: u8,
    #[serde(default)]
    branding: RawBranding,
    mail: MailConfig,
    #[serde(default)]
    passkeys: RawPasskeys,
    #[serde(default)]
    sessions: SessionsConfig,
    #[serde(default)]
    tokens: TokensConfig,
    #[serde(default)]
    issuers: RawIssuers,
    #[serde(default)]
    clients: Vec<RawClient>,
    #[serde(default)]
    social: Vec<crate::social::RawSocial>,
    #[serde(default)]
    registration: RawRegistration,
    #[serde(default)]
    security_txt: RawSecurityTxt,
    new_addresses: Option<RawNewAddresses>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNewAddresses {
    domain: String,
    url: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawSecurityTxt {
    #[serde(default)]
    contacts: Vec<String>,
    policy: Option<String>,
}

/// `[registration]`: one table per issuer, of which only `platform` may
/// exist. `staff` is read as anything, so its presence gets a clear message
/// instead of an "unknown field".
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRegistration {
    platform: Option<RawRegistrationPolicy>,
    staff: Option<toml::Value>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRegistrationPolicy {
    dynamic: bool,
    metadata_documents: bool,
    scopes: Vec<String>,
    audience: Vec<String>,
    unused_days: u32,
    resources: Vec<String>,
    tenant_selection_url: String,
}

impl Default for RawRegistrationPolicy {
    fn default() -> RawRegistrationPolicy {
        let defaults = RegistrationConfig::default();
        RawRegistrationPolicy {
            dynamic: defaults.dynamic,
            metadata_documents: defaults.metadata_documents,
            scopes: defaults.scopes,
            audience: defaults.audience,
            unused_days: defaults.unused_days,
            resources: defaults.resources,
            tenant_selection_url: String::new(),
        }
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_ops_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 9090))
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawBranding {
    product_name: String,
    accent: String,
    logo_path: String,
}

impl Default for RawBranding {
    fn default() -> RawBranding {
        RawBranding {
            product_name: "WeldSuite".to_owned(),
            accent: String::new(),
            logo_path: String::new(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawPasskeys {
    rp_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawIssuers {
    platform: Option<RawIssuerPolicy>,
    staff: Option<RawIssuerPolicy>,
}

/// Each key falls back to that issuer's own default, so `[issuers.staff]`
/// with only `password_min_length` keeps staff's required MFA.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawIssuerPolicy {
    self_registration: Option<bool>,
    mfa: Option<MfaPolicy>,
    password_min_length: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    issuer: Issuer,
    id: String,
    #[serde(default)]
    name: Option<String>,
    kind: ClientKind,
    auth_method: Option<ClientAuthMethod>,
    jwks: Option<RawJwks>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    grant_types: Vec<GrantType>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    audience: Vec<String>,
    #[serde(default)]
    first_party: bool,
    #[serde(default = "default_require_pkce")]
    require_pkce: bool,
    #[serde(default = "default_sign_up_link")]
    sign_up_link: bool,
    #[serde(default)]
    id_token_alg: IdTokenAlg,
    refresh_idle_days: Option<u32>,
    refresh_absolute_days: Option<u32>,
}

fn default_sign_up_link() -> bool {
    true
}

fn default_require_pkce() -> bool {
    true
}

/// A JWK Set written as a TOML table, or as a JSON string (easier to paste).
#[derive(Deserialize)]
#[serde(untagged)]
enum RawJwks {
    Table(Jwks),
    Json(String),
}

// ---- Validation --------------------------------------------------------------

/// The parser's message and line, without the parser's quote of the
/// offending line: a secret pasted into the file by mistake should not be
/// repeated into logs.
fn describe_toml_error(text: &str, error: &toml::de::Error) -> String {
    let message = error.message().trim();
    match error.span().and_then(|span| text.get(..span.start)) {
        Some(before) => format!(
            "weldid.toml line {}: {message}",
            before.matches('\n').count() + 1
        ),
        None => format!("weldid.toml: {message}"),
    }
}

#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn push(&mut self, problem: impl Into<String>) {
        self.0.push(problem.into());
    }

    fn into_result(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Config(self.0.join("; ")))
        }
    }
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

/// Returns `(host[:port], host)` when valid.
fn validate_public_url(raw: &str, problems: &mut Problems) -> Option<(String, String)> {
    let Ok(url) = Url::parse(raw) else {
        problems.push("public_url must be an absolute URL such as https://auth.example.com");
        return None;
    };
    let Some(host) = url.host() else {
        problems.push("public_url must have a host");
        return None;
    };
    let mut ok = true;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&host) => {}
        _ => {
            problems
                .push("public_url must use https (http only for localhost, 127.0.0.1 or [::1])");
            ok = false;
        }
    }
    if raw.ends_with('/') {
        problems.push("public_url must not end with a slash");
        ok = false;
    } else if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        problems.push("public_url must not have a path, query or fragment (the staff issuer adds /staff itself)");
        ok = false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        problems.push("public_url must not contain credentials");
        ok = false;
    }
    if ok {
        // Lowercase host, punycode, no default port: issuer URLs are
        // compared as exact strings by every client, so only one spelling
        // may exist.
        let canonical = url.as_str().trim_end_matches('/');
        if canonical != raw {
            problems.push(format!(
                "public_url must be written in canonical form: {canonical}"
            ));
            ok = false;
        }
    }
    if !ok {
        return None;
    }
    let host_only = url.host_str()?.to_owned();
    let authority = match url.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only.clone(),
    };
    Some((authority, host_only))
}

fn validate_branding(raw: &RawBranding, problems: &mut Problems) -> BrandingConfig {
    let product_name = raw.product_name.trim().to_owned();
    if product_name.is_empty()
        || product_name.chars().count() > 64
        || product_name.chars().any(char::is_control)
    {
        problems
            .push("branding.product_name must be 1 to 64 characters without control characters");
    }
    let accent = Some(raw.accent.trim().to_owned()).filter(|accent| !accent.is_empty());
    if let Some(accent) = &accent {
        let hex = accent.strip_prefix('#').unwrap_or("");
        if !matches!(hex.len(), 3 | 6) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            problems.push("branding.accent must be a hex colour such as #4f46e5");
        }
    }
    let logo_path = Some(raw.logo_path.trim().to_owned()).filter(|path| !path.is_empty());
    if let Some(path) = &logo_path {
        let traverses = path.split(['/', '\\']).any(|part| part == "..");
        if traverses || path.contains('\0') {
            problems.push("branding.logo_path must not contain '..' or NUL");
        }
    }
    BrandingConfig {
        product_name,
        accent,
        logo_path,
    }
}

/// `[new_addresses]`.
fn validate_new_addresses(
    raw: Option<RawNewAddresses>,
    problems: &mut Problems,
) -> Option<NewAddressesConfig> {
    let raw = raw?;
    // The domain as people's addresses are normalised.
    let domain = crate::email::NormalizedEmail::parse(&format!("name@{}", raw.domain))
        .ok()
        .and_then(|email| {
            email
                .normalized
                .rsplit_once('@')
                .map(|(_, domain)| domain.to_owned())
        })
        .filter(|domain| *domain == raw.domain);
    if domain.is_none() {
        problems.push(format!(
            "new_addresses.domain: {:?} must be a mail domain in lower case, like example.com",
            raw.domain
        ));
    }
    let url_ok = is_relying_party_url(&raw.url) && !raw.url.contains('?');
    if !url_ok {
        problems.push(format!(
            "new_addresses.url: {:?} must be an absolute https URL (http only to localhost) without credentials, a query or a fragment",
            raw.url
        ));
    }
    domain.filter(|_| url_ok).map(|domain| NewAddressesConfig {
        domain,
        url: raw.url.trim_end_matches('/').to_owned(),
    })
}

/// `[security_txt]`. Each value becomes one line of a text file, so no
/// whitespace or control character may appear in it (no line of the
/// operator's can become two).
fn validate_security_txt(raw: RawSecurityTxt, problems: &mut Problems) -> SecurityTxtConfig {
    let defaults = SecurityTxtConfig::default();
    let one_token = |value: &str| {
        !value.is_empty()
            && value.len() <= 2000
            && !value.chars().any(|c| c.is_whitespace() || c.is_control())
    };
    let https = |value: &str| {
        one_token(value)
            && Url::parse(value).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            })
    };
    let contacts: Vec<String> = raw.contacts.iter().map(|c| c.trim().to_owned()).collect();
    if contacts.len() > SecurityTxtConfig::MAX_CONTACTS {
        problems.push("security_txt.contacts may list at most 5 contacts");
    }
    for contact in &contacts {
        let mailto = contact
            .strip_prefix("mailto:")
            .is_some_and(|address| one_token(address) && NormalizedEmail::parse(address).is_ok());
        if !(mailto || https(contact)) {
            problems.push(
                "security_txt.contacts must each be mailto: and an email address, or an https URL",
            );
        }
    }
    let policy = raw.policy.map(|policy| policy.trim().to_owned());
    if policy.as_deref().is_some_and(|policy| !https(policy)) {
        problems.push("security_txt.policy must be an https URL");
    }
    SecurityTxtConfig {
        contacts: if contacts.is_empty() {
            defaults.contacts
        } else {
            contacts
        },
        policy: policy.unwrap_or(defaults.policy),
    }
}

fn validate_mail(mail: &MailConfig, problems: &mut Problems) {
    let from = mail.from.trim();
    // `Name <address>` or a bare address.
    let address = match (from.rfind('<'), from.ends_with('>')) {
        (Some(open), true) => from.get(open + 1..from.len() - 1),
        (None, false) => Some(from),
        _ => None,
    };
    let valid = !from.chars().any(char::is_control)
        && address.is_some_and(|address| NormalizedEmail::parse(address).is_ok());
    if !valid {
        problems.push("mail.from must be an address or `Name <address>`, without line breaks");
    }
}

fn validate_passkeys(
    raw: RawPasskeys,
    public_host: &str,
    problems: &mut Problems,
) -> PasskeysConfig {
    let Some(rp_id) = raw.rp_id else {
        return PasskeysConfig {
            rp_id: public_host.to_owned(),
        };
    };
    // WebAuthn: the RP id must be the origin's host or a registrable suffix
    // of it; anything else makes every passkey ceremony fail. A parent must
    // keep at least two labels (`example.com`, never `com`): browsers refuse
    // a public suffix, and one would let every site under it ask for
    // assertions. An IP address has no parent.
    let host_is_ip = public_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    let suffix_ok = public_host == rp_id
        || (!host_is_ip
            && rp_id.contains('.')
            && public_host
                .strip_suffix(rp_id.as_str())
                .is_some_and(|prefix| prefix.ends_with('.')));
    let well_formed = !rp_id.is_empty()
        && !rp_id.starts_with('.')
        && !rp_id.ends_with('.')
        && rp_id == rp_id.to_ascii_lowercase();
    if !public_host.is_empty() && (!suffix_ok || !well_formed) {
        problems.push(
            "passkeys.rp_id must be public_url's host or a parent domain of it, in lowercase",
        );
    }
    PasskeysConfig { rp_id }
}

fn validate_lifetimes(sessions: SessionsConfig, tokens: TokensConfig, problems: &mut Problems) {
    if sessions.idle_days == 0
        || sessions.idle_days > sessions.absolute_days
        || sessions.absolute_days > 365
    {
        problems.push("sessions: need 1 <= idle_days <= absolute_days <= 365");
    }
    // Access tokens are JWTs nobody checks back with us: keep them short.
    if !(1..=60).contains(&tokens.access_token_minutes) {
        problems.push("tokens.access_token_minutes must be 1 to 60");
    }
    if tokens.refresh_idle_days == 0
        || tokens.refresh_idle_days > tokens.refresh_absolute_days
        || tokens.refresh_absolute_days > 365
    {
        problems.push("tokens: need 1 <= refresh_idle_days <= refresh_absolute_days <= 365");
    }
    if tokens.refresh_reuse_grace_seconds > TokensConfig::MAX_REFRESH_REUSE_GRACE_SECONDS {
        problems.push(format!(
            "tokens.refresh_reuse_grace_seconds must be 0 to {}",
            TokensConfig::MAX_REFRESH_REUSE_GRACE_SECONDS
        ));
    }
    if tokens.refresh_lost_reply_minutes > TokensConfig::MAX_REFRESH_LOST_REPLY_MINUTES {
        problems.push(format!(
            "tokens.refresh_lost_reply_minutes must be 0 to {}",
            TokensConfig::MAX_REFRESH_LOST_REPLY_MINUTES
        ));
    }
}

fn resolve_issuers(raw: RawIssuers, problems: &mut Problems) -> IssuersConfig {
    let mut resolve = |issuer: Issuer, raw: Option<RawIssuerPolicy>| {
        let default = IssuerPolicy::default_for(issuer);
        let raw = raw.unwrap_or_default();
        let policy = IssuerPolicy {
            self_registration: raw.self_registration.unwrap_or(default.self_registration),
            mfa: raw.mfa.unwrap_or(default.mfa),
            password_min_length: raw
                .password_min_length
                .unwrap_or(default.password_min_length),
        };
        // NIST SP 800-63B: at least 8; and the minimum must leave room under
        // the maximum.
        if !(8..=PasswordPolicy::MAX_LENGTH).contains(&policy.password_min_length) {
            problems.push(format!(
                "issuers.{issuer}.password_min_length must be 8 to {}",
                PasswordPolicy::MAX_LENGTH
            ));
        }
        policy
    };
    IssuersConfig {
        platform: resolve(Issuer::Platform, raw.platform),
        staff: resolve(Issuer::Staff, raw.staff),
    }
}

fn validate_clients(raw: Vec<RawClient>, problems: &mut Problems) -> Vec<ClientConfig> {
    let mut seen: HashSet<(Issuer, String)> = HashSet::new();
    let mut clients = Vec::with_capacity(raw.len());
    for raw in raw {
        let label = format!("client {}/{}", raw.issuer, raw.id);
        if !is_valid_client_id(&raw.id) {
            problems.push(format!(
                "{label}: id must be 1 to 128 characters of A-Z a-z 0-9 . _ -"
            ));
        }
        if raw.id.starts_with(REGISTERED_CLIENT_ID_PREFIX) {
            problems.push(format!(
                "{label}: ids starting with {REGISTERED_CLIENT_ID_PREFIX} are those of registered clients"
            ));
        }
        if !seen.insert((raw.issuer, raw.id.clone())) {
            problems.push(format!("{label}: duplicate id for this issuer"));
        }
        let jwks = raw.jwks.and_then(|jwks| match jwks {
            RawJwks::Table(jwks) => Some(jwks),
            RawJwks::Json(json) => {
                let parsed = serde_json::from_str::<Jwks>(&json).ok();
                if parsed.is_none() {
                    problems.push(format!("{label}: jwks is not a JSON Web Key Set"));
                }
                parsed
            }
        });
        // Shown on the sign-in pages (escaped there): short, one line.
        let name = raw.name.map(|name| name.trim().to_owned());
        if name.as_deref().is_some_and(|name| {
            name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control)
        }) {
            problems.push(format!(
                "{label}: name must be 1 to 64 characters without control characters"
            ));
        }
        let refresh_lifetimes = match (raw.refresh_idle_days, raw.refresh_absolute_days) {
            (Some(idle_days), Some(absolute_days)) => Some(RefreshLifetimes {
                idle_days,
                absolute_days,
            }),
            (None, None) => None,
            _ => {
                problems.push(format!(
                    "{label}: refresh_idle_days and refresh_absolute_days go together"
                ));
                None
            }
        };
        let client = ClientConfig {
            issuer: raw.issuer,
            id: raw.id,
            name,
            kind: raw.kind,
            auth_method: raw.auth_method,
            jwks,
            redirect_uris: raw.redirect_uris,
            post_logout_redirect_uris: raw.post_logout_redirect_uris,
            grant_types: raw.grant_types,
            scopes: raw.scopes,
            audience: raw.audience,
            first_party: raw.first_party,
            require_pkce: raw.require_pkce,
            id_token_alg: raw.id_token_alg,
            refresh_lifetimes,
            sign_up_link: raw.sign_up_link,
        };
        validate_client(&client, &label, problems);
        clients.push(client);
    }
    clients
}

fn is_valid_client_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_client(client: &ClientConfig, label: &str, problems: &mut Problems) {
    validate_client_auth(client, label, problems);

    if client.grant_types.is_empty() {
        problems.push(format!("{label}: grant_types must not be empty"));
    }
    let code_flow = client.allows_grant(GrantType::AuthorizationCode);
    if client.allows_grant(GrantType::RefreshToken) && !code_flow {
        problems.push(format!("{label}: refresh_token needs authorization_code"));
    }
    if code_flow && client.redirect_uris.is_empty() {
        problems.push(format!(
            "{label}: authorization_code needs at least one redirect_uri"
        ));
    }
    if !code_flow
        && (!client.redirect_uris.is_empty() || !client.post_logout_redirect_uris.is_empty())
    {
        problems.push(format!(
            "{label}: redirect URIs are only for authorization_code clients"
        ));
    }
    for (field, uris) in [
        ("redirect_uris", &client.redirect_uris),
        (
            "post_logout_redirect_uris",
            &client.post_logout_redirect_uris,
        ),
    ] {
        for uri in uris {
            if let Err(problem) = validate_redirect_uri(uri, client.kind) {
                problems.push(format!("{label}: {field}: {uri:?} {problem}"));
            }
        }
    }
    for scope in &client.scopes {
        if !is_scope_token(scope) {
            problems.push(format!(
                "{label}: scope {scope:?} is not a valid scope token"
            ));
        }
    }
    for audience in &client.audience {
        if !is_valid_audience(audience) {
            problems.push(format!(
                "{label}: audience {audience:?} must be a non-empty string without spaces"
            ));
        }
    }
    if let Some(lifetimes) = client.refresh_lifetimes {
        validate_refresh_lifetimes(client, lifetimes, label, problems);
    }
}

/// A client's own refresh lifetimes: in range, on a client that gets
/// refresh tokens, and only on a native app. A token that outlives the
/// browser session must live on a device that keeps it (the keychain), not
/// in a browser's storage: a web client never qualifies.
fn validate_refresh_lifetimes(
    client: &ClientConfig,
    lifetimes: RefreshLifetimes,
    label: &str,
    problems: &mut Problems,
) {
    if lifetimes.idle_days == 0
        || lifetimes.idle_days > lifetimes.absolute_days
        || lifetimes.absolute_days > 365
    {
        problems.push(format!(
            "{label}: need 1 <= refresh_idle_days <= refresh_absolute_days <= 365"
        ));
    }
    if !client.allows_grant(GrantType::RefreshToken) {
        problems.push(format!(
            "{label}: refresh_idle_days and refresh_absolute_days need the refresh_token grant"
        ));
    }
    let native = client.is_public()
        && !client.redirect_uris.is_empty()
        && client
            .redirect_uris
            .iter()
            .all(|uri| is_native_redirect_uri(uri));
    if !native {
        problems.push(format!(
            "{label}: refresh_idle_days and refresh_absolute_days are only for native apps: a public client whose redirect URIs are all custom schemes or http to a loopback address (RFC 8252)"
        ));
    }
}

/// A redirect URI only a native app receives (RFC 8252 7.1 and 7.3): a
/// custom scheme, or `http` to a loopback address. Assumes the URI passed
/// [`validate_redirect_uri`].
fn is_native_redirect_uri(uri: &str) -> bool {
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    match url.scheme() {
        "https" => false,
        "http" => url.host().is_some_and(|host| is_loopback(&host)),
        _ => true,
    }
}

/// The `client_id` prefix of registered clients (`dcr_…`), which no config
/// client may use.
pub const REGISTERED_CLIENT_ID_PREFIX: &str = "dcr_";

/// RFC 6749 section 3.3 `scope-token`.
pub fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

fn is_valid_audience(audience: &str) -> bool {
    !audience.is_empty()
        && !audience
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

/// `[registration]`: the platform's table, checked. A registered client
/// must never reach the admin API (`weldid:` scopes, the `weldid-admin`
/// audience) or the staff issuer's `roles`.
fn resolve_registration(raw: RawRegistration, problems: &mut Problems) -> RegistrationConfig {
    if raw.staff.is_some() {
        problems.push(
            "registration.staff: the staff issuer never takes registered clients; only [registration.platform] exists",
        );
    }
    let raw = raw.platform.unwrap_or_default();
    if raw.scopes.is_empty() {
        problems.push("registration.platform.scopes must name at least one scope");
    }
    for scope in &raw.scopes {
        if !is_scope_token(scope) {
            problems.push(format!(
                "registration.platform.scopes: {scope:?} is not a valid scope token"
            ));
        } else if scope.starts_with("weldid:") || scope == "roles" {
            problems.push(format!(
                "registration.platform.scopes: {scope:?} is not for registered clients"
            ));
        }
    }
    if raw.audience.is_empty() {
        problems.push("registration.platform.audience must name at least one audience");
    }
    for audience in &raw.audience {
        if !is_valid_audience(audience) {
            problems.push(format!(
                "registration.platform.audience: {audience:?} must be a non-empty string without spaces"
            ));
        } else if audience == RegistrationConfig::ADMIN_AUDIENCE {
            problems.push(format!(
                "registration.platform.audience: registered clients never get {:?}",
                RegistrationConfig::ADMIN_AUDIENCE
            ));
        }
    }
    if !(1..=365).contains(&raw.unused_days) {
        problems.push("registration.platform.unused_days must be 1 to 365");
    }
    let mut resources: Vec<String> = Vec::new();
    for resource in &raw.resources {
        match canonical_resource(resource) {
            Some(canonical) if canonical == *resource || canonical == format!("{resource}/") => {
                if !resources.contains(&canonical) {
                    resources.push(canonical);
                }
            }
            _ => problems.push(format!(
                "registration.platform.resources: {resource:?} must be an https URL (http only to localhost) in canonical form, without a fragment"
            )),
        }
    }
    let tenant_selection_url = match raw.tenant_selection_url.as_str() {
        "" => None,
        url if is_relying_party_url(url) => Some(url.to_owned()),
        url => {
            problems.push(format!(
                "registration.platform.tenant_selection_url: {url:?} must be an absolute https URL (http only to localhost) without credentials or a fragment"
            ));
            None
        }
    };
    let mut scopes: Vec<String> = Vec::new();
    for scope in raw.scopes {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    RegistrationConfig {
        dynamic: raw.dynamic,
        metadata_documents: raw.metadata_documents,
        scopes,
        audience: raw.audience,
        unused_days: raw.unused_days,
        resources,
        tenant_selection_url,
    }
}

/// A page or API of the relying party (the tenant selection page WeldID
/// sends browsers to, the address API it calls): an absolute
/// `https` URL (`http` only to a loopback host, for development) with a
/// host, without credentials, a fragment, whitespace or control characters,
/// at most 2000 bytes. A query is kept (`challenge=` is added to it).
fn is_relying_party_url(raw: &str) -> bool {
    if raw.len() > 2_000
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host().is_some_and(|host| is_loopback(&host)),
        _ => false,
    };
    // URL parsers repair `https:/host` and `https:host`; only the
    // spelled-out form is taken.
    scheme_ok
        && raw
            .get(url.scheme().len()..)
            .is_some_and(|rest| rest.starts_with("://"))
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

/// The redirect URI rules of a client WeldID didn't get from its config (a
/// registered client, a metadata document): those of a public config client
/// (exact strings, no wildcard, no fragment, no credentials; `http` only to
/// a loopback host, RFC 8252), and no custom schemes: anyone could claim
/// one on a phone, so a code sent there could reach any app.
pub fn check_dynamic_redirect_uri(uri: &str) -> Result<(), &'static str> {
    validate_redirect_uri(uri, ClientKind::Public)?;
    if uri.starts_with("https://") || uri.starts_with("http://") {
        Ok(())
    } else {
        Err("must be https, or http to a loopback address")
    }
}

fn validate_client_auth(client: &ClientConfig, label: &str, problems: &mut Problems) {
    // Without PKCE, a public client's authorization code is a bearer
    // credential for whoever intercepts the redirect.
    if client.is_public() && !client.require_pkce {
        problems.push(format!(
            "{label}: require_pkce = false is only allowed on confidential clients"
        ));
    }
    match (client.kind, client.auth_method) {
        (ClientKind::Public, Some(_)) => {
            problems.push(format!("{label}: a public client has no auth_method"));
        }
        (ClientKind::Public, None) => {
            if client.allows_grant(GrantType::ClientCredentials) {
                problems.push(format!(
                    "{label}: a public client cannot use client_credentials"
                ));
            }
            if client.jwks.is_some() {
                problems.push(format!("{label}: a public client has no jwks"));
            }
        }
        (ClientKind::Confidential, None) => {
            problems.push(format!("{label}: a confidential client needs auth_method"));
        }
        (ClientKind::Confidential, Some(ClientAuthMethod::PrivateKeyJwt)) => match &client.jwks {
            None => problems.push(format!(
                "{label}: private_key_jwt needs jwks with at least one key"
            )),
            Some(jwks) if jwks.keys.is_empty() => {
                problems.push(format!(
                    "{label}: private_key_jwt needs jwks with at least one key"
                ));
            }
            Some(jwks) => {
                for (index, key) in jwks.keys.iter().enumerate() {
                    if let Err(problem) = validate_public_jwk(key) {
                        problems.push(format!("{label}: jwks key {index}: {problem}"));
                    }
                }
            }
        },
        (
            ClientKind::Confidential,
            Some(ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost),
        ) => {
            if client.jwks.is_some() {
                problems.push(format!("{label}: jwks is only for private_key_jwt"));
            }
        }
    }
}

/// A public signing key: an asymmetric key type, no private members (a
/// private key in a config map would be leaked to everyone who can read it),
/// `use` = `sig` if present, and a key the server can verify a client
/// assertion with (weldid-server's `clients.rs`): a P-256 point (`ES256`), an
/// RSA key of 2048 to 8192 bits (`RS256`) or an Ed25519 key (`EdDSA`), with an
/// `alg`, if named, to match. Anything else would pass here and be skipped
/// there, so the client could never authenticate and only the logs would say
/// why. Also the filter of the keys a metadata-document client publishes at
/// its `jwks_uri` (weldid-server's `registration::jwks`), where a key that
/// fails it is skipped.
pub fn validate_public_jwk(
    key: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];
    let Some(kty @ ("EC" | "RSA" | "OKP")) = key.get("kty").and_then(serde_json::Value::as_str)
    else {
        return Err("kty must be EC, RSA or OKP");
    };
    if PRIVATE_MEMBERS
        .iter()
        .any(|member| key.contains_key(*member))
    {
        return Err("contains private key material; configure only the public key");
    }
    if key
        .get("use")
        .is_some_and(|value| value.as_str() != Some("sig"))
    {
        return Err("use must be sig");
    }
    let alg = match kty {
        "EC" => {
            validate_p256_jwk(key)?;
            "ES256"
        }
        "RSA" => {
            validate_rsa_jwk(key)?;
            "RS256"
        }
        _ => {
            validate_ed25519_jwk(key)?;
            "EdDSA"
        }
    };
    if key
        .get("alg")
        .is_some_and(|named| named.as_str() != Some(alg))
    {
        return Err(match kty {
            "EC" => "alg of a P-256 key must be ES256",
            "RSA" => "alg of an RSA key must be RS256",
            _ => "alg of an Ed25519 key must be EdDSA",
        });
    }
    Ok(())
}

/// A JWK member as bytes: base64url without padding, as JWKs carry them.
fn jwk_member_bytes(
    key: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let text = key.get(member)?.as_str()?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

fn validate_p256_jwk(key: &serde_json::Map<String, serde_json::Value>) -> Result<(), &'static str> {
    if key.get("crv").and_then(serde_json::Value::as_str) != Some("P-256") {
        return Err("an EC key must be on crv P-256");
    }
    let (Some(x), Some(y)) = (jwk_member_bytes(key, "x"), jwk_member_bytes(key, "y")) else {
        return Err("an EC key needs x and y in base64url");
    };
    if x.len() != 32 || y.len() != 32 {
        return Err("x and y of a P-256 key are 32 bytes each");
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    aws_lc_rs::signature::ParsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
        point,
    )
    .map(|_| ())
    .map_err(|_| "x and y are not a point on P-256")
}

fn validate_rsa_jwk(key: &serde_json::Map<String, serde_json::Value>) -> Result<(), &'static str> {
    let (Some(n), Some(e)) = (jwk_member_bytes(key, "n"), jwk_member_bytes(key, "e")) else {
        return Err("an RSA key needs n and e in base64url");
    };
    let without_leading_zeros = |bytes: &[u8]| -> Vec<u8> {
        bytes
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect()
    };
    let n = without_leading_zeros(&n);
    let bits = n
        .first()
        .map_or(0, |first| n.len() * 8 - first.leading_zeros() as usize);
    if !(2048..=8192).contains(&bits) {
        return Err("the modulus n of an RSA key must be 2048 to 8192 bits");
    }
    let e = without_leading_zeros(&e);
    let exponent = (e.len() <= 4).then(|| {
        e.iter()
            .fold(0_u32, |acc, byte| (acc << 8) | u32::from(*byte))
    });
    match exponent {
        Some(exponent) if exponent >= 3 && exponent % 2 == 1 => Ok(()),
        _ => Err("the exponent e of an RSA key must be an odd number from 3 (usually AQAB)"),
    }
}

fn validate_ed25519_jwk(
    key: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), &'static str> {
    if key.get("crv").and_then(serde_json::Value::as_str) != Some("Ed25519") {
        return Err("an OKP key must be on crv Ed25519");
    }
    let Some(x) = jwk_member_bytes(key, "x") else {
        return Err("an OKP key needs x in base64url");
    };
    if x.len() != 32 {
        return Err("x of an Ed25519 key is 32 bytes");
    }
    aws_lc_rs::signature::ParsedPublicKey::new(&aws_lc_rs::signature::ED25519, x)
        .map(|_| ())
        .map_err(|_| "x is not an Ed25519 public key")
}

/// Schemes that must never be a redirect target: script and local-content
/// schemes, and the web schemes (handled separately).
const DENIED_SCHEMES: [&str; 13] = [
    "javascript",
    "data",
    "file",
    "vbscript",
    "blob",
    "about",
    "http",
    "https",
    "filesystem",
    "view-source",
    "ws",
    "wss",
    "ftp",
];

/// Redirect URI rules: exact strings, absolute, no fragment, no wildcard,
/// no userinfo, no whitespace or backslashes (which URL parsers repair in
/// different ways). `https` anywhere; `http` only to a loopback host for
/// public (native) clients, per RFC 8252; custom schemes (mobile apps,
/// `weldmail://sso-callback`) in lowercase, never a script or local scheme.
fn validate_redirect_uri(uri: &str, kind: ClientKind) -> Result<(), &'static str> {
    if uri.is_empty() || uri.len() > 2_000 {
        return Err("must be 1 to 2000 characters");
    }
    if uri.contains('*') {
        return Err("must not contain wildcards");
    }
    if uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err("must not contain whitespace, control characters or backslashes");
    }
    if uri.contains('#') {
        return Err("must not have a fragment");
    }
    let scheme = uri.split_once(':').map_or("", |(scheme, _)| scheme);
    let mut chars = scheme.chars();
    let scheme_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'));
    if !scheme_ok {
        return Err("must start with a lowercase scheme");
    }
    // URL parsers repair `https:/host` and `https:host` into `https://host/`,
    // but the redirect is sent as configured; only the plain form is allowed.
    if matches!(scheme, "http" | "https") && !uri[scheme.len()..].starts_with("://") {
        return Err("must start with http:// or https://");
    }
    let Ok(url) = Url::parse(uri) else {
        return Err("must be an absolute URI");
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials");
    }
    match scheme {
        "https" => Ok(()),
        "http" => match url.host() {
            Some(host) if is_loopback(&host) && kind == ClientKind::Public => Ok(()),
            _ => Err("http is only allowed to localhost, 127.0.0.1 or [::1], for public clients"),
        },
        denied if DENIED_SCHEMES.contains(&denied) => Err("uses a scheme that is not allowed"),
        _ => Ok(()),
    }
}

fn load_secrets(
    clients: &[ClientConfig],
    env: &dyn Fn(&str) -> Option<String>,
    problems: &mut Problems,
) -> Option<Secrets> {
    let read = |name: &str| {
        env(name)
            .filter(|value| !value.trim().is_empty())
            .map(Secret::new)
    };
    let required = |name: &str, problems: &mut Problems| {
        let value = read(name);
        if value.is_none() {
            problems.push(format!("{name} is not set"));
        }
        value
    };

    let database_url = required("WELDID_DATABASE_URL", problems);
    if database_url
        .as_ref()
        .is_some_and(|url| !has_scheme(url, &["postgres", "postgresql"]))
    {
        problems.push("WELDID_DATABASE_URL must be a postgres:// or postgresql:// URL");
    }
    let master_key = required("WELDID_MASTER_KEY", problems).and_then(|value| {
        let key = MasterKey::from_base64(value.expose()).ok();
        if key.is_none() {
            problems.push("WELDID_MASTER_KEY must be 32 random bytes, base64-encoded");
        }
        key
    });
    let smtp_url = required("WELDID_SMTP_URL", problems);
    if smtp_url
        .as_ref()
        .is_some_and(|url| !has_scheme(url, &["smtp", "smtps"]))
    {
        problems.push("WELDID_SMTP_URL must be an smtp:// or smtps:// URL");
    }
    let valkey_url = read("WELDID_VALKEY_URL");
    if valkey_url.as_ref().is_some_and(|url| {
        !has_scheme(
            url,
            &["redis", "rediss", "valkey", "valkeys", "redis+unix", "unix"],
        )
    }) {
        problems
            .push("WELDID_VALKEY_URL must be a redis://, rediss://, valkey:// or valkeys:// URL");
    }

    let mut client_secrets = HashMap::new();
    let mut env_owner: HashMap<String, String> = HashMap::new();
    for (client, method) in clients.iter().filter_map(|c| {
        c.auth_method
            .filter(|method| method.uses_secret())
            .map(|method| (c, method))
    }) {
        let name = client.secret_env_var();
        let label = format!("{}/{}", client.issuer, client.id);
        if let Some(other) = env_owner.insert(name.clone(), label.clone()) {
            problems.push(format!(
                "clients {other} and {label} would share {name}; give one another id"
            ));
            continue;
        }
        match read(&name) {
            None => problems.push(format!(
                "{name} is not set (client {label} uses {})",
                method.as_str()
            )),
            // A secret people can guess is no secret: require what a
            // generator produces (32 random bytes encode to 43+ characters).
            Some(secret) if secret.expose().chars().count() < 32 => {
                problems.push(format!("{name} must be at least 32 characters"));
            }
            Some(secret) => {
                client_secrets.insert((client.issuer, client.id.clone()), secret);
            }
        }
    }

    Some(Secrets {
        database_url: database_url?,
        master_key: master_key?,
        smtp_url: smtp_url?,
        valkey_url,
        by_client: client_secrets,
    })
}

fn has_scheme(url: &Secret, schemes: &[&str]) -> bool {
    url.expose()
        .trim()
        .split_once("://")
        .is_some_and(|(scheme, _)| {
            schemes
                .iter()
                .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use base64::Engine as _;

    const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const CLIENT_SECRET: &str = "s3cr3t-value-that-is-long-enough-1234567890";

    fn env_with(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut env: HashMap<String, String> = [
            (
                "WELDID_DATABASE_URL",
                "postgres://weldid:db-password-xyz@db:5432/weldid",
            ),
            ("WELDID_MASTER_KEY", MASTER_KEY),
            (
                "WELDID_SMTP_URL",
                "smtps://mailer:smtp-password-xyz@smtp.example.com:465",
            ),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        for (key, value) in extra {
            env.insert((*key).to_owned(), (*value).to_owned());
        }
        env
    }

    fn parse_with(text: &str, env: &HashMap<String, String>) -> Result<Config> {
        Config::from_toml_str(text, &|name| env.get(name).cloned())
    }

    fn parse(text: &str) -> Result<Config> {
        parse_with(
            text,
            &env_with(&[("WELDID_CLIENT_SECRET_WELDSUITE_LEGACY", CLIENT_SECRET)]),
        )
    }

    fn error_of(text: &str) -> String {
        match parse(text) {
            Ok(_) => panic!("accepted:\n{text}"),
            Err(Error::Config(message)) => message,
            Err(other) => panic!("unexpected error {other:?}"),
        }
    }

    const MINIMAL: &str = r#"
public_url = "https://auth.example.com"
[mail]
from = "WeldSuite <no-reply@example.com>"
"#;

    const FULL: &str = r##"
public_url = "https://auth.example.com"
listen = "0.0.0.0:8080"
ops_listen = "0.0.0.0:9090"
trusted_proxy_hops = 1

[branding]
product_name = "WeldSuite"
accent = "#4f46e5"
logo_path = ""

[mail]
from = "WeldSuite <no-reply@example.com>"

[passkeys]
rp_id = "example.com"

[sessions]
idle_days = 7
absolute_days = 30

[tokens]
access_token_minutes = 10
refresh_idle_days = 30
refresh_absolute_days = 90
refresh_reuse_grace_seconds = 10
refresh_lost_reply_minutes = 10

[issuers.platform]
self_registration = true
mfa = "optional"
password_min_length = 10

[issuers.staff]
self_registration = false
mfa = "required"
password_min_length = 12

[[clients]]
issuer = "platform"
id = "weldsuite-web"
name = "WeldSuite"
kind = "public"
redirect_uris = ["https://app.example.com/auth/sso-callback", "weldmail://sso-callback", "http://127.0.0.1:3000/cb"]
post_logout_redirect_uris = ["https://app.example.com/"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true

[[clients]]
issuer = "platform"
id = "weldsuite-backend"
kind = "confidential"
auth_method = "private_key_jwt"
jwks = { keys = [{ kty = "EC", crv = "P-256", x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0", use = "sig", kid = "1" }] }
grant_types = ["client_credentials"]
scopes = ["weldid:users.read", "weldid:users.write", "weldid:sessions", "weldid:events.read"]
audience = ["weldid-admin"]

[[clients]]
issuer = "staff"
id = "weldsuite.legacy"
kind = "confidential"
auth_method = "client_secret_basic"
grant_types = ["client_credentials"]
audience = ["weldid-admin"]
"##;

    #[test]
    fn architecture_example_parses() {
        let config = parse(FULL).unwrap();
        assert_eq!(config.public_url, "https://auth.example.com");
        assert_eq!(config.public_host(), "auth.example.com");
        assert_eq!(
            config.issuer_url(Issuer::Platform),
            "https://auth.example.com"
        );
        assert_eq!(
            config.issuer_url(Issuer::Staff),
            "https://auth.example.com/staff"
        );
        assert_eq!(config.trusted_proxy_hops, 1);
        assert_eq!(config.branding.accent.as_deref(), Some("#4f46e5"));
        assert_eq!(config.branding.logo_path, None);
        assert_eq!(config.passkeys.rp_id, "example.com");
        assert_eq!(config.sessions.idle(), Duration::days(7));
        assert_eq!(config.tokens.access_token(), Duration::minutes(10));
        assert_eq!(config.tokens.refresh_absolute(), Duration::days(90));
        assert_eq!(config.tokens.refresh_reuse_grace(), Duration::seconds(10));
        assert_eq!(config.tokens.refresh_lost_reply(), Duration::minutes(10));
        assert_eq!(config.issuer_policy(Issuer::Staff).mfa, MfaPolicy::Required);
        assert!(
            config
                .issuer_policy(Issuer::Staff)
                .assessment_policy()
                .require_verified_email
        );
        assert_eq!(
            config
                .issuer_policy(Issuer::Platform)
                .password_policy()
                .min_length,
            10
        );

        let web = config.client(Issuer::Platform, "weldsuite-web").unwrap();
        assert_eq!(web.name.as_deref(), Some("WeldSuite"));
        assert!(web.is_public());
        assert!(web.first_party);
        assert!(web.require_pkce, "PKCE is on by default");
        assert!(web.sign_up_link, "the sign-up link is on by default");
        assert_eq!(web.id_token_alg, IdTokenAlg::RS256, "RS256 by default");
        assert!(web.has_redirect_uri("https://app.example.com/auth/sso-callback"));
        assert!(!web.has_redirect_uri("https://app.example.com/auth/sso-callback/"));
        assert!(!web.has_redirect_uri("https://APP.example.com/auth/sso-callback"));
        assert!(web.has_post_logout_redirect_uri("https://app.example.com/"));
        assert!(web.allows_grant(GrantType::RefreshToken));
        assert!(!web.allows_grant(GrantType::ClientCredentials));
        assert!(web.allows_scope("offline_access"));
        assert!(
            config.client(Issuer::Staff, "weldsuite-web").is_none(),
            "clients are per issuer"
        );

        let backend = config
            .client(Issuer::Platform, "weldsuite-backend")
            .unwrap();
        assert_eq!(backend.jwks.as_ref().unwrap().keys.len(), 1);

        let legacy = config.client(Issuer::Staff, "weldsuite.legacy").unwrap();
        assert_eq!(
            legacy.secret_env_var(),
            "WELDID_CLIENT_SECRET_WELDSUITE_LEGACY"
        );
        assert_eq!(
            config
                .secrets
                .client_secret(Issuer::Staff, "weldsuite.legacy")
                .unwrap()
                .expose(),
            CLIENT_SECRET
        );
        assert!(
            config
                .secrets
                .client_secret(Issuer::Platform, "weldsuite.legacy")
                .is_none()
        );
        assert_eq!(config.secrets.client_secrets().count(), 1);
        assert_eq!(config.clients_of(Issuer::Platform).count(), 2);
        assert!(
            config
                .secrets
                .database_url
                .expose()
                .starts_with("postgres://")
        );
        assert!(config.secrets.valkey_url.is_none());
    }

    #[test]
    fn defaults() {
        let config = parse(MINIMAL).unwrap();
        assert_eq!(config.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(config.ops_listen, "0.0.0.0:9090".parse().unwrap());
        assert_eq!(config.trusted_proxy_hops, 0);
        assert_eq!(config.branding.product_name, "WeldSuite");
        assert_eq!(config.branding.accent, None);
        assert_eq!(config.passkeys.rp_id, "auth.example.com");
        assert_eq!(
            config.sessions,
            SessionsConfig {
                idle_days: 7,
                absolute_days: 30
            }
        );
        assert_eq!(
            config.tokens,
            TokensConfig {
                access_token_minutes: 10,
                refresh_idle_days: 30,
                refresh_absolute_days: 90,
                refresh_reuse_grace_seconds: 10,
                refresh_lost_reply_minutes: 10,
            }
        );
        assert_eq!(
            *config.issuer_policy(Issuer::Platform),
            IssuerPolicy::default_for(Issuer::Platform)
        );
        assert_eq!(
            *config.issuer_policy(Issuer::Platform),
            IssuerPolicy {
                self_registration: true,
                mfa: MfaPolicy::Optional,
                password_min_length: 10
            }
        );
        assert_eq!(
            *config.issuer_policy(Issuer::Staff),
            IssuerPolicy {
                self_registration: false,
                mfa: MfaPolicy::Required,
                password_min_length: 12
            }
        );
        assert_eq!(config.clients, Vec::new());
    }

    #[test]
    fn partial_issuer_section_keeps_that_issuers_defaults() {
        let config = parse(&format!(
            "{MINIMAL}\n[issuers.staff]\npassword_min_length = 16\n"
        ))
        .unwrap();
        let staff = config.issuer_policy(Issuer::Staff);
        assert_eq!(staff.password_min_length, 16);
        assert_eq!(staff.mfa, MfaPolicy::Required);
        assert!(!staff.self_registration);
    }

    #[test]
    fn unknown_keys_fail() {
        for text in [
            format!("public_ur = \"x\"\n{MINIMAL}"),
            format!("{MINIMAL}\n[issuers.platform]\nmfa_policy = \"required\"\n"),
            format!("{MINIMAL}\n[issuers.partner]\nmfa = \"required\"\n"),
            format!("{MINIMAL}\n[sessions]\nidle_hours = 3\n"),
            format!("{MINIMAL}\n[tokens]\naccess_token_ttl = 3\n"),
            format!("{MINIMAL}\n[branding]\ncolour = \"#fff\"\n"),
            format!("{MINIMAL}\n[passkeys]\nrpid = \"example.com\"\n"),
            format!(
                "{MINIMAL}\n[[clients]]\nissuer = \"platform\"\nid = \"x\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]\nclient_secret = \"oops\"\n"
            ),
            MINIMAL.replace("[mail]", "[mail]\nreply_to = \"x@example.com\""),
        ] {
            assert!(parse(&text).is_err(), "accepted:\n{text}");
        }
        // Wrong enum values fail too.
        assert!(
            parse(&format!(
                "{MINIMAL}\n[issuers.platform]\nmfa = \"always\"\n"
            ))
            .is_err()
        );
        assert!(
            parse("public_url = \"https://auth.example.com\"").is_err(),
            "[mail] is required"
        );
    }

    #[test]
    fn public_url_rules() {
        for good in [
            "https://auth.example.com",
            "https://auth.example.com:8443",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            let config = parse(&MINIMAL.replace("https://auth.example.com", good))
                .unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(config.public_url, good);
        }
        assert_eq!(
            parse(&MINIMAL.replace("https://auth.example.com", "https://auth.example.com:8443"))
                .unwrap()
                .public_host(),
            "auth.example.com:8443"
        );
        assert_eq!(
            parse(&MINIMAL.replace("https://auth.example.com", "http://[::1]:8080"))
                .unwrap()
                .public_host(),
            "[::1]:8080"
        );
        for bad in [
            "https://auth.example.com/",
            "https://auth.example.com/auth",
            "https://auth.example.com?x=1",
            "https://auth.example.com#x",
            "http://auth.example.com",
            "http://localhost.example.com",
            "ftp://auth.example.com",
            "https://user:pw@auth.example.com",
            "https://Auth.Example.com",
            "https://auth.example.com:443",
            "auth.example.com",
            "/relative",
            "",
        ] {
            let message = error_of(&MINIMAL.replace("https://auth.example.com", bad));
            assert!(message.contains("public_url"), "{bad}: {message}");
        }
        assert!(
            error_of(&MINIMAL.replace("https://auth.example.com", "https://Auth.Example.com"))
                .contains("https://auth.example.com")
        );
    }

    #[test]
    fn missing_or_bad_secrets_are_named_but_never_printed() {
        let env = HashMap::new();
        let message = match parse_with(MINIMAL, &env) {
            Err(Error::Config(message)) => message,
            other => panic!("{other:?}"),
        };
        for name in [
            "WELDID_DATABASE_URL",
            "WELDID_MASTER_KEY",
            "WELDID_SMTP_URL",
        ] {
            assert!(message.contains(name), "{message}");
        }
        assert!(
            !message.contains("WELDID_VALKEY_URL"),
            "optional: {message}"
        );

        let env = env_with(&[
            (
                "WELDID_DATABASE_URL",
                "mysql://root:db-password-xyz@db/weldid",
            ),
            ("WELDID_MASTER_KEY", "c2hvcnQta2V5LXZhbHVl"), // gitleaks:allow (test fixture: base64 of "short-key-value")
            (
                "WELDID_SMTP_URL",
                "http://smtp-password-xyz@smtp.example.com",
            ),
            ("WELDID_VALKEY_URL", "memcached://valkey-password-xyz@cache"),
        ]);
        let message = match parse_with(MINIMAL, &env) {
            Err(Error::Config(message)) => message,
            other => panic!("{other:?}"),
        };
        for name in [
            "WELDID_DATABASE_URL",
            "WELDID_MASTER_KEY",
            "WELDID_SMTP_URL",
            "WELDID_VALKEY_URL",
        ] {
            assert!(message.contains(name), "{message}");
        }
        for secret in [
            "db-password-xyz",
            "c2hvcnQta2V5LXZhbHVl",
            "smtp-password-xyz",
            "valkey-password-xyz",
        ] {
            assert!(!message.contains(secret), "leaked {secret}: {message}");
        }

        // Empty values count as unset.
        let env = env_with(&[("WELDID_SMTP_URL", "  ")]);
        assert!(
            matches!(parse_with(MINIMAL, &env), Err(Error::Config(m)) if m.contains("WELDID_SMTP_URL is not set"))
        );

        let env = env_with(&[(
            "WELDID_VALKEY_URL",
            "rediss://:valkey-password-xyz@cache:6380",
        )]);
        let config = parse_with(MINIMAL, &env).unwrap();
        assert!(config.secrets.valkey_url.is_some());
    }

    #[test]
    fn debug_output_contains_no_secrets() {
        let env = env_with(&[
            (
                "WELDID_VALKEY_URL",
                "rediss://:valkey-password-xyz@cache:6380",
            ),
            ("WELDID_CLIENT_SECRET_WELDSUITE_LEGACY", CLIENT_SECRET),
        ]);
        let config = parse_with(FULL, &env).unwrap();
        let printed = format!("{config:?} {:?} {:#?}", config.secrets, config);
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(MASTER_KEY)
            .unwrap();
        for secret in [
            "db-password-xyz",
            "smtp-password-xyz",
            "valkey-password-xyz",
            CLIENT_SECRET,
            MASTER_KEY,
            &format!("{key_bytes:?}")[1..20],
        ] {
            assert!(!printed.contains(secret), "leaked {secret}");
        }
        assert!(printed.contains("redacted"));
        assert!(
            printed.contains("staff/weldsuite.legacy"),
            "client ids are not secret"
        );
    }

    fn client(body: &str) -> String {
        format!("{MINIMAL}\n[[clients]]\n{body}\n")
    }

    const PUBLIC: &str = "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]";

    fn with_redirect(uri: &str) -> String {
        client(&format!(
            "{PUBLIC}\nredirect_uris = [{}]",
            toml::Value::String(uri.to_owned())
        ))
    }

    #[test]
    fn redirect_uri_rules() {
        for good in [
            "https://app.example.com/auth/sso-callback",
            "https://app.example.com/cb?tenant=a",
            "https://127.0.0.1/cb",
            "http://localhost:3000/cb",
            "http://127.0.0.1:51234/cb",
            "http://[::1]:51234/cb",
            "weldmail://sso-callback",
            "com.example.app:/oauth2redirect",
            "x-my.app+1://cb",
        ] {
            parse(&with_redirect(good)).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "",
            "/relative/cb",
            "app.example.com/cb",
            "https://*.example.com/cb",
            "https://app.example.com/*",
            "https://app.example.com/cb#frag",
            "https://app.example.com/cb#",
            "https://user:pw@app.example.com/cb",
            "https://app.example.com\\@evil.com/cb",
            "https://app.example.com/c b",
            "https://app.example.com/cb\n",
            "http://app.example.com/cb",
            "http://localhost.evil.com/cb",
            "http://127.0.0.2/cb",
            "HTTPS://app.example.com/cb",
            "Weldmail://sso-callback",
            "javascript:alert(1)",
            "javascript://%0aalert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "vbscript:msgbox",
            "blob:https://app.example.com/x",
            "about:blank",
            "view-source:https://app.example.com",
            "https:/app.example.com/cb",
            "https:app.example.com/cb",
            "http:/localhost:3000/cb",
            "1app://cb",
            "we!rd://cb",
        ] {
            let message = error_of(&with_redirect(bad));
            assert!(message.contains("redirect_uris"), "{bad}: {message}");
        }
    }

    /// Registered redirect URIs of every shape `redirect_uri_rules` allows.
    fn any_registered_uri() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let path = proptest::collection::vec(
            proptest::sample::select(&['a', 'Z', '0', '-', '.', '_', '~', '/', '%', '2', 'F'][..]),
            0..12,
        )
        .prop_map(|chars| chars.into_iter().collect::<String>());
        let query = proptest::option::of(
            proptest::collection::vec(
                proptest::sample::select(&['a', 'b', '=', '&', '1', '%'][..]),
                0..8,
            )
            .prop_map(|chars| chars.into_iter().collect::<String>()),
        );
        let base = proptest::sample::select(
            &[
                "https://app.example.com",
                "https://app.example.com:8443",
                "https://127.0.0.1",
                "http://localhost:3000",
                "http://127.0.0.1:51234",
                "http://[::1]:51234",
                "weldmail:/",
                "com.example.app:",
            ][..],
        );
        (base, path, query).prop_map(|(base, path, query)| {
            let mut uri = format!("{base}/{path}");
            if let Some(query) = query {
                uri.push('?');
                uri.push_str(&query);
            }
            uri
        })
    }

    /// Strings a client could send instead of the registered one: one
    /// changed, added or removed character, case, encoding, a port, a
    /// trailing dot or slash, a fragment, credentials, a lookalike host.
    fn variants(registered: &str, at: usize, c: char) -> Vec<String> {
        let mut out = vec![registered.to_owned()];
        let chars: Vec<char> = registered.chars().collect();
        let at = at % (chars.len() + 1);
        let with = |f: &dyn Fn(&mut Vec<char>)| {
            let mut changed = chars.clone();
            f(&mut changed);
            changed.into_iter().collect::<String>()
        };
        out.push(with(&|v| v.insert(at, c)));
        if at < chars.len() {
            out.push(with(&|v| {
                v.remove(at);
            }));
            out.push(with(&|v| v[at] = c));
            out.push(with(&|v| v[at] = v[at].to_ascii_uppercase()));
            out.push(with(&|v| {
                let encoded: Vec<char> = format!("%{:02X}", u32::from(v[at]) & 0xff)
                    .chars()
                    .collect();
                v.splice(at..=at, encoded);
            }));
        }
        out.push(registered.to_uppercase());
        for suffix in ["/", "?", "#", "#x", "%20", "/.", "/..", "&", ":443"] {
            out.push(format!("{registered}{suffix}"));
        }
        out.push(registered.replacen("://", "://user@", 1));
        out.push(registered.replacen("example.com", "example.com.", 1));
        out.push(registered.replacen("example.com", "example.com.evil.example", 1));
        out.push(registered.replacen("example.com", "examp\u{1d5c}e.com", 1));
        out.push(registered.replacen("localhost", "127.0.0.1", 1));
        out.push(registered.replacen("https", "http", 1));
        out.push(registered.replacen('/', "//", 1));
        out.push(format!(" {registered}"));
        out
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1_000))]

        /// Rule 9: a configured client's redirect and post-logout redirect
        /// URIs match only the registered string, exactly: no
        /// normalisation, case folding, decoding or prefix match.
        #[test]
        fn redirect_match_is_exact(
            registered in any_registered_uri(),
            at in 0usize..64,
            c in proptest::prelude::any::<char>(),
        ) {
            let text = client(&format!(
                "{PUBLIC}\nredirect_uris = [{uri}]\npost_logout_redirect_uris = [{uri}]",
                uri = toml::Value::String(registered.clone()),
            ));
            let config = parse(&text).unwrap_or_else(|e| panic!("{registered}: {e}"));
            let app = &config.clients[0];
            for candidate in variants(&registered, at, c) {
                let exact = candidate == registered;
                proptest::prop_assert_eq!(app.has_redirect_uri(&candidate), exact, "{:?}", candidate);
                proptest::prop_assert_eq!(
                    app.has_post_logout_redirect_uri(&candidate),
                    exact,
                    "{:?}",
                    candidate
                );
            }
        }
    }

    #[test]
    fn security_txt_values_are_one_line_contacts_and_https_urls() {
        let defaults = parse(MINIMAL).unwrap().security_txt;
        assert_eq!(defaults, SecurityTxtConfig::default());
        assert_eq!(defaults.contacts, [SecurityTxtConfig::WELDID_REPORTING]);

        let with = |contacts: &str, policy: &str| {
            format!("{MINIMAL}\n[security_txt]\ncontacts = {contacts}\n{policy}\n")
        };
        let config = parse(&with(
            r#"[" mailto:security@example.com ", "https://example.com/security"]"#,
            r#"policy = "https://example.com/policy""#,
        ))
        .unwrap();
        assert_eq!(
            config.security_txt.contacts,
            [
                "mailto:security@example.com",
                "https://example.com/security"
            ]
        );
        assert_eq!(config.security_txt.policy, "https://example.com/policy");

        for bad in [
            r#"["security@example.com"]"#,
            r#"["mailto:not-an-address"]"#,
            r#"["http://example.com/security"]"#,
            r#"["https://user:pw@example.com/"]"#,
            r#"["https://example.com/a\nContact: https://evil.example"]"#,
            r#"["https://example.com/a b"]"#,
            r#"["mailto:a@example.com\r\nPolicy: x"]"#,
            r#"["tel:+31201234567"]"#,
            r#"["javascript:alert(1)"]"#,
            r#"["https://a.example", "https://b.example", "https://c.example", "https://d.example", "https://e.example", "https://f.example"]"#,
        ] {
            let message = error_of(&with(bad, ""));
            assert!(
                message.contains("security_txt.contacts"),
                "{bad}: {message}"
            );
        }
        for bad in [
            r#"policy = "http://example.com/policy""#,
            r#"policy = "https://example.com/policy\nContact: x""#,
            r#"policy = "/SECURITY.md""#,
        ] {
            let message = error_of(&with("[]", bad));
            assert!(message.contains("security_txt.policy"), "{bad}: {message}");
        }
        assert!(error_of(&with("[]", "hiring = \"https://example.com\"")).contains("hiring"));
    }

    #[test]
    fn http_loopback_is_for_public_clients_only() {
        let text = client(
            "issuer = \"platform\"\nid = \"weldsuite.legacy\"\nkind = \"confidential\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"http://localhost:3000/cb\"]",
        );
        assert!(error_of(&text).contains("http is only allowed"));
    }

    #[test]
    fn post_logout_redirect_uris_follow_the_same_rules() {
        let text = client(&format!(
            "{PUBLIC}\nredirect_uris = [\"https://app.example.com/cb\"]\npost_logout_redirect_uris = [\"https://*.example.com/\"]"
        ));
        assert!(error_of(&text).contains("post_logout_redirect_uris"));
    }

    #[test]
    fn client_kind_rules() {
        let cases: &[(&str, &str)] = &[
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
                "no auth_method",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"client_credentials\"]",
                "cannot use client_credentials",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\ngrant_types = [\"client_credentials\"]",
                "needs auth_method",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"private_key_jwt\"\ngrant_types = [\"client_credentials\"]",
                "at least one key",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"private_key_jwt\"\njwks = { keys = [] }\ngrant_types = [\"client_credentials\"]",
                "at least one key",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"client_credentials\"]",
                "WELDID_CLIENT_SECRET_APP is not set",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"client_secret_post\"\ngrant_types = [\"client_credentials\"]",
                "WELDID_CLIENT_SECRET_APP is not set (client platform/app uses client_secret_post)",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"client_secret_post\"\njwks = { keys = [] }\ngrant_types = [\"client_credentials\"]",
                "jwks is only for private_key_jwt",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\nauth_method = \"client_secret_post\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
                "no auth_method",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = []",
                "grant_types must not be empty",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"refresh_token\"]",
                "refresh_token needs authorization_code",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]",
                "at least one redirect_uri",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"private_key_jwt\"\njwks = { keys = [{ kty = \"EC\", crv = \"P-256\", x = \"a\", y = \"b\" }] }\ngrant_types = [\"client_credentials\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
                "only for authorization_code clients",
            ),
            (
                "issuer = \"platform\"\nid = \"has space\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
                "id must be",
            ),
            (
                "issuer = \"platform\"\nid = \"\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
                "id must be",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]\nscopes = [\"open id\"]",
                "valid scope token",
            ),
            (
                "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]\naudience = [\"\"]",
                "audience",
            ),
        ];
        for (body, expected) in cases {
            let message = error_of(&client(body));
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?} for\n{body}"
            );
        }
        // Unknown issuer and kind fail at parse time.
        assert!(parse(&client("issuer = \"partner\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]")).is_err());
        assert!(parse(&client("issuer = \"platform\"\nid = \"app\"\nkind = \"secret\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]")).is_err());
        assert!(parse(&client("issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"implicit\"]\nredirect_uris = [\"https://a.example.com/cb\"]")).is_err());
    }

    #[test]
    fn pkce_can_be_turned_off_only_for_confidential_clients() {
        let public = format!("{PUBLIC}\nredirect_uris = [\"https://a.example.com/cb\"]");
        let message = error_of(&client(&format!("{public}\nrequire_pkce = false")));
        assert!(message.contains("require_pkce"), "{message}");
        let config = parse(&client(&format!("{public}\nrequire_pkce = true"))).unwrap();
        assert!(config.client(Issuer::Platform, "app").unwrap().require_pkce);

        let confidential = "issuer = \"staff\"\nid = \"weldsuite.legacy\"\nkind = \"confidential\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://rp.example.com/cb\"]";
        let config = parse(&client(&format!("{confidential}\nrequire_pkce = false"))).unwrap();
        let rp = config.client(Issuer::Staff, "weldsuite.legacy").unwrap();
        assert!(!rp.require_pkce);
        let config = parse(&client(confidential)).unwrap();
        assert!(
            config
                .client(Issuer::Staff, "weldsuite.legacy")
                .unwrap()
                .require_pkce,
            "on unless turned off"
        );
    }

    #[test]
    fn id_token_alg() {
        let public = format!("{PUBLIC}\nredirect_uris = [\"https://a.example.com/cb\"]");
        let config = parse(&client(&format!("{public}\nid_token_alg = \"ES256\""))).unwrap();
        let app = config.client(Issuer::Platform, "app").unwrap();
        assert_eq!(app.id_token_alg, IdTokenAlg::ES256);
        assert_eq!(app.id_token_alg.as_str(), "ES256");
        let config = parse(&client(&format!("{public}\nid_token_alg = \"RS256\""))).unwrap();
        assert_eq!(
            config.client(Issuer::Platform, "app").unwrap().id_token_alg,
            IdTokenAlg::RS256
        );
        assert_eq!(IdTokenAlg::default().as_str(), "RS256");
        // Only the two algorithms the server signs with; never `none` or HMAC.
        for bad in ["HS256", "none", "rs256", "PS256", ""] {
            let text = client(&format!("{public}\nid_token_alg = \"{bad}\""));
            assert!(parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_display_name() {
        let public = format!("{PUBLIC}\nredirect_uris = [\"https://a.example.com/cb\"]");
        let config = parse(&client(&public)).unwrap();
        assert_eq!(config.client(Issuer::Platform, "app").unwrap().name, None);
        let config = parse(&client(&format!("{public}\nname = \"  WeldMail \""))).unwrap();
        assert_eq!(
            config
                .client(Issuer::Platform, "app")
                .unwrap()
                .name
                .as_deref(),
            Some("WeldMail"),
            "trimmed"
        );
        let long = "x".repeat(65);
        for bad in ["", "   ", "Weld\nMail", "Weld\u{7}Mail", long.as_str()] {
            let text = client(&format!(
                "{public}\nname = {}",
                toml::Value::String(bad.to_owned())
            ));
            let message = error_of(&text);
            assert!(message.contains("name must be"), "{bad:?}: {message}");
        }
        let exactly_64 = "é".repeat(64);
        let text = client(&format!(
            "{public}\nname = {}",
            toml::Value::String(exactly_64.clone())
        ));
        assert_eq!(
            parse(&text)
                .unwrap()
                .client(Issuer::Platform, "app")
                .unwrap()
                .name
                .as_deref(),
            Some(exactly_64.as_str()),
            "64 characters, not bytes"
        );
    }

    #[test]
    fn refresh_reuse_grace_window() {
        let grace = |seconds: u32| {
            parse(&format!(
                "{MINIMAL}\n[tokens]\nrefresh_reuse_grace_seconds = {seconds}\n"
            ))
        };
        assert_eq!(
            grace(0).unwrap().tokens.refresh_reuse_grace(),
            Duration::ZERO
        );
        assert_eq!(
            grace(60).unwrap().tokens.refresh_reuse_grace(),
            Duration::seconds(60)
        );
        match grace(61) {
            Err(Error::Config(message)) => {
                assert!(message.contains("refresh_reuse_grace_seconds"), "{message}");
            }
            other => panic!("accepted 61: {other:?}"),
        }
        assert_eq!(
            parse(MINIMAL).unwrap().tokens.refresh_reuse_grace(),
            Duration::seconds(10),
            "10 seconds by default"
        );
    }

    #[test]
    fn refresh_lost_reply_window() {
        let window = |minutes: u32| {
            parse(&format!(
                "{MINIMAL}\n[tokens]\nrefresh_lost_reply_minutes = {minutes}\n"
            ))
        };
        assert_eq!(
            window(0).unwrap().tokens.refresh_lost_reply(),
            Duration::ZERO
        );
        assert_eq!(
            window(60).unwrap().tokens.refresh_lost_reply(),
            Duration::minutes(60)
        );
        match window(61) {
            Err(Error::Config(message)) => {
                assert!(message.contains("refresh_lost_reply_minutes"), "{message}");
            }
            other => panic!("accepted 61: {other:?}"),
        }
        assert_eq!(
            parse(MINIMAL).unwrap().tokens.refresh_lost_reply(),
            Duration::minutes(10),
            "10 minutes by default"
        );
    }

    /// A public client with the refresh grant, `redirect_uris` and `extra`.
    fn refreshing_client(redirect_uris: &[&str], extra: &str) -> String {
        let uris: Vec<String> = redirect_uris
            .iter()
            .map(|uri| toml::Value::String((*uri).to_owned()).to_string())
            .collect();
        client(&format!(
            "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\", \"refresh_token\"]\nredirect_uris = [{}]\n{extra}",
            uris.join(", ")
        ))
    }

    const NATIVE_LIFETIMES: &str = "refresh_idle_days = 90\nrefresh_absolute_days = 365";

    #[test]
    fn a_native_app_may_have_its_own_refresh_lifetimes() {
        for uris in [
            vec!["weldmail://sso-callback"],
            vec!["weldmail://sso-callback", "weldpass://sso-callback"],
            vec!["com.example.app:/callback"],
            vec!["http://127.0.0.1/callback", "http://[::1]/callback"],
        ] {
            let config = parse(&refreshing_client(&uris, NATIVE_LIFETIMES))
                .unwrap_or_else(|e| panic!("{uris:?} refused: {e:?}"));
            let app = config.client(Issuer::Platform, "app").unwrap();
            assert_eq!(
                app.refresh_lifetimes,
                Some(RefreshLifetimes {
                    idle_days: 90,
                    absolute_days: 365
                })
            );
            assert!(app.refresh_outlives_session());
            let lifetimes = config.tokens.refresh_for(app);
            assert_eq!(lifetimes.idle(), Duration::days(90));
            assert_eq!(lifetimes.absolute(), Duration::days(365));
            assert_eq!(config.session_keeping_clients(Issuer::Platform), ["app"]);
            assert_eq!(
                config.session_keeping_clients(Issuer::Staff),
                Vec::<&str>::new()
            );
        }

        // Without them: [tokens]'s, and the session's expiry ends the tokens.
        let config = parse(&refreshing_client(&["weldmail://sso-callback"], "")).unwrap();
        let app = config.client(Issuer::Platform, "app").unwrap();
        assert_eq!(app.refresh_lifetimes, None);
        assert!(!app.refresh_outlives_session());
        let lifetimes = config.tokens.refresh_for(app);
        assert_eq!(lifetimes.idle(), Duration::days(30));
        assert_eq!(lifetimes.absolute(), Duration::days(90));
        assert_eq!(
            config.session_keeping_clients(Issuer::Platform),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn own_refresh_lifetimes_are_for_native_apps_only_and_in_range() {
        let refused = [
            // A web client: its token would sit in a browser's storage.
            (
                refreshing_client(&["https://app.example.com/cb"], NATIVE_LIFETIMES),
                "only for native apps",
            ),
            (
                refreshing_client(
                    &["weldmail://sso-callback", "https://app.example.com/cb"],
                    NATIVE_LIFETIMES,
                ),
                "only for native apps",
            ),
            (
                client(&format!(
                    "issuer = \"platform\"\nid = \"app\"\nkind = \"confidential\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"authorization_code\", \"refresh_token\"]\nredirect_uris = [\"https://rp.example.com/cb\"]\n{NATIVE_LIFETIMES}"
                )),
                "only for native apps",
            ),
            // No refresh tokens to give them to.
            (
                client(&format!(
                    "{PUBLIC}\nredirect_uris = [\"weldmail://sso-callback\"]\n{NATIVE_LIFETIMES}"
                )),
                "need the refresh_token grant",
            ),
            (
                refreshing_client(&["weldmail://sso-callback"], "refresh_idle_days = 90"),
                "go together",
            ),
            (
                refreshing_client(&["weldmail://sso-callback"], "refresh_absolute_days = 90"),
                "go together",
            ),
            (
                refreshing_client(
                    &["weldmail://sso-callback"],
                    "refresh_idle_days = 0\nrefresh_absolute_days = 90",
                ),
                "refresh_idle_days <= refresh_absolute_days <= 365",
            ),
            (
                refreshing_client(
                    &["weldmail://sso-callback"],
                    "refresh_idle_days = 120\nrefresh_absolute_days = 90",
                ),
                "refresh_idle_days <= refresh_absolute_days <= 365",
            ),
            (
                refreshing_client(
                    &["weldmail://sso-callback"],
                    "refresh_idle_days = 90\nrefresh_absolute_days = 366",
                ),
                "refresh_idle_days <= refresh_absolute_days <= 365",
            ),
        ];
        for (text, expected) in refused {
            let message = error_of(&text);
            assert!(message.contains(expected), "{expected:?} not in {message}");
        }
    }

    #[test]
    fn jwks_must_hold_public_signing_keys() {
        let body = |jwks: &str| {
            client(&format!(
                "issuer = \"platform\"\nid = \"svc\"\nkind = \"confidential\"\nauth_method = \"private_key_jwt\"\njwks = {jwks}\ngrant_types = [\"client_credentials\"]"
            ))
        };
        let message = error_of(&body(
            "{ keys = [{ kty = \"EC\", crv = \"P-256\", x = \"a\", y = \"b\", d = \"private-scalar-xyz\" }] }",
        ));
        assert!(message.contains("private key material"), "{message}");
        assert!(!message.contains("private-scalar-xyz"), "{message}");
        assert!(
            error_of(&body("{ keys = [{ kty = \"oct\", k = \"c2VjcmV0\" }] }")).contains("kty")
        );
        assert!(error_of(&body("{ keys = [{ crv = \"P-256\" }] }")).contains("kty"));
        assert!(
            error_of(&body(
                "{ keys = [{ kty = \"RSA\", n = \"a\", e = \"AQAB\", use = \"enc\" }] }"
            ))
            .contains("use must be sig")
        );
        // A JSON string works as well as a table.
        let json = r#"'{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}'"#;
        let config = parse(&body(json)).unwrap();
        assert_eq!(
            config
                .client(Issuer::Platform, "svc")
                .unwrap()
                .jwks
                .as_ref()
                .unwrap()
                .keys[0]["kty"],
            "OKP"
        );
        assert!(error_of(&body("'not json'")).contains("not a JSON Web Key Set"));
    }

    /// A key the server's assertion check would skip is refused at
    /// check-config, not found out when the client's first request fails.
    #[test]
    fn jwks_keys_must_be_ones_the_server_can_verify_with() {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let body = |key: &str| {
            client(&format!(
                "issuer = \"platform\"\nid = \"svc\"\nkind = \"confidential\"\nauth_method = \"private_key_jwt\"\njwks = {{ keys = [{key}] }}\ngrant_types = [\"client_credentials\"]"
            ))
        };
        // RFC 7517 A.1's P-256 key and RFC 8037 A.2's Ed25519 key.
        let ec = |extra: &str| {
            format!(
                "{{ kty = \"EC\", crv = \"P-256\", x = \"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\", y = \"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"{extra} }}"
            )
        };
        let okp = "{ kty = \"OKP\", crv = \"Ed25519\", x = \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\" }";
        let modulus = b64(&[0xc5; 256]);
        let rsa = |n: &str, e: &str| format!("{{ kty = \"RSA\", n = \"{n}\", e = \"{e}\" }}");
        for good in [
            ec(""),
            ec(", alg = \"ES256\", use = \"sig\", kid = \"1\""),
            okp.to_owned(),
            rsa(&modulus, "AQAB"),
            rsa(&format!("AA{modulus}"), "AAEAAQ"),
        ] {
            assert!(parse(&body(&good)).is_ok(), "{good}");
        }
        let short = b64(&[0xc5; 128]);
        let wrong_point = b64(&[1; 32]);
        for (bad, why) in [
            (
                "{ kty = \"EC\", crv = \"P-384\", x = \"AA\", y = \"AA\" }".to_owned(),
                "crv P-256",
            ),
            (
                "{ kty = \"EC\", crv = \"P-256\", x = \"\", y = \"\" }".to_owned(),
                "32 bytes each",
            ),
            (
                "{ kty = \"EC\", crv = \"P-256\", y = \"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\" }".to_owned(),
                "needs x and y",
            ),
            (
                "{ kty = \"EC\", crv = \"P-256\", x = \"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU=\", y = \"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\" }".to_owned(),
                "needs x and y",
            ),
            (
                format!("{{ kty = \"EC\", crv = \"P-256\", x = \"{wrong_point}\", y = \"{wrong_point}\" }}"),
                "not a point on P-256",
            ),
            (ec(", alg = \"RS256\""), "must be ES256"),
            (rsa(&short, "AQAB"), "2048 to 8192 bits"),
            (rsa(&modulus, "Ag"), "odd number"),
            (rsa(&modulus, "AQ"), "odd number"),
            ("{ kty = \"RSA\", e = \"AQAB\" }".to_owned(), "needs n and e"),
            (
                "{ kty = \"OKP\", crv = \"X25519\", x = \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\" }".to_owned(),
                "crv Ed25519",
            ),
            (
                "{ kty = \"OKP\", crv = \"Ed25519\", x = \"AAAA\" }".to_owned(),
                "32 bytes",
            ),
            (
                "{ kty = \"OKP\", crv = \"Ed25519\", x = \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\", alg = \"ES256\" }".to_owned(),
                "must be EdDSA",
            ),
        ] {
            let message = error_of(&body(&bad));
            assert!(message.contains(why), "{bad}: {message}");
        }
    }

    #[test]
    fn duplicate_ids_and_secret_collisions() {
        let web = "issuer = \"platform\"\nid = \"app\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]";
        let text = format!("{}\n[[clients]]\n{web}\n", client(web));
        assert!(error_of(&text).contains("duplicate id"));
        // The same id under the other issuer is a different client.
        let staff = web.replace("platform", "staff");
        assert!(parse(&format!("{}\n[[clients]]\n{staff}\n", client(web))).is_ok());

        // Two secret clients whose ids map to one variable.
        let secret = |issuer: &str, id: &str| {
            format!(
                "[[clients]]\nissuer = \"{issuer}\"\nid = \"{id}\"\nkind = \"confidential\"\nauth_method = \"client_secret_basic\"\ngrant_types = [\"client_credentials\"]\n"
            )
        };
        let env = env_with(&[("WELDID_CLIENT_SECRET_SVC_A", CLIENT_SECRET)]);
        for text in [
            format!(
                "{MINIMAL}\n{}\n{}",
                secret("platform", "svc.a"),
                secret("platform", "svc_a")
            ),
            format!(
                "{MINIMAL}\n{}\n{}",
                secret("platform", "svc-a"),
                secret("staff", "svc-a")
            ),
        ] {
            assert!(
                matches!(parse_with(&text, &env), Err(Error::Config(m)) if m.contains("would share WELDID_CLIENT_SECRET_SVC_A"))
            );
        }
        // A short secret is refused, and not echoed.
        let env = env_with(&[("WELDID_CLIENT_SECRET_SVC_A", "short-secret-xyz")]);
        let text = format!("{MINIMAL}\n{}", secret("platform", "svc-a"));
        match parse_with(&text, &env) {
            Err(Error::Config(message)) => {
                assert!(message.contains("at least 32 characters"), "{message}");
                assert!(!message.contains("short-secret-xyz"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn lifetime_issuer_and_listener_validation() {
        for (text, expected) in [
            (
                format!("{MINIMAL}\n[sessions]\nidle_days = 40\nabsolute_days = 30\n"),
                "sessions",
            ),
            (
                format!("{MINIMAL}\n[sessions]\nidle_days = 0\n"),
                "sessions",
            ),
            (
                format!("{MINIMAL}\n[tokens]\naccess_token_minutes = 0\n"),
                "access_token_minutes",
            ),
            (
                format!("{MINIMAL}\n[tokens]\naccess_token_minutes = 600\n"),
                "access_token_minutes",
            ),
            (
                format!("{MINIMAL}\n[tokens]\nrefresh_idle_days = 100\n"),
                "refresh_idle_days",
            ),
            (
                format!("{MINIMAL}\n[issuers.platform]\npassword_min_length = 6\n"),
                "password_min_length",
            ),
            (
                format!("{MINIMAL}\n[issuers.staff]\npassword_min_length = 300\n"),
                "password_min_length",
            ),
            (
                format!("listen = \"0.0.0.0:9090\"\n{MINIMAL}"),
                "ops_listen",
            ),
            (
                format!("trusted_proxy_hops = 11\n{MINIMAL}"),
                "trusted_proxy_hops",
            ),
        ] {
            let message = error_of(&text);
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        }
    }

    #[test]
    fn branding_passkeys_and_mail_validation() {
        for (text, expected) in [
            (
                format!("{MINIMAL}\n[branding]\naccent = \"red; background: url(x)\"\n"),
                "accent",
            ),
            (
                format!("{MINIMAL}\n[branding]\naccent = \"#12345\"\n"),
                "accent",
            ),
            (
                format!("{MINIMAL}\n[branding]\nproduct_name = \"\"\n"),
                "product_name",
            ),
            (
                format!("{MINIMAL}\n[branding]\nlogo_path = \"../../etc/passwd\"\n"),
                "logo_path",
            ),
            (
                format!("{MINIMAL}\n[passkeys]\nrp_id = \"evil.com\"\n"),
                "rp_id",
            ),
            (
                format!("{MINIMAL}\n[passkeys]\nrp_id = \"ple.com\"\n"),
                "rp_id",
            ),
            (
                format!("{MINIMAL}\n[passkeys]\nrp_id = \"Example.com\"\n"),
                "rp_id",
            ),
            // A bare top-level domain is a public suffix, never registrable.
            (format!("{MINIMAL}\n[passkeys]\nrp_id = \"com\"\n"), "rp_id"),
            // An IP address has no parent domain.
            (
                MINIMAL.replace("auth.example.com", "10.0.0.1")
                    + "\n[passkeys]\nrp_id = \"0.0.1\"\n",
                "rp_id",
            ),
            (
                MINIMAL.replace("WeldSuite <no-reply@example.com>", "no-reply"),
                "mail.from",
            ),
            (
                MINIMAL.replace(
                    "WeldSuite <no-reply@example.com>",
                    "WeldSuite <no-reply@example.com",
                ),
                "mail.from",
            ),
            (
                MINIMAL.replace(
                    "WeldSuite <no-reply@example.com>",
                    "WeldSuite\\r\\nBcc: x@evil.com <no-reply@example.com>",
                ),
                "mail.from",
            ),
        ] {
            let message = error_of(&text);
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        }
        assert!(
            parse(&MINIMAL.replace("WeldSuite <no-reply@example.com>", "no-reply@example.com"))
                .is_ok()
        );
        assert!(
            parse(&format!(
                "{MINIMAL}\n[branding]\naccent = \"#FFF\"\nlogo_path = \"/branding/logo.svg\"\n"
            ))
            .is_ok()
        );
        assert!(
            parse(&format!(
                "{MINIMAL}\n[passkeys]\nrp_id = \"auth.example.com\"\n"
            ))
            .is_ok()
        );
    }

    #[test]
    fn all_problems_are_reported_together() {
        let text = format!(
            "{MINIMAL}\n[tokens]\naccess_token_minutes = 0\n[branding]\naccent = \"nope\"\n"
        );
        let message = parse_with(&text, &HashMap::new())
            .err()
            .map(|e| e.to_string())
            .unwrap();
        assert!(
            message.contains("access_token_minutes")
                && message.contains("accent")
                && message.contains("WELDID_DATABASE_URL"),
            "{message}"
        );
    }

    #[test]
    fn secret_env_var_names() {
        assert_eq!(
            client_secret_env_var("weldsuite-backend"),
            "WELDID_CLIENT_SECRET_WELDSUITE_BACKEND"
        );
        assert_eq!(
            client_secret_env_var("a.b_c-D9"),
            "WELDID_CLIENT_SECRET_A_B_C_D9"
        );
    }

    #[test]
    fn secret_debug_is_redacted() {
        let secret = Secret::new("hunter2-value".to_owned());
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(secret.expose(), "hunter2-value");
    }

    #[test]
    fn registration_is_off_by_default_and_platform_only() {
        let config = parse(MINIMAL).unwrap();
        assert_eq!(config.registration, RegistrationConfig::default());
        assert!(!config.registration.enabled());
        assert!(config.registration_of(Issuer::Platform).is_none());
        assert!(config.registration_of(Issuer::Staff).is_none());

        let config = parse(&format!(
            "{MINIMAL}\n[registration.platform]\ndynamic = true\nunused_days = 7\n"
        ))
        .unwrap();
        let registration = config.registration_of(Issuer::Platform).unwrap();
        assert!(registration.dynamic && !registration.metadata_documents);
        assert_eq!(
            registration.scopes,
            ["openid", "profile", "email", "offline_access"]
        );
        assert_eq!(registration.audience, ["weldsuite-api"]);
        assert_eq!(registration.unused(), Duration::days(7));
        assert!(
            config.registration_of(Issuer::Staff).is_none(),
            "never the staff issuer"
        );

        let message = error_of(&format!(
            "{MINIMAL}\n[registration.staff]\ndynamic = true\n"
        ));
        assert!(message.contains("registration.staff"), "{message}");
        assert!(
            parse(&format!(
                "{MINIMAL}\n[registration.platform]\nregister = true\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn registered_clients_never_reach_the_admin_api() {
        for (table, expected) in [
            ("scopes = []", "at least one scope"),
            (
                "scopes = [\"weldid:users.read\"]",
                "not for registered clients",
            ),
            ("scopes = [\"roles\"]", "not for registered clients"),
            ("scopes = [\"a b\"]", "not a valid scope token"),
            ("audience = [\"weldid-admin\"]", "never get"),
            ("audience = []", "at least one audience"),
            ("unused_days = 0", "unused_days"),
            ("unused_days = 400", "unused_days"),
        ] {
            let message = error_of(&format!(
                "{MINIMAL}\n[registration.platform]\ndynamic = true\n{table}\n"
            ));
            assert!(message.contains(expected), "{table}: {message}");
        }
        let message = error_of(&client(
            "issuer = \"platform\"\nid = \"dcr_mine\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]",
        ));
        assert!(message.contains("registered clients"), "{message}");
    }

    #[test]
    fn resources_are_canonical_urls_matched_exactly_or_under_a_prefix() {
        let config = parse(&format!(
            "{MINIMAL}\n[registration.platform]\nresources = [\"https://mcp.example.com/\", \"https://api.example.com/mcp\", \"https://ws.example.com\"]\n"
        ))
        .unwrap();
        let registration = &config.registration;
        assert!(!registration.enabled(), "resources alone don't register");
        assert_eq!(
            registration.resources,
            [
                "https://mcp.example.com/",
                "https://api.example.com/mcp",
                "https://ws.example.com/"
            ]
        );
        for good in [
            "https://mcp.example.com",
            "https://mcp.example.com/",
            "https://mcp.example.com/workspaces/ws_1/mcp",
            "HTTPS://MCP.example.com/mcp",
            "https://api.example.com/mcp",
            "https://ws.example.com/x",
        ] {
            assert!(registration.allows_resource(good), "{good}");
        }
        for bad in [
            "https://api.example.com/mcp/other",
            "https://api.example.com/mcpx",
            "https://mcp.example.com.evil.com/",
            "https://evil.com/https://mcp.example.com/",
            "http://mcp.example.com/",
            "https://mcp.example.com/mcp#x",
            "https://user@mcp.example.com/",
            "https://mcp.example.com/a/../b",
            "mcp.example.com",
            "urn:weldsuite:api",
            "",
        ] {
            assert!(!registration.allows_resource(bad), "{bad}");
        }
        for bad in [
            "http://mcp.example.com/",
            "https://mcp.example.com/#x",
            "https://MCP.example.com/",
            "mcp",
        ] {
            let message = error_of(&format!(
                "{MINIMAL}\n[registration.platform]\nresources = [\"{bad}\"]\n"
            ));
            assert!(message.contains("resources"), "{bad}: {message}");
        }
    }

    #[test]
    fn tenant_selection_url_is_off_by_default_and_an_https_url() {
        assert_eq!(
            parse(MINIMAL).unwrap().registration.tenant_selection_url,
            None
        );
        let table = |url: &str| {
            format!("{MINIMAL}\n[registration.platform]\ntenant_selection_url = \"{url}\"\n")
        };
        assert_eq!(
            parse(&table("")).unwrap().registration.tenant_selection_url,
            None,
            "empty is off"
        );
        for good in [
            "https://app.example.com/mcp/workspace",
            "https://app.example.com/select?from=weldid",
            "https://app.example.com:8443/select",
            "http://localhost:3000/select",
            "http://127.0.0.1/select",
        ] {
            let config = parse(&table(good)).unwrap();
            assert_eq!(
                config.registration.tenant_selection_url.as_deref(),
                Some(good),
                "{good}"
            );
            assert!(
                !config.registration.enabled(),
                "the step alone doesn't register clients"
            );
        }
        for bad in [
            "http://app.example.com/select",
            "https://app.example.com/select#x",
            "https://user:pw@app.example.com/select",
            "https:/app.example.com/select",
            "https:app.example.com/select",
            "/select",
            "app.example.com/select",
            "javascript:alert(1)",
            "https://app.example.com/a b",
            "https://app.example.com\\\\@evil.com/",
        ] {
            let message = error_of(&table(bad));
            assert!(message.contains("tenant_selection_url"), "{bad}: {message}");
        }
        // There is no staff table to put it in.
        let message = error_of(&format!(
            "{MINIMAL}\n[registration.staff]\ntenant_selection_url = \"https://app.example.com/select\"\n"
        ));
        assert!(message.contains("registration.staff"), "{message}");
    }

    #[test]
    fn dynamic_redirect_uris_are_https_or_loopback_only() {
        for good in [
            "https://claude.ai/api/mcp/auth_callback",
            "http://127.0.0.1/callback",
            "http://localhost:33418/callback",
            "http://[::1]:8080/cb?x=1",
        ] {
            assert!(check_dynamic_redirect_uri(good).is_ok(), "{good}");
        }
        for bad in [
            "weldmail://sso-callback",
            "cursor://anysphere.cursor-mcp/oauth/callback",
            "http://app.example.com/cb",
            "https://*.example.com/cb",
            "https://app.example.com/cb#x",
            "https://user@app.example.com/cb",
            "javascript:alert(1)",
            "",
        ] {
            assert!(check_dynamic_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn new_addresses_are_off_by_default_and_checked() {
        assert_eq!(parse(MINIMAL).unwrap().new_addresses, None);
        let table = |domain: &str, url: &str| {
            format!("{MINIMAL}\n[new_addresses]\ndomain = \"{domain}\"\nurl = \"{url}\"\n")
        };
        let config = parse(&table(
            "mail.example.com",
            "https://app.example.com/addresses/",
        ))
        .unwrap()
        .new_addresses
        .unwrap();
        assert_eq!(config.url, "https://app.example.com/addresses");
        assert!(config.covers("ada@mail.example.com"));
        assert!(!config.covers("ada@example.com"));
        assert!(!config.covers("ada@x.mail.example.com"));
        for (domain, url) in [
            ("", "https://app.example.com/a"),
            ("Example.com", "https://app.example.com/a"),
            ("a@example.com", "https://app.example.com/a"),
            ("example.com", "http://app.example.com/a"),
            ("example.com", "https://user:pass@app.example.com/a"),
            ("example.com", "https://app.example.com/a?b=c"),
            ("example.com", ""),
        ] {
            let message = parse(&table(domain, url)).unwrap_err().to_string();
            assert!(
                message.contains("new_addresses."),
                "{domain} {url}: {message}"
            );
        }
    }

    #[test]
    fn no_client_gets_the_address_apis_audience() {
        // An ID token's `aud` is the client's id, so that is refused as well.
        for text in [
            format!("{MINIMAL}\n[registration.platform]\naudience = [\"weldid-new-addresses\"]\n"),
            format!(
                "{MINIMAL}\n[[clients]]\nissuer = \"platform\"\nid = \"weldid-new-addresses\"\nkind = \"public\"\ngrant_types = [\"authorization_code\"]\nredirect_uris = [\"https://a.example.com/cb\"]\n"
            ),
        ] {
            let message = parse(&text).unwrap_err().to_string();
            assert!(
                message.contains("own calls to the address API"),
                "{message}"
            );
        }
    }
}
