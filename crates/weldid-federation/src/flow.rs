//! The two steps of a federated sign-in: [`Federation::begin`] builds the
//! authorization request, [`Federation::complete`] redeems the code and
//! validates the ID token. What the caller stores in between, and checks at
//! the callback, is in the crate documentation.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::Duration;
use url::Url;
use weldid_core::clock::Clock;
use weldid_core::crypto::{is_valid_pkce_verifier, new_token, pkce_s256, sha256};
use zeroize::Zeroizing;

use crate::apple;
use crate::discovery::{Discovery, DiscoveryCache};
use crate::error::{FederationError, OAuthErrorCode, Result};
use crate::http::{HttpResponse, SafeHttpClient};
use crate::id_token::{self, Checked, Expected};
use crate::jwks::JwksCache;
use crate::provider::{
    MICROSOFT_CONSUMERS_TENANT, ProviderConfig, ProviderKind, WellKnownOrigins, is_loopback_host,
};

/// How long the caller keeps a started sign-in: the state row expires this
/// long after [`Federation::begin`] (rule 6).
pub const STATE_LIFETIME: Duration = Duration::minutes(10);

/// WeldID's client for outside identity providers. Holds the outbound HTTP
/// client and the discovery and key caches; share one per process.
pub struct Federation {
    http: SafeHttpClient,
    clock: Arc<dyn Clock>,
    origins: WellKnownOrigins,
    discovery: DiscoveryCache,
    jwks: JwksCache,
}

impl std::fmt::Debug for Federation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Federation")
            .field("http", &self.http)
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

/// How the provider returns the code to WeldID's callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// A GET to the redirect URI with `code` and `state` in the query.
    Query,
    /// A POST of a form with `code`, `state` (and for Apple, `user`) to the
    /// redirect URI, from the provider's origin: a cross-site POST. Apple
    /// uses it whenever the name or email scope is asked for.
    FormPost,
}

/// The result of [`Federation::begin`].
pub struct AuthorizationStart {
    /// Where to send the browser (a 303 redirect).
    pub url: Url,
    /// The `state` sent to the provider: 256 random bits. Store only
    /// [`state_hash`] of it.
    pub state: String,
    /// What [`Federation::complete`] needs back. Store it on the server,
    /// sealed; never send it to the browser.
    pub pending: PendingAuthorization,
}

impl std::fmt::Debug for AuthorizationStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL carries the state and nonce: show only where it points.
        let mut target = self.url.clone();
        target.set_query(None);
        f.debug_struct("AuthorizationStart")
            .field("url", &target.as_str())
            .field("state", &"<redacted>")
            .field("pending", &self.pending)
            .finish()
    }
}

/// What a started sign-in needs at its callback. The server keeps it (sealed
/// with the master key) on the state row, and hands it back to
/// [`Federation::complete`]. [`Federation::complete`] refuses it for any
/// provider but the one it was started for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuthorization {
    /// The provider the sign-in was started with.
    pub provider_id: String,
    /// The redirect URI sent in the authorization request; the token
    /// request repeats it.
    pub redirect_uri: String,
    /// The nonce sent; the ID token must carry it. 256 random bits.
    pub nonce: String,
    /// The PKCE verifier (S256); its challenge was sent. 256 random bits.
    pub pkce_verifier: String,
    /// How the callback arrives.
    pub response_mode: ResponseMode,
}

impl std::fmt::Debug for PendingAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAuthorization")
            .field("provider_id", &self.provider_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("nonce", &"<redacted>")
            .field("pkce_verifier", &"<redacted>")
            .field("response_mode", &self.response_mode)
            .finish()
    }
}

/// A person, as an outside provider vouched for them in a verified ID token.
///
/// The key of a linked identity is (`provider_id`, `issuer`, `subject`),
/// never the email (rule 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederatedIdentity {
    pub provider_id: String,
    /// The provider's issuer, canonical: Google's always with `https://`;
    /// Microsoft's names the person's tenant
    /// (`https://login.microsoftonline.com/{tid}/v2.0`).
    pub issuer: String,
    /// `sub`: the provider's stable id of the person (for Microsoft and
    /// Apple, specific to WeldID's client id).
    pub subject: String,
    pub email: Option<String>,
    /// True only when the provider is trusted to have verified `email` and
    /// says it did: Google's boolean, Apple's boolean or `"true"`, a generic
    /// provider's literal `true`. Always false for Microsoft, and false when
    /// there is no email.
    pub email_verified: bool,
    /// The provider says `email` isn't verified (`email_verified` false, or
    /// the string `"false"`), or it isn't the authority for the address's
    /// domain (`is_authority_for`: a consumer account at Google or
    /// Microsoft). An SSO connection's `trustEmails` stands in only for a
    /// provider that says nothing, never for this.
    pub email_disputed: bool,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    /// An https URL, when the provider gave one.
    pub picture: Option<String>,
    pub locale: Option<String>,
}

/// What the server stores to find a state row: SHA-256 of the `state`.
/// The state itself is never stored, so a database dump can't finish
/// anyone's sign-in.
pub fn state_hash(state: &str) -> [u8; 32] {
    sha256(state.as_bytes())
}

/// How WeldID authenticates at a provider's token endpoint.
enum ClientAuth {
    /// A public client: `client_id` in the body, PKCE only.
    None,
    /// `client_secret_post`.
    Post,
    /// `client_secret_basic`.
    Basic,
    /// Apple: `client_secret_post` with a freshly signed JWT.
    AppleJwt,
}

impl Federation {
    /// A client using `http` for every outbound request and `clock` for
    /// every time check and cache age.
    pub fn new(http: SafeHttpClient, clock: Arc<dyn Clock>) -> Federation {
        Federation {
            http,
            clock,
            origins: WellKnownOrigins::default(),
            discovery: DiscoveryCache::default(),
            jwks: JwksCache::default(),
        }
    }

    /// Fetches an identity provider's SAML metadata from `url` (https and
    /// a public address only, rule 11; at most the XML reader's limit) and
    /// returns the body of a 200. The caller parses it
    /// ([`crate::saml::parse_idp_metadata`]).
    pub async fn fetch_saml_metadata(&self, url: &url::Url) -> Result<Vec<u8>> {
        let response = self
            .http
            .get_saml_metadata(url, crate::saml::MAX_METADATA_BYTES)
            .await?;
        if response.status != 200 {
            return Err(crate::FederationError::HttpStatus(response.status));
        }
        Ok(response.body)
    }

    /// Points Google, Microsoft and Apple at other origins (a mock identity
    /// provider in tests).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_origins(mut self, origins: WellKnownOrigins) -> Federation {
        self.origins = origins;
        self
    }

    /// Starts a sign-in with `provider`: fetches its discovery document
    /// (cached for an hour) and builds the authorization request with fresh
    /// `state`, `nonce` and PKCE verifier (256 random bits each; PKCE is
    /// always S256, and a provider that publishes PKCE methods without S256
    /// is refused).
    ///
    /// `redirect_uri` is WeldID's callback for this provider, built from
    /// `public_url`, never from the request. `login_hint` (an email the
    /// person typed) is passed on to providers that read it (not Apple) and
    /// dropped when it doesn't look like one.
    pub async fn begin(
        &self,
        provider: &ProviderConfig,
        redirect_uri: &str,
        login_hint: Option<&str>,
    ) -> Result<AuthorizationStart> {
        provider.validate()?;
        check_redirect_uri(redirect_uri)?;
        let authority = provider.authority(&self.origins)?;
        let discovery = self
            .discovery
            .get(&self.http, &authority, self.clock.now())
            .await?;
        if discovery
            .pkce_methods
            .as_ref()
            .is_some_and(|methods| !methods.iter().any(|m| m == "S256"))
        {
            return Err(FederationError::PkceUnsupported);
        }
        let is_apple = matches!(provider.kind, ProviderKind::Apple { .. });
        let scopes = provider.effective_scopes();
        let response_mode = if is_apple && scopes.iter().any(|s| s == "name" || s == "email") {
            ResponseMode::FormPost
        } else {
            ResponseMode::Query
        };
        let state = new_token();
        let nonce = new_token();
        let pkce_verifier = new_token();
        let mut url = discovery.authorization_endpoint.clone();
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &provider.client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", &scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("nonce", &nonce)
                .append_pair("code_challenge", &pkce_s256(&pkce_verifier))
                .append_pair("code_challenge_method", "S256");
            if response_mode == ResponseMode::FormPost {
                query.append_pair("response_mode", "form_post");
            }
            if !is_apple && let Some(hint) = login_hint.filter(|hint| is_login_hint(hint)) {
                query.append_pair("login_hint", hint);
            }
        }
        Ok(AuthorizationStart {
            url,
            state,
            pending: PendingAuthorization {
                provider_id: provider.id.clone(),
                redirect_uri: redirect_uri.to_owned(),
                nonce,
                pkce_verifier,
                response_mode,
            },
        })
    }

    /// The provider's authorization endpoint, from its discovery document
    /// (the cached one, else fetched): what a page whose form starts a
    /// sign-in must allow in its CSP `form-action`, since the start answers
    /// with a redirect there.
    pub async fn authorization_endpoint(&self, provider: &ProviderConfig) -> Result<Url> {
        provider.validate()?;
        let authority = provider.authority(&self.origins)?;
        let discovery = self
            .discovery
            .get(&self.http, &authority, self.clock.now())
            .await?;
        Ok(discovery.authorization_endpoint.clone())
    }

    /// Finishes a sign-in: redeems `code` at the provider's token endpoint
    /// (with the PKCE verifier and the client authentication the provider
    /// needs), then validates the ID token (rule 7: see `id_token`) and
    /// returns the identity it names.
    ///
    /// Call it only after the state row was found by [`state_hash`],
    /// consumed, and checked against the browser and the provider (see the
    /// crate documentation). It refuses a `pending` started for another
    /// provider.
    pub async fn complete(
        &self,
        provider: &ProviderConfig,
        pending: &PendingAuthorization,
        code: &str,
    ) -> Result<FederatedIdentity> {
        provider.validate()?;
        if pending.provider_id != provider.id {
            return Err(FederationError::ProviderMismatch);
        }
        if code.is_empty() || code.len() > 4096 || !code.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(FederationError::InvalidCode);
        }
        if pending.nonce.is_empty()
            || !is_valid_pkce_verifier(&pending.pkce_verifier)
            || check_redirect_uri(&pending.redirect_uri).is_err()
        {
            return Err(FederationError::InvalidPending);
        }
        let authority = provider.authority(&self.origins)?;
        let discovery = self
            .discovery
            .get(&self.http, &authority, self.clock.now())
            .await?;
        let token = self.redeem(provider, &discovery, pending, code).await?;
        let header = id_token::parse_header(&token)?;
        let key = self
            .jwks
            .key_for(
                &self.http,
                &discovery.jwks_uri,
                header.kid.as_deref(),
                header.alg,
                self.clock.now(),
            )
            .await?;
        let claims = id_token::verify_signature(&token, &key, header.alg)?;
        let checked = id_token::check_claims(
            &claims,
            &Expected {
                issuer: &authority.issuer,
                client_id: &provider.client_id,
                nonce: &pending.nonce,
                now: self.clock.now(),
            },
        )?;
        Ok(identity(provider, &claims, checked))
    }

    /// The authorization code grant; returns the ID token. The access token
    /// (and any refresh token) in the response is dropped unread.
    async fn redeem(
        &self,
        provider: &ProviderConfig,
        discovery: &Discovery,
        pending: &PendingAuthorization,
        code: &str,
    ) -> Result<String> {
        let auth = client_auth(provider, discovery)?;
        let apple_secret: Option<Zeroizing<String>> = match &provider.kind {
            ProviderKind::Apple {
                team_id,
                key_id,
                private_key_pem,
            } => Some(apple::client_secret(
                team_id,
                key_id,
                &provider.client_id,
                &self.origins.apple,
                private_key_pem,
                self.clock.now(),
            )?),
            _ => None,
        };
        let secret = provider
            .client_secret
            .as_ref()
            .map(weldid_core::config::Secret::expose);
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &pending.redirect_uri),
            ("code_verifier", &pending.pkce_verifier),
        ];
        let mut basic = None;
        match auth {
            ClientAuth::None => form.push(("client_id", &provider.client_id)),
            ClientAuth::Post => {
                form.push(("client_id", &provider.client_id));
                form.push(("client_secret", secret.unwrap_or_default()));
            }
            ClientAuth::Basic => {
                basic = Some((provider.client_id.as_str(), secret.unwrap_or_default()));
            }
            ClientAuth::AppleJwt => {
                form.push(("client_id", &provider.client_id));
                form.push((
                    "client_secret",
                    apple_secret.as_ref().map_or("", |s| s.as_str()),
                ));
            }
        }
        let response = self
            .http
            .post_form(&discovery.token_endpoint, &form, basic)
            .await?;
        id_token_from(&response)
    }
}

/// Google and Microsoft document `client_secret_post`; Apple takes only
/// that, with its JWT; a generic provider gets what its discovery document
/// lists (`client_secret_basic` when it lists nothing, the specification's
/// default), or nothing at all for a public client.
fn client_auth(provider: &ProviderConfig, discovery: &Discovery) -> Result<ClientAuth> {
    match (&provider.kind, &provider.client_secret) {
        (ProviderKind::Apple { .. }, _) => Ok(ClientAuth::AppleJwt),
        (_, None) => Ok(ClientAuth::None),
        (ProviderKind::Google | ProviderKind::Microsoft { .. }, Some(_)) => Ok(ClientAuth::Post),
        (ProviderKind::GenericOidc { .. }, Some(_)) => match &discovery.token_auth_methods {
            None => Ok(ClientAuth::Basic),
            Some(methods) if methods.iter().any(|m| m == "client_secret_basic") => {
                Ok(ClientAuth::Basic)
            }
            Some(methods) if methods.iter().any(|m| m == "client_secret_post") => {
                Ok(ClientAuth::Post)
            }
            Some(_) => Err(FederationError::UnsupportedClientAuth),
        },
    }
}

/// The `id_token` of a token response; a refusal becomes its sanitized
/// OAuth error code.
pub(crate) fn id_token_from(response: &HttpResponse) -> Result<String> {
    match response.status {
        200 => {
            let body: Map<String, Value> = serde_json::from_slice(&response.body)
                .map_err(|_| FederationError::InvalidTokenResponse)?;
            match body.get("id_token") {
                Some(Value::String(token)) => Ok(token.clone()),
                _ => Err(FederationError::InvalidTokenResponse),
            }
        }
        400 | 401 => {
            let body: Option<Map<String, Value>> = serde_json::from_slice(&response.body).ok();
            let code = body
                .as_ref()
                .and_then(|body| body.get("error"))
                .and_then(Value::as_str);
            Err(FederationError::TokenRefused(OAuthErrorCode::sanitize(
                code,
            )))
        }
        status => Err(FederationError::HttpStatus(status)),
    }
}

/// WeldID's callback URI: absolute, https (http only on a loopback host),
/// no credentials, no fragment.
fn check_redirect_uri(redirect_uri: &str) -> Result<()> {
    let url = Url::parse(redirect_uri).map_err(|_| FederationError::InvalidRedirectUri)?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => url.host().is_some_and(|host| is_loopback_host(&host)),
        _ => false,
    };
    if !scheme_ok
        || redirect_uri.len() > 2048
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(FederationError::InvalidRedirectUri);
    }
    Ok(())
}

/// An email-shaped hint: 3 to 320 bytes, an `@`, no whitespace or control
/// characters.
fn is_login_hint(hint: &str) -> bool {
    (3..=320).contains(&hint.len())
        && hint.contains('@')
        && !hint.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn identity(
    provider: &ProviderConfig,
    claims: &Map<String, Value>,
    checked: Checked,
) -> FederatedIdentity {
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .and_then(email_text);
    let claim = claims.get("email_verified");
    let authority = email
        .as_deref()
        .is_some_and(|email| is_authority_for(&provider.kind, email, claims.get("hd")));
    let email_verified = authority && email_verified(&provider.kind, claim);
    let email_disputed = email.is_some() && (!authority || says_unverified(claim));
    let text = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .and_then(|value| profile_text(value, 256))
    };
    FederatedIdentity {
        provider_id: provider.id.clone(),
        issuer: checked.issuer,
        subject: checked.subject,
        email,
        email_verified,
        email_disputed,
        name: text("name"),
        given_name: text("given_name"),
        family_name: text("family_name"),
        picture: claims
            .get("picture")
            .and_then(Value::as_str)
            .and_then(picture_url),
        locale: claims
            .get("locale")
            .and_then(Value::as_str)
            .filter(|l| {
                (1..=35).contains(&l.len())
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .map(str::to_owned),
    }
}

/// Whether the provider is the authority for the domain of `email`, so that
/// its `email_verified` says the person holds the mailbox now, not that
/// someone once proved it (a former employee's consumer account made with
/// the work address, an address that has since changed hands).
///
/// - Google: its own consumer domains, or the Workspace domain it names in
///   `hd` when that is the address's domain.
/// - Apple: its own domains and the private relay.
/// - An SSO connection's IdP (generic OIDC): its organisation's domains,
///   which the domain rule checks, unless it is a provider anyone can sign
///   up to. Google's issuer gets Google's rule, so only the Workspace
///   accounts `hd` names; Microsoft's tenant of personal accounts is the
///   authority for nothing (any address, proven once).
/// - Microsoft (social): as `email_verified` says, which is never.
///
/// An address the provider isn't the authority for is proven by a code to
/// it, as an unverified one is.
fn is_authority_for(kind: &ProviderKind, email: &str, hd: Option<&Value>) -> bool {
    let domain = email
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_ascii_lowercase())
        .unwrap_or_default();
    let google = || {
        matches!(domain.as_str(), "gmail.com" | "googlemail.com")
            || hd
                .and_then(Value::as_str)
                .is_some_and(|hd| hd.eq_ignore_ascii_case(&domain))
    };
    match kind {
        ProviderKind::Google => google(),
        ProviderKind::Apple { .. } => matches!(
            domain.as_str(),
            "privaterelay.appleid.com" | "icloud.com" | "me.com" | "mac.com"
        ),
        ProviderKind::Microsoft { .. } => true,
        ProviderKind::GenericOidc { issuer } => {
            let issuer = issuer.trim_end_matches('/');
            if issuer.eq_ignore_ascii_case(GOOGLE_ISSUER)
                || issuer.eq_ignore_ascii_case("accounts.google.com")
            {
                google()
            } else {
                !issuer.eq_ignore_ascii_case(&format!(
                    "https://login.microsoftonline.com/{MICROSOFT_CONSUMERS_TENANT}/v2.0"
                ))
            }
        }
    }
}

/// Google's issuer (and an SSO connection's, when it points there).
const GOOGLE_ISSUER: &str = "https://accounts.google.com";

/// The provider's word that the address is not verified: a JSON `false`,
/// or the string `"false"` (Apple has sent strings).
fn says_unverified(claim: Option<&Value>) -> bool {
    match claim {
        Some(Value::Bool(verified)) => !*verified,
        Some(Value::String(verified)) => verified.eq_ignore_ascii_case("false"),
        _ => false,
    }
}

/// How far each provider's `email_verified` is trusted. WeldID never links
/// accounts by email (rule 6); this flag only says whether the provider
/// stands behind the address, for the server's own decisions (offering to
/// sign in to the existing account first, prefilling a sign-up).
fn email_verified(kind: &ProviderKind, claim: Option<&Value>) -> bool {
    match kind {
        // Google: a JSON boolean, for addresses Google has verified.
        // Generic OIDC: only a literal JSON `true`. A string, a number or a
        // missing claim is not a statement WeldID relies on.
        ProviderKind::Google | ProviderKind::GenericOidc { .. } => {
            matches!(claim, Some(Value::Bool(true)))
        }
        // Apple: a boolean, or the string "true"/"false" (Apple has sent
        // both). Private relay addresses (`…@privaterelay.appleid.com`) are
        // real, verified forwarding addresses and count the same.
        ProviderKind::Apple { .. } => match claim {
            Some(Value::Bool(verified)) => *verified,
            Some(Value::String(verified)) => verified == "true",
            _ => false,
        },
        // Microsoft: `email` is whatever was typed into the directory (by a
        // tenant admin, for any address) and no claim reliably says it was
        // verified, so it is never trusted (the "nOAuth" takeover).
        ProviderKind::Microsoft { .. } => false,
    }
}

/// An email-shaped claim, trimmed: 3 to 320 bytes, an `@` that is neither
/// first nor last, no whitespace or control characters. Normalising it is
/// the server's job (`weldid_core::email`).
fn email_text(value: &str) -> Option<String> {
    let value = value.trim();
    let at = value.rfind('@')?;
    ((3..=320).contains(&value.len())
        && at > 0
        && at + 1 < value.len()
        && !value.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then(|| value.to_owned())
}

/// A display text from a provider: trimmed, 1 to `max` characters, no
/// control characters; anything else is dropped (not an error).
pub(crate) fn profile_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.chars().count() <= max && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}

/// A picture URL: https, at most 2048 bytes.
fn picture_url(value: &str) -> Option<String> {
    (value.len() <= 2048 && Url::parse(value).is_ok_and(|url| url.scheme() == "https"))
        .then(|| value.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::provider::MicrosoftTenant;

    fn kind(name: &str) -> ProviderKind {
        match name {
            "google" => ProviderKind::Google,
            "microsoft" => ProviderKind::Microsoft {
                tenant: MicrosoftTenant::Common,
            },
            "apple" => ProviderKind::Apple {
                team_id: "TEAM000000".to_owned(),
                key_id: "KEY0000000".to_owned(),
                private_key_pem: weldid_core::config::Secret::new(String::new()),
            },
            _ => ProviderKind::GenericOidc {
                issuer: "https://idp.example.com".to_owned(),
            },
        }
    }

    #[test]
    fn rule_06_email_verified_per_provider() {
        for (provider, claim, verified) in [
            ("google", json!(true), true),
            ("google", json!("true"), false),
            ("google", json!(false), false),
            ("apple", json!(true), true),
            ("apple", json!("true"), true),
            ("apple", json!("false"), false),
            ("apple", json!(false), false),
            ("apple", json!(1), false),
            ("microsoft", json!(true), false),
            ("microsoft", json!("true"), false),
            ("generic", json!(true), true),
            ("generic", json!("true"), false),
            ("generic", json!(1), false),
        ] {
            assert_eq!(
                email_verified(&kind(provider), Some(&claim)),
                verified,
                "{provider} {claim}"
            );
            assert!(!email_verified(&kind(provider), None), "{provider} missing");
        }
    }

    /// Rule 6: Google and Apple speak for the domains they host. Any other
    /// address may be one someone proved once (a former employee's consumer
    /// account), so it is proven by a code instead.
    #[test]
    fn google_and_apple_vouch_only_for_domains_they_host() {
        let hd = |domain: &str| json!(domain);
        for (provider, email, hosted, expected) in [
            ("google", "ada@gmail.com", None, true),
            ("google", "Ada@GoogleMail.com", None, true),
            ("google", "ada@corp.example", Some(hd("corp.example")), true),
            ("google", "ada@corp.example", Some(hd("CORP.example")), true),
            ("google", "ada@corp.example", None, false),
            (
                "google",
                "ada@corp.example",
                Some(hd("other.example")),
                false,
            ),
            (
                "google",
                "ada@sub.corp.example",
                Some(hd("corp.example")),
                false,
            ),
            ("google", "ada@corp.example", Some(json!(true)), false),
            ("apple", "x1@privaterelay.appleid.com", None, true),
            ("apple", "ada@icloud.com", None, true),
            ("apple", "ada@me.com", None, true),
            ("apple", "ada@mac.com", None, true),
            ("apple", "ada@corp.example", None, false),
            ("apple", "ada@gmail.com", None, false),
            ("generic", "ada@corp.example", None, true),
        ] {
            assert_eq!(
                is_authority_for(&kind(provider), email, hosted.as_ref()),
                expected,
                "{provider} {email} {hosted:?}"
            );
        }
    }

    /// An SSO connection pointed at a provider anyone can sign up to
    /// doesn't vouch for its organisation's addresses: anyone with a
    /// consumer Google account made with `ceo@corp.example` would get
    /// `email_verified: true` with no `hd`.
    #[test]
    fn sso_issuers_anyone_can_join_vouch_only_as_their_owners_do() {
        let generic = |issuer: &str| ProviderKind::GenericOidc {
            issuer: issuer.to_owned(),
        };
        let corp = Some(json!("corp.example"));
        let consumers =
            format!("https://login.microsoftonline.com/{MICROSOFT_CONSUMERS_TENANT}/v2.0");
        for (issuer, hosted, expected) in [
            ("https://accounts.google.com", None, false),
            ("https://accounts.google.com/", None, false),
            ("accounts.google.com", None, false),
            ("https://accounts.google.com", corp.clone(), true),
            (consumers.as_str(), None, false),
            (consumers.as_str(), corp.clone(), false),
            (
                "https://login.microsoftonline.com/0e2c4a4f-1111-2222-3333-444455556666/v2.0",
                None,
                true,
            ),
            ("https://idp.corp.example", None, true),
        ] {
            assert_eq!(
                is_authority_for(&generic(issuer), "ceo@corp.example", hosted.as_ref()),
                expected,
                "{issuer} {hosted:?}"
            );
        }
    }

    /// Only an explicit "not verified" disputes the address; a missing or
    /// unreadable claim says nothing.
    #[test]
    fn only_an_explicit_false_says_unverified() {
        for (claim, unverified) in [
            (Some(json!(false)), true),
            (Some(json!("false")), true),
            (Some(json!("FALSE")), true),
            (Some(json!(true)), false),
            (Some(json!("true")), false),
            (Some(json!(null)), false),
            (Some(json!(0)), false),
            (None, false),
        ] {
            assert_eq!(says_unverified(claim.as_ref()), unverified, "{claim:?}");
        }
    }

    #[test]
    fn emails_and_profile_texts_are_bounded() {
        assert_eq!(
            email_text(" ada@example.com "),
            Some("ada@example.com".to_owned())
        );
        for bad in [
            "",
            "@",
            "a@",
            "@b",
            "no-at",
            "a b@example.com",
            "a@ex\u{7}ample.com",
        ] {
            assert_eq!(email_text(bad), None, "{bad:?}");
        }
        assert_eq!(email_text(&format!("{}@x.com", "a".repeat(320))), None);
        assert_eq!(profile_text("  Ada  ", 10), Some("Ada".to_owned()));
        assert_eq!(profile_text("Ada\u{0}", 10), None);
        assert_eq!(profile_text(&"a".repeat(11), 10), None);
        assert_eq!(
            picture_url("https://example.com/a.png"),
            Some("https://example.com/a.png".to_owned())
        );
        assert_eq!(picture_url("http://example.com/a.png"), None);
        assert_eq!(picture_url("javascript:alert(1)"), None);
    }

    #[test]
    fn redirect_uris_must_be_https_or_loopback() {
        for (uri, ok) in [
            ("https://auth.example.com/federation/google/callback", true),
            ("http://localhost:8080/federation/google/callback", true),
            ("http://127.0.0.1/cb", true),
            ("http://auth.example.com/cb", false),
            ("https://auth.example.com/cb#x", false),
            ("https://user@auth.example.com/cb", false),
            ("/relative", false),
        ] {
            assert_eq!(check_redirect_uri(uri).is_ok(), ok, "{uri}");
        }
    }

    #[test]
    fn token_responses() {
        let ok = HttpResponse {
            status: 200,
            body: br#"{"access_token":"at","id_token":"a.b.c"}"#.to_vec(),
        };
        assert_eq!(id_token_from(&ok), Ok("a.b.c".to_owned()));
        let refused = HttpResponse {
            status: 400,
            body: br#"{"error":"invalid_grant","error_description":"code a1b2 was used"}"#.to_vec(),
        };
        assert_eq!(
            id_token_from(&refused),
            Err(FederationError::TokenRefused(OAuthErrorCode::sanitize(
                Some("invalid_grant")
            )))
        );
        let no_id_token = HttpResponse {
            status: 200,
            body: br#"{"access_token":"at"}"#.to_vec(),
        };
        assert_eq!(
            id_token_from(&no_id_token),
            Err(FederationError::InvalidTokenResponse)
        );
        let redirect = HttpResponse {
            status: 302,
            body: Vec::new(),
        };
        assert_eq!(
            id_token_from(&redirect),
            Err(FederationError::HttpStatus(302))
        );
    }

    #[test]
    fn state_hash_is_sha256_of_the_state() {
        assert_eq!(state_hash("abc"), sha256(b"abc"));
    }
}
