//! The metadata of a client WeldID doesn't know from its config: an RFC 7591
//! registration request (`P/register`) or a client ID metadata document
//! (draft-ietf-oauth-client-id-metadata-document, an `https://` client id).
//! One parser for both, so both get the same rules (ARCHITECTURE.md,
//! "Registered clients"; rules 9 and 17):
//!
//! - a JSON object of at most [`MAX_METADATA_BYTES`];
//! - a registration is a public client only: `token_endpoint_auth_method`
//!   absent (read as `none`, which the answer states) or `none`, and no
//!   `jwks` or `jwks_uri`. A metadata document may also name
//!   `private_key_jwt` ([`TokenEndpointAuth::PrivateKeyJwt`]) with a
//!   `jwks_uri` on the document's own origin ([`is_same_origin_jwks_uri`]):
//!   whoever serves the document serves its keys, so the keys can't say
//!   more about the client than its document. `token_endpoint_auth_signing_alg`,
//!   if named, is ES256, RS256 or `EdDSA`, and
//!   `token_endpoint_auth_methods_supported`, if present, an array of
//!   strings, of which only `none` matters (the client may also come
//!   without an assertion, PKCE only). Inline `jwks` stays refused: a
//!   document names its keys by URL;
//! - `grant_types` `authorization_code` (required) and `refresh_token`
//!   only, `response_types` `code` only. An extension grant type (an
//!   absolute URI, RFC 6749 section 4.5, such as the
//!   `urn:ietf:params:oauth:grant-type:jwt-bearer` in Claude's metadata
//!   document) is not granted and otherwise ignored: the server may grant
//!   less than asked (RFC 7591 section 3.2.1), and the answer to a
//!   registration lists only what was granted. The core grants WeldID never
//!   gives such a client (`implicit`, `password`, `client_credentials`) are
//!   still refused;
//! - `redirect_uris`: 1 to [`MAX_REDIRECT_URIS`], each `https` or `http` to
//!   a loopback host, exact strings with no wildcard or fragment, never a
//!   custom scheme ([`check_dynamic_redirect_uri`]), never WeldID's own origin;
//! - `client_name` required, one line of visible characters;
//! - `client_uri`, `logo_uri`, `policy_uri`, `tos_uri`: https URLs, stored
//!   and echoed, never fetched and never shown;
//! - `scope`: only scopes of the allow-list; without one, all of it;
//! - what WeldID would have to fetch, encrypt or trust (`jwks` and
//!   `jwks_uri` but as above, `request_uris`, `sector_identifier_uri`,
//!   logout URIs, encryption
//!   algorithms, software statements, `DPoP`, mutual TLS) is refused; anything else
//!   unknown is ignored (RFC 7591 section 2), language-tagged names too;
//! - a metadata document's `client_id` must equal its URL exactly, and it
//!   carries no `client_secret`.

use serde_json::{Map, Value};
use url::{Host, Url};

use crate::config::{GrantType, IdTokenAlg, check_dynamic_redirect_uri, is_scope_token};

/// The largest registration request or metadata document read.
pub const MAX_METADATA_BYTES: usize = 8 * 1024;
/// The most redirect URIs a client may name.
pub const MAX_REDIRECT_URIS: usize = 10;
/// The longest `client_name`, in characters.
pub const MAX_CLIENT_NAME_CHARS: usize = 100;
/// The longest URL field.
pub const MAX_URL_LEN: usize = 2000;
/// The longest `software_id` / `software_version`.
const MAX_SOFTWARE_TEXT: usize = 200;
/// The longest `scope`.
const MAX_SCOPE_LEN: usize = 1000;

/// Where the metadata comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source<'a> {
    /// An RFC 7591 registration request: `client_id` is ignored (WeldID
    /// makes one).
    Registration,
    /// A client ID metadata document fetched from `url`, which must be its
    /// `client_id`.
    Document { url: &'a str },
}

/// Why metadata is refused: the RFC 7591 error code and a fixed
/// description (never an echo of the input).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("invalid_redirect_uri: {0}")]
    InvalidRedirectUri(&'static str),
    #[error("invalid_client_metadata: {0}")]
    InvalidClientMetadata(&'static str),
    #[error("invalid_software_statement")]
    InvalidSoftwareStatement,
}

impl MetadataError {
    /// The RFC 7591 section 3.2.2 error code.
    pub fn code(self) -> &'static str {
        match self {
            MetadataError::InvalidRedirectUri(_) => "invalid_redirect_uri",
            MetadataError::InvalidClientMetadata(_) => "invalid_client_metadata",
            MetadataError::InvalidSoftwareStatement => "invalid_software_statement",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            MetadataError::InvalidRedirectUri(text)
            | MetadataError::InvalidClientMetadata(text) => text,
            MetadataError::InvalidSoftwareStatement => "Software statements are not supported.",
        }
    }
}

/// `application_type` (OIDC Registration): informational here, since the
/// redirect URI rules are the same for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationType {
    Web,
    Native,
}

impl ApplicationType {
    pub fn as_str(self) -> &'static str {
        match self {
            ApplicationType::Web => "web",
            ApplicationType::Native => "native",
        }
    }

    pub fn parse(value: &str) -> Option<ApplicationType> {
        match value {
            "web" => Some(ApplicationType::Web),
            "native" => Some(ApplicationType::Native),
            _ => None,
        }
    }
}

/// The algorithms of a client assertion (`private_key_jwt`): the ones
/// WeldID verifies (discovery's
/// `token_endpoint_auth_signing_alg_values_supported`), never `none` or HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionAlg {
    ES256,
    RS256,
    EdDSA,
}

impl AssertionAlg {
    /// The JOSE `alg` value.
    pub fn as_str(self) -> &'static str {
        match self {
            AssertionAlg::ES256 => "ES256",
            AssertionAlg::RS256 => "RS256",
            AssertionAlg::EdDSA => "EdDSA",
        }
    }

    pub fn parse(value: &str) -> Option<AssertionAlg> {
        match value {
            "ES256" => Some(AssertionAlg::ES256),
            "RS256" => Some(AssertionAlg::RS256),
            "EdDSA" => Some(AssertionAlg::EdDSA),
            _ => None,
        }
    }
}

/// How the client authenticates at the token and revocation endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenEndpointAuth {
    /// `none`: a public client, whose codes PKCE protects. Every
    /// registration, and a metadata document that names no other method.
    None,
    /// `private_key_jwt` (RFC 7523), a metadata document only: assertions
    /// signed with a key of the JWK Set at `jwks_uri`.
    PrivateKeyJwt {
        /// An `https://` URL in canonical form on the document's own origin
        /// ([`is_same_origin_jwks_uri`]).
        jwks_uri: String,
        /// `token_endpoint_auth_signing_alg`: when named, the only algorithm
        /// its assertions may use.
        signing_alg: Option<AssertionAlg>,
        /// `none` is in `token_endpoint_auth_methods_supported`: a request
        /// without an assertion is a public client's PKCE-only exchange.
        /// Without it, every token and revocation request needs one.
        none_supported: bool,
    },
}

/// Checked metadata, ready to register or to build a client from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadata {
    /// Trimmed, inner whitespace collapsed.
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    /// `authorization_code`, and `refresh_token` when asked for.
    pub grant_types: Vec<GrantType>,
    /// What the client may ask for: its `scope` (each in the allow-list),
    /// or the whole allow-list.
    pub scopes: Vec<String>,
    pub application_type: ApplicationType,
    pub id_token_alg: IdTokenAlg,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub software_id: Option<String>,
    pub software_version: Option<String>,
    /// Always [`TokenEndpointAuth::None`] for a registration.
    pub token_endpoint_auth: TokenEndpointAuth,
}

/// Members whose presence is refused: WeldID would have to fetch, encrypt
/// or trust something it doesn't. (`jwks` and `jwks_uri`:
/// [`token_endpoint_auth`].)
const REFUSED: &[(&str, &str)] = &[
    (
        "sector_identifier_uri",
        "sector_identifier_uri is not supported.",
    ),
    ("request_uris", "request_uris is not supported."),
    ("initiate_login_uri", "initiate_login_uri is not supported."),
    (
        "frontchannel_logout_uri",
        "Front-channel logout is not supported.",
    ),
    (
        "backchannel_logout_uri",
        "Back-channel logout is not supported.",
    ),
    (
        "post_logout_redirect_uris",
        "post_logout_redirect_uris is not supported for registered clients.",
    ),
    (
        "userinfo_signed_response_alg",
        "Signed userinfo responses are not supported.",
    ),
    (
        "id_token_encrypted_response_alg",
        "Encrypted ID tokens are not supported.",
    ),
    (
        "id_token_encrypted_response_enc",
        "Encrypted ID tokens are not supported.",
    ),
    (
        "userinfo_encrypted_response_alg",
        "Encrypted userinfo responses are not supported.",
    ),
    (
        "userinfo_encrypted_response_enc",
        "Encrypted userinfo responses are not supported.",
    ),
    (
        "request_object_signing_alg",
        "Request objects are not supported.",
    ),
    (
        "request_object_encryption_alg",
        "Request objects are not supported.",
    ),
    (
        "request_object_encryption_enc",
        "Request objects are not supported.",
    ),
    (
        "authorization_signed_response_alg",
        "JWT-secured authorization responses are not supported.",
    ),
    (
        "authorization_encrypted_response_alg",
        "JWT-secured authorization responses are not supported.",
    ),
    (
        "authorization_encrypted_response_enc",
        "JWT-secured authorization responses are not supported.",
    ),
    ("tls_client_auth_subject_dn", "Mutual TLS is not supported."),
    ("tls_client_auth_san_dns", "Mutual TLS is not supported."),
    ("tls_client_auth_san_uri", "Mutual TLS is not supported."),
    ("tls_client_auth_san_ip", "Mutual TLS is not supported."),
    ("tls_client_auth_san_email", "Mutual TLS is not supported."),
];

/// Members that may be absent or `false`, never `true`.
const NEVER_TRUE: &[(&str, &str)] = &[
    ("dpop_bound_access_tokens", "DPoP is not supported."),
    (
        "tls_client_certificate_bound_access_tokens",
        "Mutual TLS is not supported.",
    ),
    (
        "require_pushed_authorization_requests",
        "Pushed authorization requests are not supported.",
    ),
    (
        "require_signed_request_object",
        "Request objects are not supported.",
    ),
];

/// Zero-width, joiners and bidirectional controls: they let a name look
/// like another (`WeldSuite` with an invisible character, or text that
/// renders backwards).
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
        | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}')
}

fn invalid(text: &'static str) -> MetadataError {
    MetadataError::InvalidClientMetadata(text)
}

/// A member, with `null` read as absent.
fn member<'m>(map: &'m Map<String, Value>, name: &str) -> Option<&'m Value> {
    map.get(name).filter(|value| !value.is_null())
}

fn text<'m>(
    map: &'m Map<String, Value>,
    name: &str,
    wrong_type: &'static str,
) -> Result<Option<&'m str>, MetadataError> {
    match member(map, name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(invalid(wrong_type)),
    }
}

fn strings<'m>(
    map: &'m Map<String, Value>,
    name: &str,
    wrong_type: &'static str,
) -> Result<Option<Vec<&'m str>>, MetadataError> {
    match member(map, name) {
        None => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().ok_or_else(|| invalid(wrong_type)))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(invalid(wrong_type)),
    }
}

/// An https URL to store and echo (never fetched, never shown).
fn https_url(
    map: &Map<String, Value>,
    name: &str,
    refused: &'static str,
) -> Result<Option<String>, MetadataError> {
    let Some(value) = text(map, name, refused)? else {
        return Ok(None);
    };
    let ok = value.len() <= MAX_URL_LEN
        && value.starts_with("https://")
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        && Url::parse(value).is_ok_and(|url| {
            url.username().is_empty() && url.password().is_none() && url.host().is_some()
        });
    if ok {
        Ok(Some(value.to_owned()))
    } else {
        Err(invalid(refused))
    }
}

fn short_text(
    map: &Map<String, Value>,
    name: &str,
    refused: &'static str,
) -> Result<Option<String>, MetadataError> {
    match text(map, name, refused)? {
        None => Ok(None),
        Some(value)
            if !value.is_empty()
                && value.chars().count() <= MAX_SOFTWARE_TEXT
                && !value.chars().any(|c| c.is_control() || is_invisible(c)) =>
        {
            Ok(Some(value.to_owned()))
        }
        Some(_) => Err(invalid(refused)),
    }
}

/// The name shown on the consent and connected-apps pages: one line, no
/// control or invisible characters, inner whitespace collapsed.
fn client_name(map: &Map<String, Value>) -> Result<String, MetadataError> {
    const REFUSED_NAME: &str = "client_name is required: 1 to 100 visible characters on one line.";
    let raw = text(map, "client_name", REFUSED_NAME)?.ok_or(invalid(REFUSED_NAME))?;
    if raw.chars().any(|c| c.is_control() || is_invisible(c)) {
        return Err(invalid(REFUSED_NAME));
    }
    let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let length = name.chars().count();
    if length == 0 || length > MAX_CLIENT_NAME_CHARS {
        return Err(invalid(REFUSED_NAME));
    }
    Ok(name)
}

fn redirect_uris(
    map: &Map<String, Value>,
    forbidden_origin: Option<&str>,
) -> Result<Vec<String>, MetadataError> {
    const REQUIRED: &str = "redirect_uris is required: 1 to 10 URIs.";
    let uris = strings(map, "redirect_uris", REQUIRED)
        .map_err(|_| MetadataError::InvalidRedirectUri(REQUIRED))?
        .ok_or(MetadataError::InvalidRedirectUri(REQUIRED))?;
    if uris.is_empty() || uris.len() > MAX_REDIRECT_URIS {
        return Err(MetadataError::InvalidRedirectUri(REQUIRED));
    }
    let mut checked: Vec<String> = Vec::new();
    for uri in uris {
        check_dynamic_redirect_uri(uri).map_err(|_| {
            MetadataError::InvalidRedirectUri(
                "A redirect URI must be https, or http to 127.0.0.1, [::1] or localhost: an exact URI without wildcards, fragments or credentials. Custom schemes are not allowed.",
            )
        })?;
        let origin = Url::parse(uri)
            .ok()
            .map(|url| url.origin().ascii_serialization());
        if origin.is_some_and(|origin| {
            forbidden_origin.is_some_and(|forbidden| origin.eq_ignore_ascii_case(forbidden))
        }) {
            return Err(MetadataError::InvalidRedirectUri(
                "A redirect URI must not point at this server.",
            ));
        }
        if !checked.iter().any(|known| known == uri) {
            checked.push(uri.to_owned());
        }
    }
    Ok(checked)
}

/// An extension grant type: an absolute URI (RFC 6749 section 4.5), never
/// one of RFC 6749's own names, which have no scheme.
fn is_extension_grant_type(name: &str) -> bool {
    name.contains(':') && Url::parse(name).is_ok()
}

fn grant_types(map: &Map<String, Value>) -> Result<Vec<GrantType>, MetadataError> {
    const ONLY: &str = "grant_types may hold authorization_code and refresh_token only, and must hold authorization_code.";
    let Some(names) = strings(map, "grant_types", ONLY)? else {
        return Ok(vec![GrantType::AuthorizationCode]);
    };
    let mut grants: Vec<GrantType> = Vec::new();
    for name in names {
        let grant = match name {
            "authorization_code" => GrantType::AuthorizationCode,
            "refresh_token" => GrantType::RefreshToken,
            _ if is_extension_grant_type(name) => continue,
            _ => return Err(invalid(ONLY)),
        };
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
    if grants.contains(&GrantType::AuthorizationCode) {
        Ok(grants)
    } else {
        Err(invalid(ONLY))
    }
}

fn scopes(map: &Map<String, Value>, allowed: &[String]) -> Result<Vec<String>, MetadataError> {
    const REFUSED_SCOPE: &str =
        "scope names a scope this server does not allow registered clients.";
    let Some(requested) = text(map, "scope", REFUSED_SCOPE)? else {
        return Ok(allowed.to_vec());
    };
    if requested.len() > MAX_SCOPE_LEN {
        return Err(invalid(REFUSED_SCOPE));
    }
    let mut scopes: Vec<String> = Vec::new();
    for scope in requested.split(' ').filter(|scope| !scope.is_empty()) {
        if !is_scope_token(scope) || !allowed.iter().any(|ok| ok == scope) {
            return Err(invalid(REFUSED_SCOPE));
        }
        if !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    if scopes.is_empty() {
        return Ok(allowed.to_vec());
    }
    Ok(scopes)
}

/// How the client authenticates (see the module docs): a registration is
/// public; a metadata document is public or names `private_key_jwt` with a
/// `jwks_uri` on its own origin. Inline `jwks` is refused for both.
fn token_endpoint_auth(
    map: &Map<String, Value>,
    source: Source<'_>,
) -> Result<TokenEndpointAuth, MetadataError> {
    const METHODS: &str = "token_endpoint_auth_method must be none or private_key_jwt.";
    const JWKS_URI: &str =
        "private_key_jwt needs a jwks_uri: an https URL on the document's own origin.";
    const SIGNING_ALG: &str = "token_endpoint_auth_signing_alg must be ES256, RS256 or EdDSA.";
    let Source::Document { url } = source else {
        if member(map, "jwks").is_some() {
            return Err(invalid(
                "jwks is not supported: only public clients can register.",
            ));
        }
        if member(map, "jwks_uri").is_some() {
            return Err(invalid(
                "jwks_uri is not supported: only public clients can register.",
            ));
        }
        return match text(
            map,
            "token_endpoint_auth_method",
            "token_endpoint_auth_method must be none.",
        )? {
            None | Some("none") => Ok(TokenEndpointAuth::None),
            Some(_) => Err(invalid(
                "Only public clients can register: token_endpoint_auth_method must be none.",
            )),
        };
    };
    if member(map, "jwks").is_some() {
        return Err(invalid(
            "jwks is not supported: a metadata document names its keys with jwks_uri.",
        ));
    }
    match text(map, "token_endpoint_auth_method", METHODS)? {
        None | Some("none") => {
            if member(map, "jwks_uri").is_some() {
                return Err(invalid(
                    "jwks_uri is only for token_endpoint_auth_method private_key_jwt.",
                ));
            }
            Ok(TokenEndpointAuth::None)
        }
        Some("private_key_jwt") => {
            let jwks_uri = text(map, "jwks_uri", JWKS_URI)?
                .filter(|jwks_uri| is_same_origin_jwks_uri(jwks_uri, url))
                .ok_or(invalid(JWKS_URI))?;
            let signing_alg = match text(map, "token_endpoint_auth_signing_alg", SIGNING_ALG)? {
                None => None,
                Some(alg) => Some(AssertionAlg::parse(alg).ok_or(invalid(SIGNING_ALG))?),
            };
            let none_supported = strings(
                map,
                "token_endpoint_auth_methods_supported",
                "token_endpoint_auth_methods_supported must be an array of strings.",
            )?
            .is_some_and(|methods| methods.contains(&"none"));
            Ok(TokenEndpointAuth::PrivateKeyJwt {
                jwks_uri: jwks_uri.to_owned(),
                signing_alg,
                none_supported,
            })
        }
        Some(_) => Err(invalid(METHODS)),
    }
}

/// Parses and checks `bytes` (see the module docs). `allowed_scopes` is the
/// registration's allow-list; `forbidden_origin` WeldID's own origin (`public_url`), which no
/// redirect URI may name.
pub fn parse(
    bytes: &[u8],
    source: Source<'_>,
    allowed_scopes: &[String],
    forbidden_origin: Option<&str>,
) -> Result<ClientMetadata, MetadataError> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(invalid("The metadata is larger than 8 KiB."));
    }
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) else {
        return Err(invalid("The metadata must be a JSON object."));
    };
    if member(&map, "software_statement").is_some() {
        return Err(MetadataError::InvalidSoftwareStatement);
    }
    if let Some((_, message)) = REFUSED
        .iter()
        .find(|(name, _)| member(&map, name).is_some())
    {
        return Err(invalid(message));
    }
    if let Some((_, message)) = NEVER_TRUE
        .iter()
        .find(|(name, _)| member(&map, name).is_some_and(|value| value != &Value::Bool(false)))
    {
        return Err(invalid(message));
    }
    if let Source::Document { url } = source {
        if text(&map, "client_id", "client_id must be the document's URL.")? != Some(url) {
            return Err(invalid("client_id must be the document's URL."));
        }
        if member(&map, "client_secret").is_some()
            || member(&map, "client_secret_expires_at").is_some()
        {
            return Err(invalid(
                "A metadata document must not hold a client secret.",
            ));
        }
    }
    let token_endpoint_auth = token_endpoint_auth(&map, source)?;
    if let Some(types) = strings(&map, "response_types", "response_types may hold code only.")?
        && types.iter().any(|value| *value != "code")
    {
        return Err(invalid("response_types may hold code only."));
    }
    let application_type = match text(
        &map,
        "application_type",
        "application_type must be web or native.",
    )? {
        None => ApplicationType::Web,
        Some(value) => ApplicationType::parse(value)
            .ok_or(invalid("application_type must be web or native."))?,
    };
    let id_token_alg = match text(
        &map,
        "id_token_signed_response_alg",
        "id_token_signed_response_alg must be RS256 or ES256.",
    )? {
        None | Some("RS256") => IdTokenAlg::RS256,
        Some("ES256") => IdTokenAlg::ES256,
        Some(_) => {
            return Err(invalid(
                "id_token_signed_response_alg must be RS256 or ES256.",
            ));
        }
    };
    if let Some(subject) = text(&map, "subject_type", "subject_type must be public.")?
        && subject != "public"
    {
        return Err(invalid("subject_type must be public."));
    }
    Ok(ClientMetadata {
        client_name: client_name(&map)?,
        redirect_uris: redirect_uris(&map, forbidden_origin)?,
        grant_types: grant_types(&map)?,
        scopes: scopes(&map, allowed_scopes)?,
        application_type,
        id_token_alg,
        client_uri: https_url(&map, "client_uri", "client_uri must be an https URL.")?,
        logo_uri: https_url(&map, "logo_uri", "logo_uri must be an https URL.")?,
        policy_uri: https_url(&map, "policy_uri", "policy_uri must be an https URL.")?,
        tos_uri: https_url(&map, "tos_uri", "tos_uri must be an https URL.")?,
        software_id: short_text(
            &map,
            "software_id",
            "software_id must be 1 to 200 visible characters.",
        )?,
        software_version: short_text(
            &map,
            "software_version",
            "software_version must be 1 to 200 visible characters.",
        )?,
        token_endpoint_auth,
    })
}

/// A client id that names a client ID metadata document, in the one form
/// WeldID fetches: `https`, a host name or public-looking IP literal, the
/// default port, a path that isn't `/` and has no `.` or `..` segment, no
/// credentials, query or fragment, and exactly the URL's own serialisation
/// (so the string compared with the document's `client_id` is the one
/// fetched). At most 512 bytes.
pub fn is_metadata_document_url(client_id: &str) -> bool {
    if client_id.len() > 512 || !client_id.starts_with("https://") {
        return false;
    }
    let Ok(url) = Url::parse(client_id) else {
        return false;
    };
    let host_ok = match url.host() {
        Some(Host::Domain(domain)) => domain.contains('.') && !domain.ends_with('.'),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => true,
        None => false,
    };
    host_ok
        && url.as_str() == client_id
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() != "/"
        && !url.path().ends_with('/')
        && !client_id.split('/').skip(3).any(|segment| {
            segment == "."
                || segment == ".."
                || segment.eq_ignore_ascii_case("%2e")
                || segment.eq_ignore_ascii_case("%2e%2e")
        })
}

/// The `jwks_uri` of a metadata document whose client authenticates with
/// `private_key_jwt`: a URL in the one form a client id may have
/// ([`is_metadata_document_url`]: https, default port, a real path, no
/// credentials, query, fragment or dot segments, canonical) on the same
/// origin (scheme, host, port) as `client_id`, the document's URL. So the
/// keys come from whoever serves the document, and naming a client id
/// makes WeldID fetch from no other origin.
pub fn is_same_origin_jwks_uri(jwks_uri: &str, client_id: &str) -> bool {
    if !is_metadata_document_url(jwks_uri) {
        return false;
    }
    match (Url::parse(jwks_uri), Url::parse(client_id)) {
        (Ok(keys), Ok(document)) => {
            document.scheme() == "https" && keys.origin() == document.origin()
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn allowed() -> Vec<String> {
        ["openid", "profile", "email", "offline_access"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    fn registration(value: &Value) -> Result<ClientMetadata, MetadataError> {
        parse(
            value.to_string().as_bytes(),
            Source::Registration,
            &allowed(),
            Some("https://auth.example.com"),
        )
    }

    fn minimal() -> Value {
        json!({
            "client_name": "Claude Code",
            "redirect_uris": ["http://localhost:33418/callback"],
        })
    }

    fn with(name: &str, value: Value) -> Value {
        let mut metadata = minimal();
        metadata[name] = value;
        metadata
    }

    #[test]
    fn a_typical_mcp_registration() {
        let metadata = registration(&json!({
            "client_name": "  Claude   Code ",
            "redirect_uris": ["http://localhost:33418/callback", "http://localhost:33418/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": "openid email offline_access",
            "client_uri": "https://claude.ai",
            "application_type": "native",
            "contacts": ["someone@example.com"],
            "client_name#nl": "Claude Code (NL)",
            "something_new": {"x": 1},
        }))
        .unwrap();
        assert_eq!(metadata.client_name, "Claude Code");
        assert_eq!(metadata.redirect_uris, ["http://localhost:33418/callback"]);
        assert_eq!(
            metadata.grant_types,
            [GrantType::AuthorizationCode, GrantType::RefreshToken]
        );
        assert_eq!(metadata.scopes, ["openid", "email", "offline_access"]);
        assert_eq!(metadata.application_type, ApplicationType::Native);
        assert_eq!(metadata.client_uri.as_deref(), Some("https://claude.ai"));
        assert_eq!(metadata.id_token_alg, IdTokenAlg::RS256);
    }

    /// Claude's client ID metadata document, as claude.ai served it on
    /// 2026-11-21: its extension grant is not granted, and the document is
    /// not refused for it.
    #[test]
    fn claudes_metadata_document() {
        let url = "https://claude.ai/oauth/mcp-oauth-client-metadata";
        let doc = json!({
            "client_id": url,
            "client_name": "Claude",
            "client_uri": "https://claude.ai",
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            "grant_types": [
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        });
        let metadata = parse(
            doc.to_string().as_bytes(),
            Source::Document { url },
            &allowed(),
            Some("https://auth.example.com"),
        )
        .unwrap();
        assert_eq!(metadata.client_name, "Claude");
        assert_eq!(
            metadata.redirect_uris,
            ["https://claude.ai/api/mcp/auth_callback"]
        );
        assert_eq!(
            metadata.grant_types,
            [GrantType::AuthorizationCode, GrantType::RefreshToken]
        );
        assert_eq!(metadata.scopes, allowed());
        assert_eq!(metadata.token_endpoint_auth, TokenEndpointAuth::None);
    }

    const CHATGPT: &str = "https://chatgpt.com/oauth/client.json";

    /// `ChatGPT`'s client ID metadata document, exactly as chatgpt.com
    /// serves it (2026-11-25): `private_key_jwt` with its keys on its own
    /// origin, `none` supported too.
    fn chatgpt_document() -> Value {
        json!({
            "client_id": CHATGPT,
            "client_uri": "https://chatgpt.com/",
            "client_name": "ChatGPT",
            "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg": "RS256",
            "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
            "grant_types": [
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ],
            "response_types": ["code"],
        })
    }

    fn document(url: &str, doc: &Value) -> Result<ClientMetadata, MetadataError> {
        parse(
            doc.to_string().as_bytes(),
            Source::Document { url },
            &allowed(),
            Some("https://auth.example.com"),
        )
    }

    #[test]
    fn chatgpts_metadata_document() {
        let metadata = document(CHATGPT, &chatgpt_document()).unwrap();
        assert_eq!(metadata.client_name, "ChatGPT");
        assert_eq!(
            metadata.redirect_uris,
            ["https://chatgpt.com/connector_platform_oauth_redirect"]
        );
        assert_eq!(
            metadata.grant_types,
            [GrantType::AuthorizationCode, GrantType::RefreshToken]
        );
        assert_eq!(
            metadata.token_endpoint_auth,
            TokenEndpointAuth::PrivateKeyJwt {
                jwks_uri: "https://chatgpt.com/oauth/jwks.json".to_owned(),
                signing_alg: Some(AssertionAlg::RS256),
                none_supported: true,
            }
        );
        assert_eq!(
            metadata.logo_uri.as_deref(),
            Some("https://persistent.oaistatic.com/sonic/misc/openai-logo.png")
        );

        // The callback-specific variant: the same shape under the callback's
        // own path.
        let url = "https://chatgpt.com/oauth/cb_6f1d2a/client.json";
        let mut variant = chatgpt_document();
        variant["client_id"] = json!(url);
        variant["redirect_uris"] = json!(["https://chatgpt.com/connector/oauth/cb_6f1d2a"]);
        let metadata = document(url, &variant).unwrap();
        assert_eq!(
            metadata.redirect_uris,
            ["https://chatgpt.com/connector/oauth/cb_6f1d2a"]
        );
        assert!(matches!(
            metadata.token_endpoint_auth,
            TokenEndpointAuth::PrivateKeyJwt {
                none_supported: true,
                ..
            }
        ));
    }

    #[test]
    fn private_key_jwt_documents_name_their_keys_on_their_own_origin() {
        let refused = |doc: &Value| {
            let error = document(CHATGPT, doc).unwrap_err();
            assert_eq!(error.code(), "invalid_client_metadata", "{doc}");
        };
        for jwks_uri in [
            json!("https://evil.example/oauth/jwks.json"),
            json!("https://keys.chatgpt.com/oauth/jwks.json"),
            json!("https://chatgpt.com.evil.example/oauth/jwks.json"),
            json!("http://chatgpt.com/oauth/jwks.json"),
            json!("https://chatgpt.com:8443/oauth/jwks.json"),
            json!("https://user@chatgpt.com/oauth/jwks.json"),
            json!("https://chatgpt.com/oauth/jwks.json?v=2"),
            json!("https://chatgpt.com/oauth/jwks.json#keys"),
            json!("https://chatgpt.com/oauth/../jwks.json"),
            json!("https://chatgpt.com/oauth/%2e%2e/jwks.json"),
            json!("https://CHATGPT.com/oauth/jwks.json"),
            json!("https://chatgpt.com/"),
            json!("https://chatgpt.com"),
            json!("/oauth/jwks.json"),
            json!(["https://chatgpt.com/oauth/jwks.json"]),
            json!(7),
        ] {
            let mut doc = chatgpt_document();
            doc["jwks_uri"] = jwks_uri;
            refused(&doc);
        }
        // private_key_jwt without a jwks_uri, and inline keys (with or
        // without a jwks_uri).
        let mut without = chatgpt_document();
        without.as_object_mut().unwrap().remove("jwks_uri");
        refused(&without);
        let mut inline = without.clone();
        inline["jwks"] = json!({"keys": []});
        refused(&inline);
        let mut both = chatgpt_document();
        both["jwks"] = json!({"keys": []});
        refused(&both);
        // Only the assertion algorithms WeldID verifies.
        for alg in [
            json!("HS256"),
            json!("none"),
            json!("PS256"),
            json!("rs256"),
            json!(["RS256"]),
        ] {
            let mut doc = chatgpt_document();
            doc["token_endpoint_auth_signing_alg"] = alg;
            refused(&doc);
        }
        for methods in [
            json!("none private_key_jwt"),
            json!(["none", 1]),
            json!({"none": true}),
        ] {
            let mut doc = chatgpt_document();
            doc["token_endpoint_auth_methods_supported"] = methods;
            refused(&doc);
        }
        // Keys belong to private_key_jwt only; secrets and other methods are
        // refused.
        for method in [
            json!("none"),
            json!("client_secret_basic"),
            json!("client_secret_post"),
            json!("tls_client_auth"),
        ] {
            let mut doc = chatgpt_document();
            doc["token_endpoint_auth_method"] = method;
            refused(&doc);
        }
        let mut public = chatgpt_document();
        public
            .as_object_mut()
            .unwrap()
            .remove("token_endpoint_auth_method");
        refused(&public);
    }

    #[test]
    fn private_key_jwt_documents_may_leave_out_the_optional_members() {
        let mut doc = chatgpt_document();
        let map = doc.as_object_mut().unwrap();
        map.remove("token_endpoint_auth_signing_alg");
        map.remove("token_endpoint_auth_methods_supported");
        assert_eq!(
            document(CHATGPT, &doc).unwrap().token_endpoint_auth,
            TokenEndpointAuth::PrivateKeyJwt {
                jwks_uri: "https://chatgpt.com/oauth/jwks.json".to_owned(),
                signing_alg: None,
                none_supported: false,
            }
        );
        // Without `none` among the methods, every request needs an
        // assertion; other methods listed don't matter.
        doc["token_endpoint_auth_methods_supported"] =
            json!(["private_key_jwt", "client_secret_basic"]);
        doc["token_endpoint_auth_signing_alg"] = json!("EdDSA");
        assert_eq!(
            document(CHATGPT, &doc).unwrap().token_endpoint_auth,
            TokenEndpointAuth::PrivateKeyJwt {
                jwks_uri: "https://chatgpt.com/oauth/jwks.json".to_owned(),
                signing_alg: Some(AssertionAlg::EdDSA),
                none_supported: false,
            }
        );
    }

    /// A registration has no origin to tie keys to: everything a
    /// `private_key_jwt` document may say is refused there, as before.
    #[test]
    fn registrations_never_name_keys() {
        let mut chatgpt = chatgpt_document();
        chatgpt.as_object_mut().unwrap().remove("client_id");
        assert_eq!(
            registration(&chatgpt).unwrap_err(),
            MetadataError::InvalidClientMetadata(
                "jwks_uri is not supported: only public clients can register."
            )
        );
        chatgpt.as_object_mut().unwrap().remove("jwks_uri");
        assert_eq!(
            registration(&chatgpt).unwrap_err(),
            MetadataError::InvalidClientMetadata(
                "Only public clients can register: token_endpoint_auth_method must be none."
            )
        );
        for (name, value) in [
            ("jwks_uri", json!("https://claude.ai/oauth/jwks.json")),
            ("jwks", json!({"keys": []})),
            ("token_endpoint_auth_method", json!("private_key_jwt")),
        ] {
            assert_eq!(
                registration(&with(name, value)).unwrap_err().code(),
                "invalid_client_metadata",
                "{name}"
            );
        }
        // What only a document's private_key_jwt reads is ignored here, as
        // any unknown member.
        let metadata =
            registration(&with("token_endpoint_auth_signing_alg", json!("HS256"))).unwrap();
        assert_eq!(metadata.token_endpoint_auth, TokenEndpointAuth::None);
        registration(&with(
            "token_endpoint_auth_methods_supported",
            json!(["none", "private_key_jwt"]),
        ))
        .unwrap();
    }

    #[test]
    fn same_origin_jwks_uris() {
        for (jwks_uri, client_id) in [
            (
                "https://chatgpt.com/oauth/jwks.json",
                "https://chatgpt.com/oauth/client.json",
            ),
            (
                "https://chatgpt.com/jwks",
                "https://chatgpt.com/oauth/cb_1/client.json",
            ),
            (
                "https://203.0.113.9/keys",
                "https://203.0.113.9/client.json",
            ),
        ] {
            assert!(is_same_origin_jwks_uri(jwks_uri, client_id), "{jwks_uri}");
        }
        for (jwks_uri, client_id) in [
            (
                "https://openai.com/oauth/jwks.json",
                "https://chatgpt.com/oauth/client.json",
            ),
            (
                "https://auth.chatgpt.com/jwks.json",
                "https://chatgpt.com/oauth/client.json",
            ),
            (
                "https://chatgpt.com/jwks.json",
                "https://auth.chatgpt.com/client.json",
            ),
            (
                "https://chatgpt.com/jwks.json",
                "http://chatgpt.com/client.json",
            ),
            ("https://chatgpt.com/jwks.json", "not a url"),
        ] {
            assert!(!is_same_origin_jwks_uri(jwks_uri, client_id), "{jwks_uri}");
        }
    }

    #[test]
    fn extension_grant_types_are_never_granted() {
        let metadata = registration(&with(
            "grant_types",
            json!([
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "authorization_code",
                "urn:ietf:params:oauth:grant-type:device_code",
            ]),
        ))
        .unwrap();
        assert_eq!(metadata.grant_types, [GrantType::AuthorizationCode]);
        for name in [
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:saml2-bearer",
            "https://example.com/grants/custom",
        ] {
            assert!(is_extension_grant_type(name), "{name}");
        }
        for name in [
            "authorization_code",
            "refresh_token",
            "implicit",
            "password",
            "client_credentials",
            "jwt-bearer",
            ":",
            "",
        ] {
            assert!(!is_extension_grant_type(name), "{name}");
        }
    }

    #[test]
    fn defaults_are_the_narrow_ones() {
        let metadata = registration(&minimal()).unwrap();
        assert_eq!(metadata.grant_types, [GrantType::AuthorizationCode]);
        assert_eq!(metadata.scopes, allowed());
        assert_eq!(metadata.application_type, ApplicationType::Web);
    }

    #[test]
    fn only_public_clients_with_the_code_flow() {
        for (name, value) in [
            ("token_endpoint_auth_method", json!("client_secret_basic")),
            ("token_endpoint_auth_method", json!("private_key_jwt")),
            ("grant_types", json!(["implicit"])),
            ("grant_types", json!(["client_credentials"])),
            ("grant_types", json!(["refresh_token"])),
            ("grant_types", json!(["authorization_code", "password"])),
            ("grant_types", json!(["authorization_code", "jwt-bearer"])),
            (
                "grant_types",
                json!(["urn:ietf:params:oauth:grant-type:jwt-bearer"]),
            ),
            (
                "grant_types",
                json!([
                    "refresh_token",
                    "urn:ietf:params:oauth:grant-type:device_code"
                ]),
            ),
            ("response_types", json!(["token"])),
            ("response_types", json!(["code", "id_token"])),
            ("jwks_uri", json!("https://evil.example/jwks")),
            ("jwks", json!({"keys": []})),
            ("request_uris", json!(["https://evil.example/r"])),
            ("sector_identifier_uri", json!("https://evil.example/s")),
            ("backchannel_logout_uri", json!("https://evil.example/l")),
            ("id_token_encrypted_response_alg", json!("RSA-OAEP")),
            ("dpop_bound_access_tokens", json!(true)),
            ("subject_type", json!("pairwise")),
            ("id_token_signed_response_alg", json!("none")),
            ("application_type", json!("service")),
        ] {
            let refused = registration(&with(name, value.clone())).unwrap_err();
            assert_eq!(refused.code(), "invalid_client_metadata", "{name}: {value}");
        }
        assert_eq!(
            registration(&with("software_statement", json!("eyJ..."))).unwrap_err(),
            MetadataError::InvalidSoftwareStatement
        );
        // `false` and `null` are fine.
        registration(&with("dpop_bound_access_tokens", json!(false))).unwrap();
        registration(&with("jwks_uri", Value::Null)).unwrap();
    }

    #[test]
    fn redirect_uris_are_https_or_loopback_exact_strings() {
        for good in [
            json!(["https://claude.ai/api/mcp/auth_callback"]),
            json!(["http://127.0.0.1/callback", "http://[::1]:9/cb"]),
        ] {
            registration(&with("redirect_uris", good.clone()))
                .unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            json!([]),
            json!("https://claude.ai/cb"),
            json!([1]),
            json!(["http://app.example.com/cb"]),
            json!(["cursor://anysphere.cursor-mcp/oauth/callback"]),
            json!(["https://*.example.com/cb"]),
            json!(["https://app.example.com/cb#frag"]),
            json!(["https://user:pw@app.example.com/cb"]),
            json!(["javascript:alert(1)"]),
            json!(["https://auth.example.com/oauth/authorize"]),
            json!(["https://AUTH.example.com/cb"]),
            json!(
                (0..11)
                    .map(|i| format!("https://a.example.com/{i}"))
                    .collect::<Vec<_>>()
            ),
        ] {
            let refused = registration(&with("redirect_uris", bad.clone())).unwrap_err();
            assert_eq!(refused.code(), "invalid_redirect_uri", "{bad}");
        }
        let mut missing = minimal();
        missing.as_object_mut().unwrap().remove("redirect_uris");
        assert_eq!(
            registration(&missing).unwrap_err().code(),
            "invalid_redirect_uri"
        );
    }

    #[test]
    fn names_are_one_visible_line() {
        for bad in [
            json!(""),
            json!("   "),
            json!(5),
            json!("Weld\u{200B}Suite"),
            json!("WeldSuite\u{202E}etiuSdleW"),
            json!("Weld\nSuite"),
            json!("x".repeat(101)),
        ] {
            assert!(
                registration(&with("client_name", bad.clone())).is_err(),
                "{bad}"
            );
        }
        let mut missing = minimal();
        missing.as_object_mut().unwrap().remove("client_name");
        assert!(registration(&missing).is_err());
        assert_eq!(
            registration(&with("client_name", json!("Zoë's   tool")))
                .unwrap()
                .client_name,
            "Zoë's tool"
        );
    }

    #[test]
    fn scopes_come_from_the_allow_list() {
        assert_eq!(
            registration(&with("scope", json!("email openid email")))
                .unwrap()
                .scopes,
            ["email", "openid"]
        );
        for bad in [
            json!("openid roles"),
            json!("weldid:users.read"),
            json!("openid admin"),
            json!(["openid"]),
        ] {
            assert_eq!(
                registration(&with("scope", bad.clone()))
                    .unwrap_err()
                    .code(),
                "invalid_client_metadata",
                "{bad}"
            );
        }
    }

    #[test]
    fn urls_are_https_and_never_fetched() {
        for name in ["client_uri", "logo_uri", "policy_uri", "tos_uri"] {
            for bad in [
                json!("http://claude.ai"),
                json!("javascript:alert(1)"),
                json!("https://a b"),
                json!(3),
            ] {
                assert!(
                    registration(&with(name, bad.clone())).is_err(),
                    "{name}: {bad}"
                );
            }
        }
    }

    #[test]
    fn size_and_shape() {
        let big = with(
            "client_uri",
            json!(format!(
                "https://a.example.com/{}",
                "x".repeat(MAX_METADATA_BYTES)
            )),
        );
        assert_eq!(
            registration(&big).unwrap_err(),
            MetadataError::InvalidClientMetadata("The metadata is larger than 8 KiB.")
        );
        for bad in [&b"[]"[..], b"not json", b"\"x\"", b""] {
            assert!(parse(bad, Source::Registration, &allowed(), None).is_err());
        }
    }

    #[test]
    fn documents_name_themselves_and_hold_no_secret() {
        let url = "https://app.example.com/oauth/client.json";
        let mut doc = minimal();
        doc["client_id"] = json!(url);
        let source = Source::Document { url };
        parse(doc.to_string().as_bytes(), source, &allowed(), None).unwrap();
        for (name, value) in [
            (
                "client_id",
                json!("https://app.example.com/oauth/other.json"),
            ),
            (
                "client_id",
                json!("https://App.example.com/oauth/client.json"),
            ),
            ("client_secret", json!("s3cret")),
        ] {
            let mut bad = doc.clone();
            bad[name] = value;
            assert!(
                parse(bad.to_string().as_bytes(), source, &allowed(), None).is_err(),
                "{name}"
            );
        }
        let mut without = doc.clone();
        without.as_object_mut().unwrap().remove("client_id");
        assert!(parse(without.to_string().as_bytes(), source, &allowed(), None).is_err());
    }

    #[test]
    fn metadata_document_urls() {
        for good in [
            "https://app.example.com/oauth/client.json",
            "https://claude.ai/oauth/claude-code-client-metadata",
            "https://203.0.113.9/client.json",
        ] {
            assert!(is_metadata_document_url(good), "{good}");
        }
        for bad in [
            "http://app.example.com/client.json",
            "https://app.example.com",
            "https://app.example.com/",
            "https://app.example.com/oauth/",
            "https://App.example.com/client.json",
            "https://app.example.com:8443/client.json",
            "https://user@app.example.com/client.json",
            "https://app.example.com/client.json?x=1",
            "https://app.example.com/client.json#x",
            "https://app.example.com/a/../client.json",
            "https://app.example.com/a/%2e%2e/client.json",
            "https://localhost/client.json",
            "https://app.example.com./client.json",
            "dcr_01jd7q5b2c3d4e5f6g7h8j9k0m",
            "weldsuite-web",
        ] {
            assert!(!is_metadata_document_url(bad), "{bad}");
        }
        assert!(!is_metadata_document_url(&format!(
            "https://a.example.com/{}",
            "x".repeat(600)
        )));
    }
}
