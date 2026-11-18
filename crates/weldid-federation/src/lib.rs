//! Federation: WeldID as an OpenID Connect client (relying party) of outside
//! identity providers. Social sign-in with Google, Microsoft and Apple
//! (phase 3), and enterprise SSO over OpenID Connect (phase 5a) through
//! [`ProviderKind::GenericOidc`]. Enterprise SSO over SAML 2.0 (phase 5b)
//! is the [`saml`] module, with its own strict profile; the server binds a
//! SAML sign-in to the browser the same way (below), with `RelayState` as
//! the state and the request's `ID` in the sealed pending part.
//!
//! This crate does the protocol: discovery, the authorization request, the
//! token request and ID token validation (rule 7 of `docs/rules.md`), over
//! one outbound HTTP client that refuses internal addresses (rule 11). It
//! keeps no state but caches. Binding a sign-in to the browser that started
//! it, and deciding what an identity may do (rule 6), is the server's job,
//! and the contract for that is below.
//!
//! ```text
//! let federation = Federation::new(SafeHttpClient::new()?, Arc::new(SystemClock));
//! let start = federation.begin(&provider, &redirect_uri, login_hint).await?;
//! // persist (see below), then 303 to start.url
//! // ... at the callback, after the checks below:
//! let identity = federation.complete(&provider, &pending, &code).await?;
//! ```
//!
//! # What the server persists at `begin`
//!
//! One **state row** per started sign-in, and nothing in the browser but
//! cookies:
//!
//! | Column | Value |
//! |---|---|
//! | `state_hash` | [`state_hash`]`(&start.state)`, unique. The state itself is never stored |
//! | `issuer` | WeldID's issuer (platform or staff) of the route |
//! | `session_id` | the browser session that started the sign-in (an anonymous session is fine) |
//! | `binding_hash` | SHA-256 of a fresh 256-bit token (`weldid_core::crypto::new_token`) that is set as the binding cookie `__Host-weldid_fed` (`HttpOnly; Secure; Path=/; Max-Age=600`; `SameSite=None` when `start.pending.response_mode` is [`ResponseMode::FormPost`], else `Lax`) |
//! | `provider_id` | `provider.id` |
//! | `pending` | `start.pending` as JSON, sealed with the master key, AAD `weldid:federation-state:{row id}` |
//! | `purpose` | sign-in for an auth request (`ar`), or linking for the signed-in user (only with a factor proven in the last 10 minutes) |
//! | `expires_at` | now + [`STATE_LIFETIME`] (10 minutes) |
//! | `consumed_at` | null |
//!
//! # What the server checks at the callback (rule 6)
//!
//! In this order; any failure shows the error page, never a redirect:
//!
//! 1. Find the row by `state_hash(state)` and the route's issuer.
//! 2. **Consume it first**, in one statement: `UPDATE … SET consumed_at = now
//!    WHERE id = $1 AND consumed_at IS NULL AND expires_at > now`. No row
//!    updated means replayed or expired: refuse. Consume it even when the
//!    provider answered `error=` (the person cancelled), so a state works
//!    once, whatever happens next.
//! 3. **Provider**: the provider of the callback route equals the row's
//!    `provider_id`, and that provider is still configured and enabled.
//!    ([`Federation::complete`] checks `pending.provider_id` again.)
//! 4. **Browser**: the `__Host-weldid_fed` cookie's SHA-256 equals
//!    `binding_hash` (constant time), and, for a query-mode callback (a
//!    top-level GET, which carries the `SameSite=Lax` session cookie), the
//!    current session is `session_id`. A callback finished in any other
//!    browser fails here (login CSRF, Zitadel GHSA-fphg-99ff-7qrp).
//! 5. Open `pending` and call [`Federation::complete`]. Clear the binding
//!    cookie.
//! 6. The [`FederatedIdentity`] stays on the server: the browser never
//!    carries a token or value that proves the outside sign-in (Zitadel
//!    GHSA-jh3m-cr2x-qp88). Look the link up by (`provider_id`, `issuer`,
//!    `subject`) only. **Never link by email**: when no link exists and an
//!    account has that email, the person signs in to that account first and
//!    links from there. `email_verified` (always false for Microsoft) may
//!    decide whether to offer that, never to skip it.
//!
//! ## Enterprise SSO
//!
//! A workspace's connection is a [`ProviderKind::GenericOidc`] whose `id` is
//! the connection id, so `provider_id` on the state row names the
//! connection, and step 3 checks the callback against that connection only
//! (each has its own callback route). Step 6 differs in one way: an SSO
//! connection may link by email, but only an email the IdP vouches for
//! (`email_verified`, or the connection trusts its IdP) whose domain the
//! workspace proved for this very connection. That rule is the server's
//! (`weldid-server::sso`).
//!
//! ## Apple and `form_post`
//!
//! With the name or email scope, Apple returns the code by a cross-site
//! `POST` from `https://appleid.apple.com`. That request carries no
//! `SameSite=Lax` cookie (so no session) and no CSRF token, and its `Origin`
//! is Apple's, so the callback route is exempt from the CSRF middleware:
//! the state row and the binding cookie (`SameSite=None; Secure`, sent on
//! that POST) do its job. The POST handler runs steps 1 to 5 with the
//! binding cookie as the browser check, stores the sealed identity on the
//! row, and answers `303` to a same-site `GET` (for example
//! `P/federation/apple/finish?s={row id}`). That GET carries the session
//! cookie; it checks that the row is completed, not yet used, and belongs to
//! the current session, marks it used, and binds the identity. Apple's
//! `user` form field (the name, first sign-in only) is unsigned: read it
//! with [`parse_apple_user`] to prefill a profile, never to identify anyone.

mod apple;
mod discovery;
mod error;
mod flow;
#[cfg(feature = "testing")]
pub mod fuzzing;
mod http;
mod id_token;
mod jwks;
mod provider;
pub mod saml;

pub use apple::{AppleUserName, parse_apple_user};
pub use error::{FederationError, OAuthErrorCode, Result};
pub use flow::{
    AuthorizationStart, FederatedIdentity, Federation, PendingAuthorization, ResponseMode,
    STATE_LIFETIME, state_hash,
};
pub use http::{
    CONNECT_TIMEOUT, DocumentResponse, HttpResponse, MAX_RESPONSE_BYTES, SafeHttpClient,
    TOTAL_TIMEOUT, USER_AGENT, is_forbidden_address,
};
pub use id_token::{CLOCK_SKEW_SECONDS, MAX_ID_TOKEN_AGE_SECONDS};
pub use provider::{
    MICROSOFT_CONSUMERS_TENANT, MicrosoftTenant, ProviderConfig, ProviderKind, WellKnownOrigins,
};
/// The client secret of a provider: wiped on drop, never printed.
pub use weldid_core::config::Secret;
