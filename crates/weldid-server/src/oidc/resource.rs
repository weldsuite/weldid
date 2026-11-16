//! RFC 8707 resource indicators. MCP clients send `resource` (the MCP
//! server's URL) to the authorization and token endpoints; WeldID checks
//! it and gives the access token the audience the WeldSuite API accepts.
//! See ARCHITECTURE.md ("OIDC").
//!
//! - Platform issuer only; on the staff issuer every `resource` is refused.
//! - The resource must be in `registration.platform.resources` (exactly, or
//!   under an entry that ends in `/`, compared in canonical form).
//! - The client's own audience must cover the MCP audience
//!   (`registration.platform.audience`): a resource narrows a token's
//!   audience, it never gets a client an audience it wasn't given.
//!   Registered and metadata-document clients have exactly that audience.
//!
//! A refusal is `invalid_target`. At the token endpoint an allowed resource
//! makes the access token's `aud` the MCP audience.

use weldid_core::Issuer;
use weldid_core::config::ClientConfig;

use crate::clients::Client;
use crate::state::AppState;

/// The audience an access token for `resource` gets, or why the resource
/// is refused (the `invalid_target` description).
pub fn check<'s>(
    state: &'s AppState,
    issuer: Issuer,
    client: &Client,
    resource: &str,
) -> Result<&'s [String], &'static str> {
    if issuer != Issuer::Platform {
        return Err("This issuer takes no resource indicators.");
    }
    let registration = &state.config.registration;
    if !registration.allows_resource(resource) {
        return Err("The resource is not one this server issues tokens for.");
    }
    if !registration
        .audience
        .iter()
        .all(|audience| client.config.audience.contains(audience))
    {
        return Err("This client can't get tokens for that resource.");
    }
    Ok(&registration.audience)
}

/// `client`'s config with the access token audience a checked `resource`
/// maps to (the client's own config without one).
pub fn token_config(client: &Client, audience: Option<&[String]>) -> ClientConfig {
    let mut config = client.config.clone();
    if let Some(audience) = audience {
        config.audience = audience.to_vec();
    }
    config
}
