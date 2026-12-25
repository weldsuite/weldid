//! The address API of the mail service behind `[new_addresses]`: WeldID asks
//! it which names are free, has it write down whose an address is, and has it
//! check recovery codes. See ARCHITECTURE.md ("New addresses").
//!
//! WeldID keeps none of that itself: the mail service hands out addresses
//! elsewhere too, so only it can say which are free, and it stores the
//! recovery codes' hashes beside them. What stays here is every credential
//! and every decision: the password, the session, the rate limits and the
//! assessment. The API never sees a password.
//!
//! Every call is a `POST` of JSON to the configured URL through the outbound
//! client (rule 11: https, public addresses only, no redirects), with a
//! bearer token the platform issuer signs: `sub` [`SUBJECT`], `aud`
//! [`NewAddressesConfig::AUDIENCE`], valid a minute. The service checks it
//! against the issuer's published keys, so there is no secret to share.

use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::Duration;
use url::Url;
use weldid_core::Issuer;
use weldid_core::config::{Config, NewAddressesConfig};
use weldid_core::ids::UserId;
use weldid_federation::SafeHttpClient;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::keys::SigningAlg;
use crate::state::AppState;

/// `sub` of the tokens: WeldID itself, never a user or a client.
pub const SUBJECT: &str = "weldid";
/// How long a token is valid.
const TOKEN_LIFETIME: Duration = Duration::seconds(60);
/// Largest answer read.
const MAX_ANSWER_BYTES: usize = 8 * 1024;

/// The API as configured. Built once at start.
pub struct AddressApi {
    config: NewAddressesConfig,
    http: SafeHttpClient,
}

impl std::fmt::Debug for AddressApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddressApi")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Why a name can't be had, as the API answers it (`reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Refusal {
    Invalid,
    Reserved,
    Taken,
}

impl Refusal {
    /// The message key for the address field.
    pub fn key(self) -> &'static str {
        match self {
            Refusal::Invalid => "err.address_invalid",
            Refusal::Reserved => "err.address_reserved",
            Refusal::Taken => "err.address_taken",
        }
    }
}

/// `{ "email": … }`, or `{ "reason": … }` when the name can't be had.
#[derive(Deserialize)]
struct NameAnswer {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    reason: Option<Refusal>,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: String,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    jti: String,
}

impl AddressApi {
    /// `None` without `[new_addresses]`. `http` replaces the production
    /// client in tests.
    pub fn from_config(
        config: &Config,
        http: Option<SafeHttpClient>,
    ) -> Result<Option<Arc<AddressApi>>, String> {
        let Some(new_addresses) = &config.new_addresses else {
            return Ok(None);
        };
        let http = match http {
            Some(http) => http,
            None => SafeHttpClient::new().map_err(|error| format!("new_addresses: {error}"))?,
        };
        Ok(Some(Arc::new(AddressApi {
            config: new_addresses.clone(),
            http,
        })))
    }

    pub fn domain(&self) -> &str {
        &self.config.domain
    }

    /// Whether `email_normalized` is on the domain.
    pub fn covers(&self, email_normalized: &str) -> bool {
        self.config.covers(email_normalized)
    }

    /// Whether addresses are handed out now.
    pub async fn is_open(&self, state: &AppState) -> Result<bool, AppError> {
        #[derive(Deserialize)]
        struct Answer {
            available: bool,
        }
        let answer: Answer = self.call(state, "offer", &json!({})).await?;
        Ok(answer.available)
    }

    /// `name` as an address, when nobody has it.
    pub async fn check(
        &self,
        state: &AppState,
        name: &str,
    ) -> Result<Result<String, Refusal>, AppError> {
        self.name(state, "check", name).await
    }

    /// [`AddressApi::check`], and holds the address for this sign-up a while.
    pub async fn claim(
        &self,
        state: &AppState,
        name: &str,
    ) -> Result<Result<String, Refusal>, AppError> {
        self.name(state, "claim", name).await
    }

    async fn name(
        &self,
        state: &AppState,
        call: &str,
        name: &str,
    ) -> Result<Result<String, Refusal>, AppError> {
        let answer: NameAnswer = self.call(state, call, &json!({ "name": name })).await?;
        match (answer.email, answer.reason) {
            // Only ever an address on the domain: the account made from it
            // counts as verified.
            (Some(email), None) if self.covers(&email) => Ok(Ok(email)),
            (None, Some(reason)) => Ok(Err(reason)),
            _ => Err(unavailable("an answer about a name that isn't one")),
        }
    }

    /// Lets go of a claimed address whose account wasn't made. Best effort:
    /// a claim ends by itself.
    pub async fn release(&self, state: &AppState, email: &str) {
        let released: Result<Value, AppError> = self
            .call(state, "release", &json!({ "email": email }))
            .await;
        if released.is_err() {
            tracing::warn!("a claimed new address stays held for a while");
        }
    }

    /// The claimed address is `user`'s. Answers its recovery code.
    pub async fn attach(
        &self,
        state: &AppState,
        email: &str,
        user: &UserId,
    ) -> Result<Zeroizing<String>, AppError> {
        self.code(
            state,
            "attach",
            &json!({ "email": email, "userId": user.as_str() }),
        )
        .await?
        .ok_or_else(|| unavailable("no recovery code for a new address"))
    }

    /// The account the code recovers: `email`'s, when the code is its own.
    pub async fn recovers(
        &self,
        state: &AppState,
        email: &str,
        code: &str,
    ) -> Result<Option<UserId>, AppError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Answer {
            user_id: Option<String>,
        }
        let answer: Answer = self
            .call(state, "recover", &json!({ "email": email, "code": code }))
            .await?;
        Ok(answer.user_id.as_deref().and_then(UserId::parse))
    }

    /// A new code in place of the one used; `None` when it was replaced
    /// already.
    pub async fn replace_code(
        &self,
        state: &AppState,
        user: &UserId,
        old: &str,
    ) -> Result<Option<Zeroizing<String>>, AppError> {
        self.code(
            state,
            "replace-code",
            &json!({ "userId": user.as_str(), "code": old }),
        )
        .await
    }

    async fn code(
        &self,
        state: &AppState,
        call: &str,
        body: &Value,
    ) -> Result<Option<Zeroizing<String>>, AppError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Answer {
            recovery_code: Option<String>,
        }
        let answer: Answer = self.call(state, call, body).await?;
        Ok(answer
            .recovery_code
            .filter(|code| !code.is_empty() && code.len() <= 100)
            .map(Zeroizing::new))
    }

    /// `POST {url}/{call}`; the answer is `{ "data": … }`.
    async fn call<T: DeserializeOwned>(
        &self,
        state: &AppState,
        call: &str,
        body: &Value,
    ) -> Result<T, AppError> {
        #[derive(Deserialize)]
        struct Envelope<T> {
            data: T,
        }
        let url = Url::parse(&format!("{}/{call}", self.config.url))
            .map_err(|_| unavailable("the configured URL"))?;
        let now = state.now();
        let claims = Claims {
            iss: state.issuer_url(Issuer::Platform),
            sub: SUBJECT,
            aud: NewAddressesConfig::AUDIENCE,
            iat: now.unix_timestamp(),
            exp: (now + TOKEN_LIFETIME).unix_timestamp(),
            jti: weldid_core::ids::generate("at"),
        };
        let token = Zeroizing::new(
            state
                .keys
                .sign(Issuer::Platform, SigningAlg::ES256, "JWT", &claims, now)
                .await?,
        );
        let response = self
            .http
            .post_json(
                &url,
                body.to_string().into_bytes(),
                &token,
                MAX_ANSWER_BYTES,
            )
            .await
            .map_err(|error| {
                tracing::error!(call, %error, "new addresses: the address API can't be reached");
                AppError::unavailable()
            })?;
        if response.status != 200 {
            tracing::error!(
                call,
                status = response.status,
                "new addresses: the address API refused a call"
            );
            return Err(AppError::unavailable());
        }
        serde_json::from_slice::<Envelope<T>>(&response.body)
            .map(|envelope| envelope.data)
            .map_err(|_| unavailable("an answer in another shape"))
    }
}

fn unavailable(what: &'static str) -> AppError {
    tracing::error!(
        what,
        "new addresses: the address API answered something else"
    );
    AppError::unavailable()
}
