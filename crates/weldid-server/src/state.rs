//! [`AppState`]: everything a handler needs, built once at start. Cheap to
//! clone (every field is an `Arc` or wraps one).

use std::collections::HashMap;
use std::sync::Arc;

use time::OffsetDateTime;
use tokio::sync::Semaphore;
use weldid_core::Issuer;
use weldid_core::assessment::UserState;
use weldid_core::clock::Clock;
use weldid_core::codes::CodeHasher;
use weldid_core::config::{Config, IssuerPolicy};
use weldid_core::crypto::Sealer;
use weldid_core::factor::FactorKind;
use weldid_core::locale::Locale;
use weldid_core::password::{PasswordHasher, PasswordParams};
use weldid_mail::{AuthEmail, MailBranding, Mailer};
use weldid_store::Store;
use weldid_store::users::{User, UserStatus};
use weldid_ui::{Asset, Branding, Ui};
use zeroize::Zeroizing;

use crate::clients::{ClientRegistry, ClientRegistryError};
use crate::error::AppError;
use crate::keys::{KeyManager, RsaKeyGenerator};
use crate::ratelimit::{Limiter, Rule};

/// Choices that differ between production and tests.
#[derive(Clone)]
pub struct AppOptions {
    /// Argon2id cost of passwords and client secrets. Production uses
    /// [`PasswordParams::OWASP`]; tests use cheaper ones.
    pub password_params: PasswordParams,
    /// Serves `/dev/preview` (every page in every state). Only with
    /// `WELDID_DEV_PREVIEW=1`.
    pub dev_preview: bool,
    /// Where RSA signing keys come from; `None` generates them.
    pub rsa_key_generator: Option<RsaKeyGenerator>,
    /// The social sign-in client; `None` builds the production one (https
    /// and public addresses only). Tests point it at a mock provider.
    pub federation: Option<crate::signin::federation::FederationOverride>,
    /// The client metadata document fetcher; `None` builds the production
    /// one (https and public addresses only) when the config turns
    /// metadata documents on. Tests point it at a mock.
    pub metadata_documents: Option<crate::registration::metadata::MetadataOverride>,
    /// The DNS resolver of SSO domain proofs; `None` uses the system's.
    /// Tests answer from a table (`crate::sso::dns::FakeDns`).
    pub sso_dns: Option<Arc<dyn crate::sso::dns::TxtResolver>>,
    /// The outbound client of the address API (`[new_addresses]`); `None`
    /// builds the production one. Tests reach a mock on this machine.
    pub address_api: Option<weldid_federation::SafeHttpClient>,
}

impl Default for AppOptions {
    fn default() -> AppOptions {
        AppOptions {
            password_params: PasswordParams::OWASP,
            dev_preview: false,
            federation: None,
            metadata_documents: None,
            sso_dns: None,
            address_api: None,
            rsa_key_generator: None,
        }
    }
}

impl std::fmt::Debug for AppOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppOptions")
            .field("password_params", &self.password_params)
            .field("dev_preview", &self.dev_preview)
            .finish_non_exhaustive()
    }
}

/// Why the server can't start. Messages name what is wrong, never a secret.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("branding.logo_path {path}: {error}")]
    Logo { path: String, error: std::io::Error },
    #[error("branding: {0}")]
    Ui(#[from] weldid_ui::Error),
    #[error("{0}")]
    Core(#[from] weldid_core::Error),
    #[error("{0}")]
    Clients(#[from] ClientRegistryError),
    #[error("database: {0}")]
    Store(#[from] weldid_store::StoreError),
    #[error("signing keys: {0}")]
    Keys(#[from] crate::keys::KeyError),
    #[error("WELDID_VALKEY_URL: {0}")]
    Valkey(String),
    #[error("mail: {0}")]
    Mail(#[from] weldid_mail::Error),
    #[error("{0}")]
    Social(String),
    #[error(
        "passkeys.rp_id is {configured:?} but this install was started with {recorded:?}. \
         Changing the RP ID orphans every passkey: nobody could sign in with one again. \
         Put the recorded value back in weldid.toml. To change it anyway, start once with \
         WELDID_ALLOW_RP_ID_CHANGE=1."
    )]
    RpIdChanged {
        recorded: String,
        configured: String,
    },
    #[error("listener {addr}: {error}")]
    Listen {
        addr: std::net::SocketAddr,
        error: std::io::Error,
    },
}

/// The shared state of every handler.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Store,
    pub ui: Arc<Ui>,
    pub mailer: Arc<dyn Mailer>,
    pub keys: KeyManager,
    pub limiter: Arc<dyn Limiter>,
    pub clock: Arc<dyn Clock>,
    /// Argon2id; clones share the dummy hash.
    pub passwords: PasswordHasher,
    /// Permits for Argon2id runs ([`ARGON2_CONCURRENCY`]): every hash and
    /// verify takes one, so their memory stays bounded however many
    /// requests ask at once.
    pub argon2_slots: Arc<Semaphore>,
    /// AES-256-GCM under the master key (signing keys; later TOTP secrets).
    pub sealer: Sealer,
    pub clients: Arc<ClientRegistry>,
    /// HMAC of one-time codes under a key derived from the master key. Use
    /// it for every code: never a plain hash of a 6-digit code.
    pub codes: CodeHasher,
    /// The emails' brand: product name and logo URL.
    pub mail_branding: Arc<MailBranding>,
    /// Social sign-in: the enabled providers per issuer and the one
    /// outbound client they share (rule 11).
    pub social: Arc<crate::signin::federation::SocialRuntime>,
    /// Client ID metadata documents: the outbound client and the cache.
    pub metadata_documents: Arc<crate::registration::metadata::MetadataDocuments>,
    /// Enterprise SSO: the outbound client of its sign-ins and the DNS
    /// resolver of its domain proofs.
    pub sso: Arc<crate::sso::SsoRuntime>,
    /// The address API of `[new_addresses]`, when the install has one.
    pub address_api: Option<Arc<crate::address_api::AddressApi>>,
    /// The key of consent tokens (derived from the master key).
    pub consent_key: Arc<crate::signin::consent::ConsentKey>,
    pub(crate) assets: Arc<HashMap<String, Asset>>,
    pub(crate) dev_preview: bool,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("public_url", &self.config.public_url)
            .finish_non_exhaustive()
    }
}

/// How many Argon2id hashes and verifies run at once, per replica. Each
/// holds the hasher's memory cost (19 MiB with OWASP's parameters) for its
/// whole run, and anyone can start one: a sign-in with any address, or the
/// token endpoint with any client id and secret. Without a cap, a burst of
/// such requests multiplies that memory past the pod's limit and the
/// replica is killed, sign-in with it; with the cap a burst waits its turn
/// (and the request time limit ends what waits too long). Eight runs hold
/// about 150 MiB.
pub const ARGON2_CONCURRENCY: usize = 8;

/// `#rgb` as `#rrggbb` (the config accepts both, the UI wants the long
/// form).
fn long_hex(accent: &str) -> String {
    match accent.strip_prefix('#') {
        Some(short) if short.len() == 3 => {
            let mut long = String::from("#");
            for c in short.chars() {
                long.push(c);
                long.push(c);
            }
            long
        }
        _ => accent.to_owned(),
    }
}

impl AppState {
    /// The state with production options.
    pub fn new(
        config: Config,
        store: Store,
        mailer: Arc<dyn Mailer>,
        clock: Arc<dyn Clock>,
        limiter: Arc<dyn Limiter>,
    ) -> Result<AppState, StartupError> {
        AppState::with_options(config, store, mailer, clock, limiter, AppOptions::default())
    }

    /// Builds the state: the UI (with the logo read from `logo_path`), the
    /// sealer and code hasher from the master key, the client registry
    /// (hashing client secrets), the key manager. Warms the dummy password
    /// hash, so the first unknown email at sign-in costs what the others do.
    /// Does not touch the database; call `keys.ensure_keys` before serving.
    pub fn with_options(
        config: Config,
        store: Store,
        mailer: Arc<dyn Mailer>,
        clock: Arc<dyn Clock>,
        limiter: Arc<dyn Limiter>,
        options: AppOptions,
    ) -> Result<AppState, StartupError> {
        let logo_svg = match &config.branding.logo_path {
            Some(path) => {
                Some(
                    std::fs::read_to_string(path).map_err(|error| StartupError::Logo {
                        path: path.clone(),
                        error,
                    })?,
                )
            }
            None => None,
        };
        let social = crate::signin::federation::SocialRuntime::from_config(
            &config,
            clock.clone(),
            options.federation.clone(),
        )
        .map_err(StartupError::Social)?;
        let metadata_documents = crate::registration::metadata::MetadataDocuments::new(
            &config,
            options.metadata_documents.clone(),
        )
        .map_err(StartupError::Social)?;
        let sso = crate::sso::SsoRuntime::new(
            clock.clone(),
            options
                .federation
                .as_ref()
                .map(|overridden| overridden.federation.clone()),
            options.sso_dns.clone(),
        )
        .map_err(StartupError::Social)?;
        let address_api =
            crate::address_api::AddressApi::from_config(&config, options.address_api.clone())
                .map_err(StartupError::Social)?;
        let consent_key = crate::signin::consent::ConsentKey::new(&config.secrets.master_key);
        let mut ui = Ui::new(Branding {
            product_name: config.branding.product_name.clone(),
            accent: config.branding.accent.as_deref().map(long_hex),
            logo_svg,
        })?;
        for issuer in Issuer::ALL {
            ui = ui.with_social(issuer.path_prefix(), &social.providers(issuer))?;
        }
        let assets: HashMap<String, Asset> = ui
            .assets()
            .into_iter()
            .map(|asset| (asset.path.clone(), asset))
            .collect();
        let logo_url = assets
            .keys()
            .find(|path| path.starts_with("logo."))
            .filter(|_| config.public_url.starts_with("https://"))
            .map(|path| format!("{}/assets/{path}", config.public_url));
        let mail_branding = MailBranding {
            product_name: config.branding.product_name.clone(),
            logo_url,
        };

        let passwords = PasswordHasher::new(options.password_params)?;
        passwords.verify_dummy("");
        let sealer = Sealer::new(&config.secrets.master_key)?;
        let codes = CodeHasher::new(&config.secrets.master_key);
        let clients = ClientRegistry::from_config(&config, &passwords)?;
        let keys = match options.rsa_key_generator {
            Some(generator) => {
                KeyManager::with_rsa_generator(store.clone(), sealer.clone(), generator)
            }
            None => KeyManager::new(store.clone(), sealer.clone()),
        };
        Ok(AppState {
            config: Arc::new(config),
            store,
            ui: Arc::new(ui),
            mailer,
            keys,
            limiter,
            clock,
            passwords,
            argon2_slots: Arc::new(Semaphore::new(ARGON2_CONCURRENCY)),
            sealer,
            clients: Arc::new(clients),
            codes,
            mail_branding: Arc::new(mail_branding),
            social: Arc::new(social),
            metadata_documents: Arc::new(metadata_documents),
            sso: Arc::new(sso),
            address_api,
            consent_key: Arc::new(consent_key),
            assets: Arc::new(assets),
            dev_preview: options.dev_preview,
        })
    }

    /// Now, from the injected clock.
    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// The issuer URL (`iss`), from `public_url`.
    pub fn issuer_url(&self, issuer: Issuer) -> String {
        self.config.issuer_url(issuer)
    }

    pub fn policy(&self, issuer: Issuer) -> &IssuerPolicy {
        self.config.issuer_policy(issuer)
    }

    /// Counts one check of `rule` for `subject` (an email, an IP, a user or
    /// client id) of `issuer`; a 429 [`AppError`] when over the limit.
    pub async fn rate_limit(
        &self,
        rule: Rule,
        issuer: Issuer,
        subject: &str,
    ) -> Result<(), AppError> {
        let key = format!("{issuer}:{subject}");
        let decision = self.limiter.check(rule, &key).await;
        if decision.allowed {
            Ok(())
        } else {
            crate::ops::count_rate_limited(rule);
            Err(AppError::rate_limited(decision.retry_after))
        }
    }

    /// Takes back one check of `rule` for `subject` that
    /// [`AppState::rate_limit`] counted (see [`Limiter::release`]).
    ///
    /// [`Limiter::release`]: crate::ratelimit::Limiter::release
    pub async fn release_rate_limit(&self, rule: Rule, issuer: Issuer, subject: &str) {
        let key = format!("{issuer}:{subject}");
        self.limiter.release(rule, &key).await;
    }

    /// Verifies a password against a PHC hash on a blocking thread (Argon2id
    /// takes tens of milliseconds). With no hash (unknown user, no
    /// password) it runs the dummy verify and returns false, so both cost
    /// the same. It waits for one of the [`ARGON2_CONCURRENCY`] permits
    /// first.
    pub async fn verify_password(&self, password: &str, phc: Option<&str>) -> bool {
        let Ok(permit) = self.argon2_slots.clone().acquire_owned().await else {
            return false;
        };
        let hasher = self.passwords.clone();
        let password = Zeroizing::new(password.to_owned());
        let phc = phc.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            // Held until the run is done, even when the request is gone.
            let _permit = permit;
            if let Some(phc) = phc {
                hasher.verify(&password, &phc)
            } else {
                hasher.verify_dummy(&password);
                false
            }
        })
        .await
        .unwrap_or(false)
    }

    /// Hashes a new password on a blocking thread, with one of the
    /// [`ARGON2_CONCURRENCY`] permits.
    pub async fn hash_password(&self, password: &str) -> Result<String, AppError> {
        let permit = self
            .argon2_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|error| AppError::internal(&error))?;
        let hasher = self.passwords.clone();
        let password = Zeroizing::new(password.to_owned());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hasher.hash(&password)
        })
        .await
        .map_err(|error| AppError::internal(&error))?
        .map_err(AppError::from)
    }

    /// Renders `email` in `locale` with the install's brand and hands it to
    /// the mailer.
    pub async fn send_auth_email(
        &self,
        to: &str,
        email: &AuthEmail,
        locale: Locale,
    ) -> Result<(), AppError> {
        let rendered = weldid_mail::render(email, locale, &self.mail_branding)?;
        self.mailer.send(rendered.to(to)).await?;
        Ok(())
    }

    /// The second factors `user` has enrolled (a confirmed authenticator
    /// app, passkeys, unused recovery codes), read from the database on
    /// every call: every assessment (sign-in steps, account pages, code
    /// issuance, the token endpoint, refresh) sees a factor enrolled or
    /// removed a moment ago.
    pub async fn enrolled_second_factors(
        &self,
        issuer: Issuer,
        user: &User,
    ) -> Result<Vec<FactorKind>, AppError> {
        Ok(self
            .store
            .enrolled_second_factors(issuer, &user.id)
            .await?
            .kinds())
    }

    /// What the assessment needs to know about `user`, read now: whether
    /// the address must sign in through SSO included, so turning
    /// enforcement on (or a domain's suspension) counts at the next token,
    /// refresh or account request.
    pub async fn user_state(&self, issuer: Issuer, user: &User) -> Result<UserState, AppError> {
        Ok(UserState {
            active: user.status == UserStatus::Active && user.deleted_at.is_none(),
            email_verified: user.email_verified_at.is_some(),
            enrolled_second_factors: self.enrolled_second_factors(issuer, user).await?,
            sso_required: crate::sso::is_enforced(self, issuer, &user.email_normalized).await?,
        })
    }

    /// The static file named `path` (`P/assets/{path}`).
    pub fn asset(&self, path: &str) -> Option<&Asset> {
        self.assets.get(path)
    }
}
