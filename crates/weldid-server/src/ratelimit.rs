//! Rate limits: the [`Limiter`] trait, [`MemoryLimiter`] (one replica) and
//! [`ValkeyLimiter`] (shared). See ARCHITECTURE.md ("Rate limits").
//!
//! Fixed windows: a [`Rule`] allows `limit` checks per `window` per key, and
//! every check counts, allowed or not, until the caller releases it
//! ([`Limiter::release`]): the sign-in limits release a credential check
//! that succeeded, so they cap failed guesses. Keys are what the caller limits on
//! (an issuer and an email, IP or client id, see
//! [`AppState::rate_limit`](crate::AppState::rate_limit)); they are hashed
//! before they are kept, so neither Valkey nor memory holds an email.
//!
//! When Valkey can't answer, a rule decides by its [`FailMode`]: page views
//! fail open (a Valkey outage must not take sign-in pages down), credential
//! checks fail closed (an outage must not lift the limits that stop
//! guessing).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration as StdDuration;

use time::{Duration, OffsetDateTime};
use weldid_core::clock::Clock;
use weldid_core::crypto::sha256;
use weldid_mail::BoxFuture;

/// What a limiter does when its backend can't answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    /// Allow the request.
    Open,
    /// Refuse the request.
    Closed,
}

/// One limit. See ARCHITECTURE.md ("Rate limits").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Sign-in attempts per account (any factor, TOTP and recovery codes
    /// included): 10 per 15 minutes.
    SignInPerAccount,
    /// Sign-in attempts per client IP: 50 per 15 minutes.
    SignInPerIp,
    /// Second-factor checks per account (authenticator and recovery codes,
    /// passkeys at the sign-in's second step), whatever the network: 50 per
    /// day, on top of [`Rule::SignInPerAccount`]'s 10 per 15 minutes for the
    /// same checks. Whoever reaches the second step proved the first factor,
    /// so these are the guesses of someone who may hold the password; the
    /// day's cap keeps an authenticator code's odds against them at a few
    /// percent a year.
    SecondFactorPerAccount,
    /// Code emails per address: 5 per hour.
    CodeSendPerEmail,
    /// Sign-ups per client IP: 10 per hour.
    SignUpPerIp,
    /// Accounts with a new address of the install's own (`[new_addresses]`)
    /// per client IP: 5 per day. No email proves these sign-ups.
    NewAddressPerIp,
    /// Look-ups of whether a new address is free per client IP: 60 per 10
    /// minutes.
    AddressCheckPerIp,
    /// Token and revocation requests per confidential client once it has
    /// authenticated (a runaway job), and admin API requests per client: 600
    /// per minute. Never counted for a client id nobody has proven: anyone
    /// could spend a shared client's budget for everyone.
    TokenPerClient,
    /// Token and revocation requests per client IP: 600 per minute, checked
    /// before the client authenticates (a `client_secret_basic` or
    /// `client_secret_post` request costs an Argon2id verify, a made-up
    /// client id's too).
    TokenPerIp,
    /// New anonymous browser sessions per client IP: 600 per hour (a page
    /// view without a cookie creates one).
    AnonymousSessionPerIp,
    /// Authorization requests per client IP: 300 per 5 minutes (each one
    /// stores an auth request).
    AuthorizePerIp,
    /// Client registrations (RFC 7591) per client IP: 20 per hour (each one
    /// stores a client).
    RegisterPerIp,
    /// Client ID metadata documents fetched for one client IP's
    /// authorization requests: 30 per 5 minutes (each fetch not answered
    /// from the cache is an outbound request to a URL the client chose).
    MetadataFetchPerIp,
}

impl Rule {
    pub const ALL: [Rule; 13] = [
        Rule::SignInPerAccount,
        Rule::SignInPerIp,
        Rule::SecondFactorPerAccount,
        Rule::CodeSendPerEmail,
        Rule::SignUpPerIp,
        Rule::NewAddressPerIp,
        Rule::AddressCheckPerIp,
        Rule::TokenPerClient,
        Rule::TokenPerIp,
        Rule::AnonymousSessionPerIp,
        Rule::AuthorizePerIp,
        Rule::RegisterPerIp,
        Rule::MetadataFetchPerIp,
    ];

    /// Stable name, used in Valkey keys and as a metrics label.
    pub fn name(self) -> &'static str {
        match self {
            Rule::SignInPerAccount => "sign_in_account",
            Rule::SignInPerIp => "sign_in_ip",
            Rule::SecondFactorPerAccount => "second_factor_account",
            Rule::CodeSendPerEmail => "code_send_email",
            Rule::SignUpPerIp => "sign_up_ip",
            Rule::NewAddressPerIp => "new_address_ip",
            Rule::AddressCheckPerIp => "address_check_ip",
            Rule::TokenPerClient => "token_client",
            Rule::TokenPerIp => "token_ip",
            Rule::AnonymousSessionPerIp => "anonymous_session_ip",
            Rule::AuthorizePerIp => "authorize_ip",
            Rule::RegisterPerIp => "register_ip",
            Rule::MetadataFetchPerIp => "metadata_fetch_ip",
        }
    }

    /// Checks allowed per window.
    pub fn limit(self) -> u64 {
        match self {
            Rule::SignInPerAccount | Rule::SignUpPerIp => 10,
            Rule::SignInPerIp | Rule::SecondFactorPerAccount => 50,
            Rule::CodeSendPerEmail | Rule::NewAddressPerIp => 5,
            Rule::AddressCheckPerIp => 60,
            Rule::TokenPerClient | Rule::TokenPerIp | Rule::AnonymousSessionPerIp => 600,
            Rule::AuthorizePerIp => 300,
            Rule::RegisterPerIp => 20,
            Rule::MetadataFetchPerIp => 30,
        }
    }

    pub fn window(self) -> Duration {
        match self {
            Rule::SignInPerAccount | Rule::SignInPerIp => Duration::minutes(15),
            Rule::CodeSendPerEmail
            | Rule::SignUpPerIp
            | Rule::AnonymousSessionPerIp
            | Rule::RegisterPerIp => Duration::hours(1),
            Rule::TokenPerClient | Rule::TokenPerIp => Duration::minutes(1),
            Rule::AuthorizePerIp | Rule::MetadataFetchPerIp => Duration::minutes(5),
            Rule::AddressCheckPerIp => Duration::minutes(10),
            Rule::SecondFactorPerAccount | Rule::NewAddressPerIp => Duration::days(1),
        }
    }

    /// What happens when the limiter can't count. Closed for everything that
    /// checks or sends a credential (guessing, code emails, account
    /// creation) and for client registration (it stores what anyone sends);
    /// open for page views, metadata fetches, and for the token endpoint, whose
    /// limit is about load (client secrets are 32+ random characters, so
    /// guessing them is not the threat) and which every signed-in client
    /// needs every few minutes.
    pub fn fail_mode(self) -> FailMode {
        match self {
            Rule::SignInPerAccount
            | Rule::SignInPerIp
            | Rule::SecondFactorPerAccount
            | Rule::CodeSendPerEmail
            | Rule::SignUpPerIp
            | Rule::NewAddressPerIp
            | Rule::AddressCheckPerIp
            | Rule::RegisterPerIp => FailMode::Closed,
            Rule::TokenPerClient
            | Rule::TokenPerIp
            | Rule::AnonymousSessionPerIp
            | Rule::AuthorizePerIp
            | Rule::MetadataFetchPerIp => FailMode::Open,
        }
    }

    fn window_secs(self) -> i64 {
        self.window().whole_seconds().max(1)
    }
}

/// The answer to one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    /// When refused: seconds until the window ends.
    pub retry_after: Option<u64>,
}

impl Decision {
    pub const ALLOW: Decision = Decision {
        allowed: true,
        retry_after: None,
    };

    fn refuse(retry_after: u64) -> Decision {
        Decision {
            allowed: false,
            retry_after: Some(retry_after.max(1)),
        }
    }
}

/// Counts checks per rule and key.
pub trait Limiter: Send + Sync {
    /// Counts one check of `key` against `rule` and says whether it is
    /// within the limit.
    fn check<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, Decision>;

    /// Takes back one count of `key` in the current window (never below
    /// zero): for a check that was counted and then succeeded. Best effort:
    /// when the backend can't answer, the count stays.
    fn release<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, ()>;
}

/// The window a time falls in, and the seconds left in it.
fn window_of(rule: Rule, now: OffsetDateTime) -> (i64, u64) {
    let secs = rule.window_secs();
    let at = now.unix_timestamp();
    let index = at.div_euclid(secs);
    let left = secs - at.rem_euclid(secs);
    (index, u64::try_from(left).unwrap_or(1))
}

/// The SHA-256 of a key, so emails and IPs are not kept as they are.
fn key_digest(key: &str) -> [u8; 32] {
    sha256(key.as_bytes())
}

/// Window index and count, per rule and key digest.
type Counters = HashMap<(Rule, [u8; 32]), (i64, u64)>;

/// Fixed-window counters in this process's memory: the limiter without
/// Valkey (each replica counts on its own). Memory is bounded: at
/// `capacity` keys, counters of past windows are dropped first, then the
/// lowest counts.
pub struct MemoryLimiter {
    clock: Arc<dyn Clock>,
    capacity: usize,
    counters: Mutex<Counters>,
}

impl MemoryLimiter {
    /// Room for this many keys before eviction.
    pub const DEFAULT_CAPACITY: usize = 100_000;

    pub fn new(clock: Arc<dyn Clock>) -> MemoryLimiter {
        MemoryLimiter::with_capacity(clock, Self::DEFAULT_CAPACITY)
    }

    pub fn with_capacity(clock: Arc<dyn Clock>, capacity: usize) -> MemoryLimiter {
        MemoryLimiter {
            clock,
            capacity: capacity.max(1),
            counters: Mutex::new(HashMap::new()),
        }
    }

    /// Keys currently counted.
    pub fn len(&self) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn evict(counters: &mut Counters, now: OffsetDateTime, capacity: usize) {
        counters.retain(|(rule, _), (window, _)| window_of(*rule, now).0 == *window);
        if counters.len() < capacity {
            return;
        }
        // Still full of live windows: drop the half with the lowest counts,
        // which matter least for any limit.
        let mut counts: Vec<u64> = counters.values().map(|(_, count)| *count).collect();
        counts.sort_unstable();
        let threshold = counts.get(counts.len() / 2).copied().unwrap_or(0);
        counters.retain(|_, (_, count)| *count > threshold);
        if counters.len() >= capacity {
            counters.clear();
        }
    }

    fn check_now(&self, rule: Rule, key: &str) -> Decision {
        let now = self.clock.now();
        let (window, left) = window_of(rule, now);
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = (rule, key_digest(key));
        if !counters.contains_key(&slot) && counters.len() >= self.capacity {
            Self::evict(&mut counters, now, self.capacity);
        }
        let entry = counters.entry(slot).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 <= rule.limit() {
            Decision::ALLOW
        } else {
            Decision::refuse(left)
        }
    }
}

impl Limiter for MemoryLimiter {
    fn check<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, Decision> {
        let decision = self.check_now(rule, key);
        Box::pin(async move { decision })
    }

    fn release<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, ()> {
        let (window, _) = window_of(rule, self.clock.now());
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = counters.get_mut(&(rule, key_digest(key)))
            && entry.0 == window
        {
            entry.1 = entry.1.saturating_sub(1);
        }
        drop(counters);
        Box::pin(async {})
    }
}

impl std::fmt::Debug for MemoryLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryLimiter")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

/// Counters in Valkey, shared by every replica: `INCR` and `EXPIRE` in one
/// `MULTI` per check, on the key `weldid:rl:{rule}:{sha256(key)}:{window}`.
pub struct ValkeyLimiter {
    connection: redis::aio::ConnectionManager,
    clock: Arc<dyn Clock>,
}

impl ValkeyLimiter {
    /// How long one check may take before it counts as a failure.
    const TIMEOUT: StdDuration = StdDuration::from_millis(500);

    /// Connects lazily (the first check connects), so a Valkey that is down
    /// at start doesn't stop the server; rules decide by their fail mode
    /// until it answers.
    pub fn new(url: &str, clock: Arc<dyn Clock>) -> Result<ValkeyLimiter, redis::RedisError> {
        let client = redis::Client::open(url)?;
        let config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(Self::TIMEOUT))
            .set_response_timeout(Some(Self::TIMEOUT))
            .set_number_of_retries(1);
        let connection = client.get_connection_manager_lazy(config)?;
        Ok(ValkeyLimiter { connection, clock })
    }

    /// The Valkey key of a check.
    pub fn redis_key(rule: Rule, key: &str, window: i64) -> String {
        let digest = key_digest(key);
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        format!("weldid:rl:{}:{hex}:{window}", rule.name())
    }

    async fn count(&self, rule: Rule, key: &str, window: i64) -> Result<u64, redis::RedisError> {
        let redis_key = Self::redis_key(rule, key, window);
        let mut connection = self.connection.clone();
        let ttl = rule.window_secs() + 1;
        let (count,): (u64,) = redis::pipe()
            .atomic()
            .incr(&redis_key, 1)
            .expire(&redis_key, ttl)
            .ignore()
            .query_async(&mut connection)
            .await?;
        Ok(count)
    }

    /// Decrements an existing, positive counter (a missing key stays
    /// missing: a release never creates a negative count).
    async fn uncount(&self, rule: Rule, key: &str, window: i64) -> Result<(), redis::RedisError> {
        let redis_key = Self::redis_key(rule, key, window);
        let mut connection = self.connection.clone();
        let _: i64 = redis::cmd("EVAL")
            .arg(
                "local n = tonumber(redis.call('GET', KEYS[1]) or '0') \
                 if n > 0 then redis.call('DECR', KEYS[1]) end \
                 return 0",
            )
            .arg(1)
            .arg(&redis_key)
            .query_async(&mut connection)
            .await?;
        Ok(())
    }
}

impl Limiter for ValkeyLimiter {
    fn check<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, Decision> {
        Box::pin(async move {
            let (window, left) = window_of(rule, self.clock.now());
            match tokio::time::timeout(Self::TIMEOUT, self.count(rule, key, window)).await {
                Ok(Ok(count)) if count <= rule.limit() => Decision::ALLOW,
                Ok(Ok(_)) => Decision::refuse(left),
                Ok(Err(error)) => {
                    tracing::warn!(rule = rule.name(), error = %error, "rate limiter unavailable");
                    on_failure(rule)
                }
                Err(_) => {
                    tracing::warn!(rule = rule.name(), "rate limiter timed out");
                    on_failure(rule)
                }
            }
        })
    }

    fn release<'a>(&'a self, rule: Rule, key: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (window, _) = window_of(rule, self.clock.now());
            match tokio::time::timeout(Self::TIMEOUT, self.uncount(rule, key, window)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!(rule = rule.name(), error = %error, "rate limiter release failed");
                }
                Err(_) => tracing::warn!(rule = rule.name(), "rate limiter release timed out"),
            }
        })
    }
}

fn on_failure(rule: Rule) -> Decision {
    match rule.fail_mode() {
        FailMode::Open => Decision::ALLOW,
        FailMode::Closed => Decision::refuse(60),
    }
}

impl std::fmt::Debug for ValkeyLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyLimiter").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weldid_core::clock::FixedClock;

    fn limiter(capacity: usize) -> (Arc<FixedClock>, MemoryLimiter) {
        let clock = Arc::new(FixedClock::default());
        let limiter = MemoryLimiter::with_capacity(clock.clone(), capacity);
        (clock, limiter)
    }

    #[test]
    fn rules_match_the_architecture() {
        assert_eq!(Rule::SignInPerAccount.limit(), 10);
        assert_eq!(Rule::SignInPerAccount.window(), Duration::minutes(15));
        assert_eq!(Rule::SignInPerIp.limit(), 50);
        assert_eq!(Rule::SecondFactorPerAccount.limit(), 50);
        assert_eq!(Rule::SecondFactorPerAccount.window(), Duration::days(1));
        assert_eq!(Rule::CodeSendPerEmail.limit(), 5);
        assert_eq!(Rule::CodeSendPerEmail.window(), Duration::hours(1));
        assert_eq!(Rule::SignUpPerIp.limit(), 10);
        assert_eq!(Rule::NewAddressPerIp.limit(), 5);
        assert_eq!(Rule::NewAddressPerIp.window(), Duration::days(1));
        assert_eq!(Rule::TokenPerClient.limit(), 600);
        assert_eq!(Rule::TokenPerClient.window(), Duration::minutes(1));
        assert_eq!(Rule::TokenPerIp.limit(), 600);
        assert_eq!(Rule::TokenPerIp.window(), Duration::minutes(1));
        assert_eq!(Rule::TokenPerIp.fail_mode(), FailMode::Open);
        for rule in [
            Rule::SignInPerAccount,
            Rule::SignInPerIp,
            Rule::SecondFactorPerAccount,
            Rule::CodeSendPerEmail,
            Rule::SignUpPerIp,
            Rule::NewAddressPerIp,
            Rule::AddressCheckPerIp,
        ] {
            assert_eq!(rule.fail_mode(), FailMode::Closed, "{rule:?}");
        }
        assert_eq!(Rule::AnonymousSessionPerIp.fail_mode(), FailMode::Open);
        let names: std::collections::HashSet<_> = Rule::ALL.iter().map(|r| r.name()).collect();
        assert_eq!(names.len(), Rule::ALL.len());
    }

    #[tokio::test]
    async fn fixed_window_counts_every_check_and_resets() {
        let (clock, limiter) = limiter(100);
        for _ in 0..5 {
            assert!(
                limiter
                    .check(Rule::CodeSendPerEmail, "platform:a@x.nl")
                    .await
                    .allowed
            );
        }
        let refused = limiter
            .check(Rule::CodeSendPerEmail, "platform:a@x.nl")
            .await;
        assert!(!refused.allowed);
        assert!(refused.retry_after.is_some_and(|s| (1..=3600).contains(&s)));
        // Other keys and rules count separately.
        assert!(
            limiter
                .check(Rule::CodeSendPerEmail, "platform:b@x.nl")
                .await
                .allowed
        );
        assert!(
            limiter
                .check(Rule::SignUpPerIp, "platform:a@x.nl")
                .await
                .allowed
        );
        // The next window starts from zero.
        clock.advance(Duration::hours(1));
        assert!(
            limiter
                .check(Rule::CodeSendPerEmail, "platform:a@x.nl")
                .await
                .allowed
        );
    }

    #[test]
    fn memory_stays_bounded() {
        let (clock, limiter) = limiter(10);
        for i in 0..100 {
            limiter.check_now(Rule::SignInPerIp, &format!("ip{i}"));
            assert!(limiter.len() <= 10);
        }
        clock.advance(Duration::hours(1));
        limiter.check_now(Rule::SignInPerIp, "fresh");
        assert!(limiter.len() <= 10);
    }

    #[test]
    fn eviction_keeps_the_busy_keys() {
        let (_, limiter) = limiter(10);
        for _ in 0..60 {
            limiter.check_now(Rule::SignInPerIp, "attacker");
        }
        // Many quiet keys fill the table and force evictions...
        for i in 0..50 {
            limiter.check_now(Rule::SignInPerIp, &format!("quiet{i}"));
        }
        // ...but the key over its limit is still counted.
        assert!(!limiter.check_now(Rule::SignInPerIp, "attacker").allowed);
    }

    #[test]
    fn valkey_keys_hide_the_subject() {
        let key = ValkeyLimiter::redis_key(Rule::CodeSendPerEmail, "platform:ann@example.com", 42);
        assert!(key.starts_with("weldid:rl:code_send_email:"));
        assert!(key.ends_with(":42"));
        assert!(!key.contains("ann"));
        assert_eq!(key.len(), "weldid:rl:code_send_email:".len() + 64 + 3);
    }

    #[test]
    fn failures_follow_the_rule() {
        assert!(on_failure(Rule::AnonymousSessionPerIp).allowed);
        assert!(on_failure(Rule::TokenPerClient).allowed);
        assert!(!on_failure(Rule::SignInPerAccount).allowed);
        assert!(!on_failure(Rule::CodeSendPerEmail).allowed);
    }

    #[tokio::test]
    async fn unreachable_valkey_uses_the_fail_mode() {
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::default());
        // Port 1 on loopback: nothing listens, the connection is refused.
        let limiter = ValkeyLimiter::new("redis://127.0.0.1:1/", clock).unwrap();
        assert!(
            limiter
                .check(Rule::AnonymousSessionPerIp, "ip")
                .await
                .allowed
        );
        assert!(!limiter.check(Rule::SignInPerAccount, "acct").await.allowed);
        // A release that can't reach Valkey changes nothing and doesn't hang.
        limiter.release(Rule::SignInPerAccount, "acct").await;
    }

    #[tokio::test]
    async fn a_release_takes_back_one_count_of_this_window() {
        let (clock, limiter) = limiter(100);
        let rule = Rule::SignInPerAccount;
        // Checks that succeed and are released never add up.
        for _ in 0..3 * rule.limit() {
            assert!(limiter.check(rule, "platform:acct:a").await.allowed);
            limiter.release(rule, "platform:acct:a").await;
        }
        // Unreleased checks (failures) still reach the limit.
        for _ in 0..rule.limit() {
            assert!(limiter.check(rule, "platform:acct:a").await.allowed);
        }
        assert!(!limiter.check(rule, "platform:acct:a").await.allowed);
        // A release takes back one count: one more check fits, then none.
        limiter.release(rule, "platform:acct:a").await;
        limiter.release(rule, "platform:acct:a").await;
        assert!(limiter.check(rule, "platform:acct:a").await.allowed);
        assert!(!limiter.check(rule, "platform:acct:a").await.allowed);

        // Never below zero: releases without checks give nothing in advance.
        for _ in 0..5 {
            limiter.release(rule, "platform:acct:b").await;
        }
        for _ in 0..rule.limit() {
            assert!(limiter.check(rule, "platform:acct:b").await.allowed);
        }
        assert!(!limiter.check(rule, "platform:acct:b").await.allowed);

        // A release in the next window doesn't touch it.
        for _ in 0..rule.limit() {
            assert!(limiter.check(rule, "platform:acct:c").await.allowed);
        }
        clock.advance(rule.window());
        limiter.release(rule, "platform:acct:c").await;
        for _ in 0..rule.limit() {
            assert!(limiter.check(rule, "platform:acct:c").await.allowed);
        }
        assert!(!limiter.check(rule, "platform:acct:c").await.allowed);
    }
}
