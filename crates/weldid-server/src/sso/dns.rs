//! The TXT lookup behind a domain proof: [`TxtResolver`], answered in
//! production by [`SystemResolver`] (hickory-resolver over the system's
//! resolver configuration: in a pod, the cluster's DNS) and in tests by
//! [`FakeDns`].
//!
//! Names are looked up fully qualified (`_weldsuite-sso.acme.com.`), so a
//! resolver's search domains never get a say. A lookup that fails (a
//! timeout, SERVFAIL, a refused query) is [`TxtAnswer::Failed`], which
//! changes nothing about a domain; only a definite "no such record"
//! ([`TxtAnswer::NotFound`]) or records without the value count against it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use hickory_resolver::TokioResolver;

use hickory_resolver::proto::rr::RData;

/// A boxed future, as the trait returns it.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The longest a lookup may take, whatever the resolver's own timeouts.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// At most this many TXT records of at most this many bytes each are read.
const MAX_RECORDS: usize = 50;
const MAX_RECORD_BYTES: usize = 4096;

/// What a TXT lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxtAnswer {
    /// The records at the name, each the concatenation of its strings
    /// (invalid UTF-8 dropped).
    Records(Vec<String>),
    /// No TXT record there: the name doesn't exist, or has no TXT data.
    NotFound,
    /// The resolver gave no usable answer.
    Failed,
}

/// Looks up TXT records.
pub trait TxtResolver: Send + Sync {
    /// The TXT records at `name`, a fully qualified name ending in `.`.
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, TxtAnswer>;
}

/// The production resolver: the system's configuration (`resolv.conf` on
/// Linux), plain DNS. Built on first use, so a missing configuration
/// fails the checks (logged), never the server's start.
#[derive(Default)]
pub struct SystemResolver {
    resolver: OnceLock<Option<TokioResolver>>,
}

impl std::fmt::Debug for SystemResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemResolver").finish_non_exhaustive()
    }
}

impl SystemResolver {
    pub fn new() -> SystemResolver {
        SystemResolver::default()
    }

    fn resolver(&self) -> Option<&TokioResolver> {
        self.resolver
            .get_or_init(|| {
                TokioResolver::builder_tokio()
                    .and_then(hickory_resolver::ResolverBuilder::build)
                    .map_err(|error| {
                        tracing::error!(error = %error, "SSO domain checks: no DNS resolver");
                    })
                    .ok()
            })
            .as_ref()
    }
}

impl TxtResolver for SystemResolver {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, TxtAnswer> {
        Box::pin(async move {
            let Some(resolver) = self.resolver() else {
                return TxtAnswer::Failed;
            };
            match tokio::time::timeout(LOOKUP_TIMEOUT, resolver.txt_lookup(name)).await {
                Ok(Ok(lookup)) => {
                    let records: Vec<String> = lookup
                        .answers()
                        .iter()
                        .filter_map(|record| match &record.data {
                            RData::TXT(txt) => {
                                let bytes: Vec<u8> = txt
                                    .txt_data
                                    .iter()
                                    .flat_map(|part| part.iter().copied())
                                    .take(MAX_RECORD_BYTES)
                                    .collect();
                                String::from_utf8(bytes).ok()
                            }
                            _ => None,
                        })
                        .take(MAX_RECORDS)
                        .collect();
                    if records.is_empty() {
                        TxtAnswer::NotFound
                    } else {
                        TxtAnswer::Records(records)
                    }
                }
                Ok(Err(error)) if error.is_no_records_found() => TxtAnswer::NotFound,
                Ok(Err(error)) => {
                    tracing::warn!(error = %error, "SSO domain lookup failed");
                    TxtAnswer::Failed
                }
                Err(_) => {
                    tracing::warn!("SSO domain lookup timed out");
                    TxtAnswer::Failed
                }
            }
        })
    }
}

/// A resolver for tests: answers from a table. A name not in it is
/// [`TxtAnswer::NotFound`].
#[derive(Debug, Default)]
pub struct FakeDns {
    answers: Mutex<HashMap<String, TxtAnswer>>,
    lookups: Mutex<Vec<String>>,
}

impl FakeDns {
    pub fn new() -> FakeDns {
        FakeDns::default()
    }

    /// Answers `name` (fully qualified, with the trailing dot) with these
    /// records from now on.
    pub fn set_txt(&self, name: &str, records: &[&str]) {
        self.set(
            name,
            TxtAnswer::Records(records.iter().map(|r| (*r).to_owned()).collect()),
        );
    }

    /// Answers `name` with `answer` from now on.
    pub fn set(&self, name: &str, answer: TxtAnswer) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), answer);
    }

    /// `name` has no record from now on.
    pub fn remove(&self, name: &str) {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    /// The names looked up so far, in order.
    pub fn lookups(&self) -> Vec<String> {
        self.lookups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TxtResolver for FakeDns {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, TxtAnswer> {
        self.lookups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
        let answer = self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
            .unwrap_or(TxtAnswer::NotFound);
        Box::pin(std::future::ready(answer))
    }
}
