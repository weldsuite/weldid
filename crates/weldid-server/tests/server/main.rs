//! The server's foundation, through the router (`tower::ServiceExt`) with a
//! fresh database per test, an in-memory mailer and a fixed clock. See
//! `weldid_server::testing`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    unreachable_pub,
    reason = "tests: a failed unwrap is a failed test, and a scenario reads best in one function"
)]

mod clients;
mod complete;
mod errors_and_pages;
mod host_and_headers;
mod keys;
mod ops_and_startup;
mod sessions;
mod support;
mod tokens;
