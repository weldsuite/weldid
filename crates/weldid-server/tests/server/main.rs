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

mod account_pages;
mod accounts;
mod admin_api;
mod advisories;
mod avatars;
mod cli_import;
mod cli_ops;
mod clients;
mod complete;
mod consent;
mod consent_support;
mod errors_and_pages;
mod federation_account;
mod federation_callbacks;
mod federation_signin;
mod federation_support;
mod host_and_headers;
mod keys;
mod metadata_document_keys;
mod metadata_documents;
mod mfa_enrolment;
mod mfa_federation;
mod mfa_policy;
mod mfa_support;
mod mfa_totp;
mod new_addresses;
mod oidc_client_credentials;
mod oidc_code_flow;
mod oidc_endpoints;
mod oidc_refresh;
mod oidc_support;
mod ops_and_startup;
mod passkey_ceremonies;
mod passkey_support;
mod registration;
mod security_txt;
mod sessions;
mod signin_codes;
mod signin_enumeration;
mod signin_flows;
mod signin_routes;
mod signin_sessions;
mod signin_support;
mod sso_admin;
mod sso_callbacks;
mod sso_domains;
mod sso_enforce;
mod sso_saml;
mod sso_signin;
mod sso_support;
mod staff_and_desktop;
mod step_up;
mod support;
mod tenant_selection;
mod tokens;
