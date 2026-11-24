//! Fixtures shared by the repository tests.

use serde_json::json;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use weldid_core::factor::{FactorKind, ProvenFactor};
use weldid_core::ids::{AuthRequestId, FlowId, RefreshFamilyId, RefreshTokenId, SessionId, UserId};
use weldid_store::auth_requests::{AuthRequest, NewAuthRequest};
use weldid_store::flows::{Flow, FlowKind, NewFlow};
use weldid_store::refresh_tokens::{NewRefreshToken, RefreshToken};
use weldid_store::sessions::{NewSession, Session, SessionBinding};
use weldid_store::users::{NewUser, User};
use weldid_store::{Issuer, Store};

/// The tests' clock: a fixed instant, microsecond-exact like `timestamptz`.
pub fn t0() -> OffsetDateTime {
    datetime!(2026-11-16 12:00:00 UTC)
}

pub fn minutes(n: i64) -> Duration {
    Duration::minutes(n)
}

/// A random 32-byte value, standing in for a token or code hash.
pub fn hash() -> Vec<u8> {
    weldid_core::crypto::random_bytes::<32>().to_vec()
}

pub fn new_user(email: &str) -> NewUser {
    NewUser {
        id: UserId::generate(),
        email: email.to_owned(),
        email_normalized: email.to_ascii_lowercase(),
        email_verified_at: None,
        name: String::from("Ada Lovelace"),
        given_name: Some(String::from("Ada")),
        family_name: Some(String::from("Lovelace")),
        picture_url: None,
        locale: None,
        password_hash: Some(String::from("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")),
        metadata: json!({}),
    }
}

pub async fn user(store: &Store, issuer: Issuer, email: &str) -> User {
    store
        .create_user(store.pool(), issuer, &new_user(email), t0())
        .await
        .unwrap()
}

/// An anonymous session that expires an hour after `t0`.
pub async fn session(store: &Store, issuer: Issuer) -> (Session, Vec<u8>) {
    let token_hash = hash();
    let session = store
        .create_session(
            store.pool(),
            issuer,
            &NewSession {
                id: SessionId::generate(),
                token_hash: token_hash.clone(),
                csrf_token: String::from("csrf-anonymous"),
                idle_expires_at: t0() + minutes(60),
                absolute_expires_at: t0() + minutes(60),
                ip: Some(String::from("192.0.2.1")),
                user_agent: Some(String::from("test")),
            },
            t0(),
        )
        .await
        .unwrap();
    (session, token_hash)
}

pub fn password_factor(at: OffsetDateTime) -> ProvenFactor {
    ProvenFactor {
        kind: FactorKind::Password,
        at,
    }
}

/// A session signed in as `user` (password at `t0`), idle 7 days, absolute
/// 30 days. Returns the session and its cookie token hash.
pub async fn signed_in_session(store: &Store, issuer: Issuer, user: &User) -> (Session, Vec<u8>) {
    let (anonymous, _) = session(store, issuer).await;
    let token_hash = hash();
    let session = store
        .bind_session_user_and_rotate(
            store.pool(),
            issuer,
            &anonymous.id,
            &SessionBinding {
                user_id: user.id.clone(),
                new_token_hash: token_hash.clone(),
                new_csrf_token: String::from("csrf-signed-in"),
                factor: password_factor(t0()),
                idle_expires_at: t0() + Duration::days(7),
                absolute_expires_at: t0() + Duration::days(30),
            },
            t0(),
        )
        .await
        .unwrap()
        .expect("bound");
    (session, token_hash)
}

pub fn new_auth_request(session_id: &SessionId) -> NewAuthRequest {
    NewAuthRequest {
        id: AuthRequestId::generate(),
        session_id: session_id.clone(),
        client_id: String::from("weldsuite-web"),
        redirect_uri: String::from("https://app.example.com/auth/sso-callback"),
        scope: String::from("openid profile email offline_access"),
        state: Some(String::from("state-1")),
        nonce: Some(String::from("nonce-1")),
        code_challenge: String::from("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        prompt: None,
        max_age: Some(3600),
        login_hint: None,
        ui_locales: Some(String::from("nl en")),
        acr_values: None,
        resource: None,
        expires_at: t0() + minutes(30),
    }
}

pub async fn auth_request(store: &Store, issuer: Issuer, session_id: &SessionId) -> AuthRequest {
    store
        .create_auth_request(store.pool(), issuer, &new_auth_request(session_id), t0())
        .await
        .unwrap()
}

pub async fn flow(store: &Store, issuer: Issuer, session_id: &SessionId, kind: FlowKind) -> Flow {
    store
        .create_flow(
            store.pool(),
            issuer,
            &NewFlow {
                id: FlowId::generate(),
                session_id: session_id.clone(),
                kind,
                auth_request_id: None,
                email_normalized: Some(String::from("ada@example.com")),
                user_id: None,
                data: json!({ "step": "email" }),
                expires_at: t0() + minutes(30),
            },
            t0(),
        )
        .await
        .unwrap()
}

pub fn new_refresh_token(
    user: &User,
    session_id: Option<&SessionId>,
    code_hash: Option<&[u8]>,
) -> NewRefreshToken {
    NewRefreshToken {
        id: RefreshTokenId::generate(),
        token_hash: hash(),
        family_id: RefreshFamilyId::generate(),
        client_id: String::from("weldsuite-web"),
        user_id: user.id.clone(),
        session_id: session_id.cloned(),
        authorization_code_hash: code_hash.map(<[u8]>::to_vec),
        scope: String::from("openid offline_access"),
        auth_time: t0(),
        amr: vec![String::from("pwd")],
        acr: Some(String::from("1")),
        expires_at: t0() + Duration::days(90),
        idle_expires_at: t0() + Duration::days(30),
        tenant_ref: None,
    }
}

pub async fn refresh_token(
    store: &Store,
    issuer: Issuer,
    user: &User,
    session_id: Option<&SessionId>,
) -> RefreshToken {
    store
        .create_refresh_token(
            store.pool(),
            issuer,
            &new_refresh_token(user, session_id, None),
            t0(),
        )
        .await
        .unwrap()
}

/// Whether a refresh token row is revoked, read past the repositories.
pub async fn is_revoked(store: &Store, id: &RefreshTokenId) -> bool {
    sqlx::query_scalar::<_, bool>("select revoked_at is not null from refresh_tokens where id = $1")
        .bind(id.as_str())
        .fetch_one(store.pool())
        .await
        .unwrap()
}
