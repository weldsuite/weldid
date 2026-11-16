//! Grants (consent): one per user and client, scopes only ever added by a
//! consent, revoked with that client's refresh tokens of that user only.

use time::Duration;
use weldid_core::ids::{GrantId, UserId};
use weldid_store::client_grants::{ClientGrant, NewClientGrant};
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store};

use crate::support::{is_revoked, new_refresh_token, t0, user};

const P: Issuer = Issuer::Platform;
const CLIENT: &str = "https://app.example.com/oauth/client.json";

async fn consent(
    s: &Store,
    issuer: Issuer,
    user_id: &UserId,
    client_id: &str,
    scope: &str,
    at: time::OffsetDateTime,
) -> ClientGrant {
    s.record_client_grant(
        s.pool(),
        issuer,
        &NewClientGrant {
            id: GrantId::generate(),
            user_id: user_id.clone(),
            client_id: client_id.to_owned(),
            client_name: String::from("Example"),
            redirect_host: String::from("app.example.com"),
            scope: scope.to_owned(),
        },
        at,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_wider_consent_adds_scopes_to_the_one_grant() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let first = consent(s, P, &ada.id, CLIENT, "openid email openid", t0()).await;
    assert_eq!(first.scope, "email openid");
    assert!(first.covers("openid"));
    assert!(first.covers("email openid"));
    assert!(!first.covers("openid profile"));

    let later = t0() + Duration::days(1);
    let wider = consent(s, P, &ada.id, CLIENT, "openid profile", later).await;
    assert_eq!(wider.id, first.id, "one grant per user and client");
    assert_eq!(wider.scope, "email openid profile", "never narrowed");
    assert_eq!(wider.created_at, t0());
    assert_eq!(wider.updated_at, later);
    assert_eq!(s.list_client_grants(P, &ada.id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn grants_are_per_issuer_and_per_user() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let staff_ada = user(s, Issuer::Staff, "ada@example.com").await;
    consent(s, P, &ada.id, CLIENT, "openid", t0()).await;
    assert!(
        s.find_client_grant(Issuer::Staff, &ada.id, CLIENT)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_client_grant(P, &bob.id, CLIENT)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.list_client_grants(Issuer::Staff, &staff_ada.id)
            .await
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn last_use_is_written_at_most_once_a_minute() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    consent(s, P, &ada.id, CLIENT, "openid", t0()).await;
    assert!(
        s.touch_client_grant(s.pool(), P, &ada.id, CLIENT, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.touch_client_grant(s.pool(), P, &ada.id, CLIENT, t0() + Duration::seconds(30))
            .await
            .unwrap()
    );
    assert!(
        !s.touch_client_grant(s.pool(), P, &ada.id, "other", t0() + Duration::hours(1))
            .await
            .unwrap(),
        "no grant, nothing written"
    );
}

#[tokio::test]
async fn revoking_a_grant_revokes_that_clients_tokens_of_that_user_only() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let grant = consent(s, P, &ada.id, CLIENT, "openid offline_access", t0()).await;
    consent(s, P, &bob.id, CLIENT, "openid offline_access", t0()).await;
    let token = |user: &weldid_store::users::User, client: &str| {
        let mut token = new_refresh_token(user, None, None);
        token.client_id = client.to_owned();
        token
    };
    let ada_client = s
        .create_refresh_token(s.pool(), P, &token(&ada, CLIENT), t0())
        .await
        .unwrap();
    let ada_other = s
        .create_refresh_token(s.pool(), P, &token(&ada, "weldsuite-web"), t0())
        .await
        .unwrap();
    let bob_client = s
        .create_refresh_token(s.pool(), P, &token(&bob, CLIENT), t0())
        .await
        .unwrap();

    // Bob can't revoke Ada's grant by its id.
    assert!(
        s.revoke_client_grant(s.pool(), P, &grant.id, &bob.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    let (revoked, tokens) = s
        .revoke_client_grant(s.pool(), P, &grant.id, &ada.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(revoked.id, grant.id);
    assert_eq!(tokens, 1);
    assert!(is_revoked(s, &ada_client.id).await);
    assert!(!is_revoked(s, &ada_other.id).await);
    assert!(!is_revoked(s, &bob_client.id).await);
    assert!(
        s.find_client_grant(P, &ada.id, CLIENT)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_client_grant(P, &bob.id, CLIENT)
            .await
            .unwrap()
            .is_some()
    );
    // Twice: nothing left.
    assert!(
        s.revoke_client_grant(s.pool(), P, &grant.id, &ada.id, t0())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn deleting_a_user_deletes_their_grants() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    consent(s, P, &ada.id, CLIENT, "openid", t0()).await;
    assert!(
        s.soft_delete_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap()
    );
    assert_eq!(s.list_client_grants(P, &ada.id).await.unwrap().len(), 0);
}
