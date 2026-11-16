//! Registered clients (RFC 7591): platform only, tracked use, purged when
//! unused, with their grants and refresh tokens.

use time::Duration;
use weldid_core::ids::{GrantId, RegisteredClientId};
use weldid_store::client_grants::NewClientGrant;
use weldid_store::registered_clients::NewRegisteredClient;
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store};

use crate::support::{is_revoked, new_refresh_token, t0, user};

const P: Issuer = Issuer::Platform;

pub fn new_client(name: &str) -> NewRegisteredClient {
    NewRegisteredClient {
        id: RegisteredClientId::generate(),
        client_name: name.to_owned(),
        redirect_uris: vec![String::from("http://127.0.0.1/callback")],
        grant_types: vec![
            String::from("authorization_code"),
            String::from("refresh_token"),
        ],
        scope: String::from("openid profile email offline_access"),
        application_type: String::from("native"),
        id_token_alg: String::from("RS256"),
        client_uri: Some(String::from("https://claude.ai")),
        logo_uri: None,
        policy_uri: None,
        tos_uri: None,
        software_id: Some(String::from("claude-code")),
        software_version: None,
    }
}

async fn grant(s: &Store, user_id: &weldid_core::ids::UserId, client_id: &str) {
    s.record_client_grant(
        s.pool(),
        P,
        &NewClientGrant {
            id: GrantId::generate(),
            user_id: user_id.clone(),
            client_id: client_id.to_owned(),
            client_name: String::from("Claude Code"),
            redirect_host: String::from("127.0.0.1"),
            scope: String::from("openid"),
        },
        t0(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a_registered_client_round_trips_and_is_platform_only() {
    let db = TestDb::new().await;
    let s = &db.store;
    let new = new_client("Claude Code");
    let created = s
        .create_registered_client(s.pool(), P, &new, t0())
        .await
        .unwrap();
    assert_eq!(created.id, new.id);
    assert_eq!(created.redirect_uris, new.redirect_uris);
    assert_eq!(created.grant_types, new.grant_types);
    assert_eq!(created.last_used_at, None);
    assert_eq!(
        s.find_registered_client(P, &new.id).await.unwrap(),
        Some(created)
    );
    assert!(
        s.find_registered_client(Issuer::Staff, &new.id)
            .await
            .unwrap()
            .is_none()
    );
    // The table refuses the staff issuer outright.
    assert!(
        s.create_registered_client(s.pool(), Issuer::Staff, &new_client("x"), t0())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn last_use_is_written_at_most_hourly() {
    let db = TestDb::new().await;
    let s = &db.store;
    let client = new_client("Cursor");
    s.create_registered_client(s.pool(), P, &client, t0())
        .await
        .unwrap();
    assert!(
        s.touch_registered_client(s.pool(), P, &client.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.touch_registered_client(s.pool(), P, &client.id, t0() + Duration::minutes(30))
            .await
            .unwrap()
    );
    assert!(
        s.touch_registered_client(s.pool(), P, &client.id, t0() + Duration::hours(1))
            .await
            .unwrap()
    );
    let stored = s
        .find_registered_client(P, &client.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_used_at, Some(t0() + Duration::hours(1)));
}

#[tokio::test]
async fn unused_clients_are_purged_with_their_grants_and_tokens() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let stale = new_client("Stale");
    let fresh = new_client("Fresh");
    for client in [&stale, &fresh] {
        s.create_registered_client(s.pool(), P, client, t0())
            .await
            .unwrap();
        grant(s, &ada.id, client.id.as_str()).await;
    }
    let mut stale_token = new_refresh_token(&ada, None, None);
    stale_token.client_id = stale.id.as_str().to_owned();
    let stale_token = s
        .create_refresh_token(s.pool(), P, &stale_token, t0())
        .await
        .unwrap();
    let mut fresh_token = new_refresh_token(&ada, None, None);
    fresh_token.client_id = fresh.id.as_str().to_owned();
    let fresh_token = s
        .create_refresh_token(s.pool(), P, &fresh_token, t0())
        .await
        .unwrap();
    // Fresh is used on day 20; at day 31, stale has been unused 31 days.
    s.touch_registered_client(s.pool(), P, &fresh.id, t0() + Duration::days(20))
        .await
        .unwrap();
    let now = t0() + Duration::days(31);
    let purged = s
        .purge_unused_registered_clients(P, now - Duration::days(30), now)
        .await
        .unwrap();
    assert_eq!(purged, 1);
    assert!(
        s.find_registered_client(P, &stale.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_registered_client(P, &fresh.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_client_grant(P, &ada.id, stale.id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_client_grant(P, &ada.id, fresh.id.as_str())
            .await
            .unwrap()
            .is_some()
    );
    assert!(is_revoked(s, &stale_token.id).await);
    assert!(!is_revoked(s, &fresh_token.id).await);
    // Nothing left to purge.
    assert_eq!(
        s.purge_unused_registered_clients(P, now - Duration::days(30), now)
            .await
            .unwrap(),
        0
    );
}
