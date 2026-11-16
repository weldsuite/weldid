use weldid_core::ids::AuthRequestId;
use weldid_store::Issuer;
use weldid_store::testing::TestDb;

use crate::support::{auth_request, minutes, session, t0};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn pending_until_completed_once_by_its_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let (other_browser, _) = session(s, P).await;
    let created = auth_request(s, P, &browser.id).await;
    assert_eq!(created.max_age, Some(3600));

    let found = s
        .find_auth_request(P, &created.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.session_id, browser.id);
    assert_eq!(found.nonce.as_deref(), Some("nonce-1"));
    assert!(
        s.find_auth_request(P, &AuthRequestId::generate(), t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_auth_request(P, &created.id, t0() + minutes(30))
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        !s.mark_auth_request_completed(s.pool(), P, &created.id, &other_browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.mark_auth_request_completed(s.pool(), P, &created.id, &browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.mark_auth_request_completed(s.pool(), P, &created.id, &browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.find_auth_request(P, &created.id, t0())
            .await
            .unwrap()
            .is_none()
    );

    let expired = auth_request(s, P, &browser.id).await;
    let late = t0() + minutes(31);
    assert!(
        !s.mark_auth_request_completed(s.pool(), P, &expired.id, &browser.id, late)
            .await
            .unwrap()
    );
}
