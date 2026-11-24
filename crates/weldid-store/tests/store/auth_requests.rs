use weldid_core::ids::{AuthRequestId, UserId};
use weldid_store::Issuer;
use weldid_store::auth_requests::{NewTenantChallenge, TenantDecision};
use weldid_store::testing::TestDb;

use crate::support::{
    auth_request, hash, minutes, new_auth_request, session, signed_in_session, t0, user,
};

const P: Issuer = Issuer::Platform;

/// A tenant challenge with `hash` for `user_id`, ten minutes from `t0`.
fn challenge<'a>(hash: &'a [u8], user_id: &'a UserId) -> NewTenantChallenge<'a> {
    NewTenantChallenge {
        hash,
        user_id,
        expires_at: t0() + minutes(10),
    }
}

#[tokio::test]
async fn the_resource_is_stored_with_the_request() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    assert_eq!(auth_request(s, P, &browser.id).await.resource, None);
    let mut new = new_auth_request(&browser.id);
    new.resource = Some(String::from("https://mcp.example.com/mcp"));
    let created = s
        .create_auth_request(s.pool(), P, &new, t0())
        .await
        .unwrap();
    assert_eq!(
        created.resource.as_deref(),
        Some("https://mcp.example.com/mcp")
    );
    assert!(created.tenant_decision().is_none());
    assert!(!created.tenant_denied());
}

#[tokio::test]
async fn a_tenant_challenge_is_decided_once_for_its_user() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (browser, _) = signed_in_session(s, P, &ada).await;
    let request = auth_request(s, P, &browser.id).await;
    let first = hash();
    assert!(
        s.set_tenant_challenge(
            s.pool(),
            P,
            &request.id,
            &browser.id,
            challenge(&first, &ada.id),
            t0()
        )
        .await
        .unwrap()
    );
    let found = s
        .find_auth_request_by_tenant_challenge(P, &first, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, request.id);
    assert_eq!(found.tenant_user_id.as_ref(), Some(&ada.id));
    assert_eq!(found.tenant_challenge_expires_at, Some(t0() + minutes(10)));
    // Not on another issuer, not once expired, not for an unknown hash.
    for (issuer, digest, at) in [
        (Issuer::Staff, first.clone(), t0()),
        (P, first.clone(), t0() + minutes(10)),
        (P, hash(), t0()),
    ] {
        assert!(
            s.find_auth_request_by_tenant_challenge(issuer, &digest, at)
                .await
                .unwrap()
                .is_none()
        );
    }

    // A new challenge replaces the first.
    let second = hash();
    assert!(
        s.set_tenant_challenge(
            s.pool(),
            P,
            &request.id,
            &browser.id,
            challenge(&second, &ada.id),
            t0()
        )
        .await
        .unwrap()
    );
    let allow = TenantDecision::Allow(String::from("ws_1"));
    assert!(
        s.decide_tenant_challenge(s.pool(), P, &first, &allow, t0())
            .await
            .unwrap()
            .is_none()
    );
    let decided = s
        .decide_tenant_challenge(s.pool(), P, &second, &allow, t0() + minutes(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decided.tenant_decision(), Some(allow.clone()));
    assert_eq!(decided.tenant_chosen_by(&ada.id), Some("ws_1"));
    assert_eq!(decided.tenant_chosen_by(&bob.id), None, "only for its user");
    assert_eq!(decided.tenant_challenge_expires_at, None);
    assert_eq!(decided.tenant_decided_at, Some(t0() + minutes(1)));
    // Once: the challenge is gone.
    assert!(
        s.decide_tenant_challenge(
            s.pool(),
            P,
            &second,
            &TenantDecision::Deny,
            t0() + minutes(1)
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        s.find_auth_request_by_tenant_challenge(P, &second, t0() + minutes(1))
            .await
            .unwrap()
            .is_none()
    );
    // Completing returns what the request holds at that moment.
    let completed = s
        .complete_auth_request(s.pool(), P, &request.id, &browser.id, t0() + minutes(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.tenant_chosen_by(&ada.id), Some("ws_1"));
    // A completed request takes no new challenge.
    let third = hash();
    assert!(
        !s.set_tenant_challenge(
            s.pool(),
            P,
            &request.id,
            &browser.id,
            challenge(&third, &ada.id),
            t0() + minutes(2)
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn a_challenge_stops_working_when_its_sign_in_ends() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (browser, _) = signed_in_session(s, P, &ada).await;
    let (other, _) = session(s, P).await;
    let request = auth_request(s, P, &browser.id).await;
    let first = hash();
    // Only the session's own request.
    assert!(
        !s.set_tenant_challenge(
            s.pool(),
            P,
            &request.id,
            &other.id,
            challenge(&first, &ada.id),
            t0()
        )
        .await
        .unwrap()
    );
    assert!(
        s.set_tenant_challenge(
            s.pool(),
            P,
            &request.id,
            &browser.id,
            challenge(&first, &ada.id),
            t0()
        )
        .await
        .unwrap()
    );
    // Capped at the request's own expiry (30 minutes).
    let long = hash();
    let late = auth_request(s, P, &browser.id).await;
    assert!(
        s.set_tenant_challenge(
            s.pool(),
            P,
            &late.id,
            &browser.id,
            NewTenantChallenge {
                hash: &long,
                user_id: &ada.id,
                expires_at: t0() + minutes(60),
            },
            t0()
        )
        .await
        .unwrap()
    );
    let found = s
        .find_auth_request_by_tenant_challenge(P, &long, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.tenant_challenge_expires_at, Some(late.expires_at));

    // The session is revoked: the challenge names nothing any more.
    s.revoke_session(s.pool(), P, &browser.id, t0() + minutes(1))
        .await
        .unwrap();
    assert!(
        s.find_auth_request_by_tenant_challenge(P, &first, t0() + minutes(1))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.decide_tenant_challenge(
            s.pool(),
            P,
            &first,
            &TenantDecision::Deny,
            t0() + minutes(1)
        )
        .await
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn a_denial_carries_no_tenant() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (browser, _) = signed_in_session(s, P, &ada).await;
    let request = auth_request(s, P, &browser.id).await;
    let first = hash();
    s.set_tenant_challenge(
        s.pool(),
        P,
        &request.id,
        &browser.id,
        challenge(&first, &ada.id),
        t0(),
    )
    .await
    .unwrap();
    let denied = s
        .decide_tenant_challenge(s.pool(), P, &first, &TenantDecision::Deny, t0())
        .await
        .unwrap()
        .unwrap();
    assert!(denied.tenant_denied());
    assert_eq!(denied.tenant_decision(), Some(TenantDecision::Deny));
    assert_eq!(denied.tenant_ref, None);
    assert_eq!(denied.tenant_chosen_by(&ada.id), None);
    // The schema refuses an allow without a tenant, a tenant that isn't
    // one, and a denial with a tenant.
    for (decision, tenant) in [
        ("allow", None),
        ("allow", Some("ws 1")),
        ("deny", Some("ws_1")),
    ] {
        let refused = sqlx::query(
            "update auth_requests set tenant_decision = $2, tenant_ref = $3 where id = $1",
        )
        .bind(request.id.as_str())
        .bind(decision)
        .bind(tenant)
        .execute(s.pool())
        .await;
        assert!(refused.is_err(), "{decision} {tenant:?}");
    }
}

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

#[tokio::test]
async fn pending_requests_move_to_the_replacement_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (old, _) = session(s, P).await;
    let (replacement, _) = session(s, P).await;
    let (staff_session, _) = session(s, Issuer::Staff).await;
    let pending = auth_request(s, P, &old.id).await;
    let done = auth_request(s, P, &old.id).await;
    assert!(
        s.mark_auth_request_completed(s.pool(), P, &done.id, &old.id, t0())
            .await
            .unwrap()
    );

    // Never onto another issuer's session.
    assert_eq!(
        s.move_pending_auth_requests(s.pool(), P, &old.id, &staff_session.id, t0())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        s.move_pending_auth_requests(s.pool(), P, &old.id, &replacement.id, t0())
            .await
            .unwrap(),
        1
    );
    let moved = s
        .find_auth_request(P, &pending.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(moved.session_id, replacement.id);
    assert!(
        !s.mark_auth_request_completed(s.pool(), P, &pending.id, &old.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.mark_auth_request_completed(s.pool(), P, &pending.id, &replacement.id, t0() + minutes(1))
            .await
            .unwrap()
    );
}
