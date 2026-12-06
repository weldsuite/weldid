use time::Duration;
use weldid_core::factor::{FactorKind, ProvenFactor};
use weldid_store::Issuer;
use weldid_store::sessions::SessionBinding;
use weldid_store::testing::TestDb;

use crate::support::{
    hash, is_revoked, minutes, password_factor, refresh_token, session, signed_in_session, t0, user,
};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn active_means_not_revoked_and_before_both_expiries() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (created, cookie) = session(s, P).await;
    assert_eq!(created.user_id, None);
    assert_eq!(created.factors, Vec::new());
    assert!(
        !format!("{created:?}").contains("csrf-anonymous"),
        "Debug must not print the CSRF token"
    );

    let found = s
        .find_active_session_by_token_hash(P, &cookie, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, created.id);
    assert!(
        s.find_active_session(P, &created.id, t0())
            .await
            .unwrap()
            .is_some()
    );
    // Expired (an anonymous session lives an hour).
    assert!(
        s.find_active_session_by_token_hash(P, &cookie, t0() + minutes(60))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &hash(), t0())
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        s.revoke_session(s.pool(), P, &created.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.revoke_session(s.pool(), P, &created.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &cookie, t0())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn touch_slides_the_idle_expiry_up_to_the_absolute_one() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (signed_in, cookie) = signed_in_session(s, P, &ada).await;
    let later = t0() + Duration::days(6);
    assert!(
        s.touch_session(s.pool(), P, &signed_in.id, later, later + Duration::days(7))
            .await
            .unwrap()
    );
    let found = s
        .find_active_session_by_token_hash(P, &cookie, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.last_seen_at, later);
    assert_eq!(found.idle_expires_at, later + Duration::days(7));

    let next = t0() + Duration::days(12);
    assert!(
        s.touch_session(s.pool(), P, &signed_in.id, next, next + Duration::days(30))
            .await
            .unwrap()
    );
    let found = s
        .find_active_session_by_token_hash(P, &cookie, next)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.idle_expires_at, t0() + Duration::days(30));
    // Once idle-expired or past the absolute expiry, nothing revives it.
    let (idle, idle_cookie) = signed_in_session(s, P, &ada).await;
    let idle_expired = t0() + Duration::days(7);
    assert!(
        !s.touch_session(
            s.pool(),
            P,
            &idle.id,
            idle_expired,
            idle_expired + Duration::days(7)
        )
        .await
        .unwrap()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &idle_cookie, idle_expired)
            .await
            .unwrap()
            .is_none()
    );
    let after = t0() + Duration::days(30);
    assert!(
        !s.touch_session(s.pool(), P, &signed_in.id, after, after + Duration::days(7))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn binding_rotates_the_token_and_replaces_the_factors() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (anonymous, old_cookie) = session(s, P).await;
    let new_cookie = hash();
    let at = t0() + minutes(2);
    let binding = SessionBinding {
        user_id: ada.id.clone(),
        new_token_hash: new_cookie.clone(),
        new_csrf_token: String::from("csrf-2"),
        factor: password_factor(at),
        idle_expires_at: at + Duration::days(7),
        absolute_expires_at: at + Duration::days(30),
    };
    let bound = s
        .bind_session_user_and_rotate(s.pool(), P, &anonymous.id, &binding, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.id, anonymous.id);
    assert_eq!(bound.user_id.as_ref(), Some(&ada.id));
    assert_eq!(bound.factors, vec![password_factor(at)]);
    assert_eq!(bound.auth_time, Some(at));
    assert_eq!(bound.csrf_token, "csrf-2");
    assert_eq!(bound.absolute_expires_at, at + Duration::days(30));
    assert!(
        s.find_active_session_by_token_hash(P, &old_cookie, at)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &new_cookie, at)
            .await
            .unwrap()
            .is_some()
    );

    // Proving a factor again for the same user starts over from that factor.
    let again = SessionBinding {
        new_token_hash: hash(),
        factor: password_factor(at + minutes(1)),
        ..binding
    };
    let rebound = s
        .bind_session_user_and_rotate(s.pool(), P, &anonymous.id, &again, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rebound.factors.len(), 1);

    // Another user's session is never re-bound.
    let to_bob = SessionBinding {
        user_id: bob.id.clone(),
        new_token_hash: hash(),
        ..again
    };
    assert!(
        s.bind_session_user_and_rotate(s.pool(), P, &anonymous.id, &to_bob, at)
            .await
            .unwrap()
            .is_none()
    );

    // An expired anonymous session can't be bound.
    let (stale, _) = session(s, P).await;
    let late = t0() + minutes(61);
    let to_stale = SessionBinding {
        user_id: bob.id.clone(),
        new_token_hash: hash(),
        ..to_bob
    };
    assert!(
        s.bind_session_user_and_rotate(s.pool(), P, &stale.id, &to_stale, late)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn factors_are_appended_only_for_the_sessions_user() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (signed_in, cookie) = signed_in_session(s, P, &ada).await;
    let totp = ProvenFactor {
        kind: FactorKind::Totp,
        at: t0() + minutes(1),
    };

    assert!(
        !s.add_session_factor(s.pool(), P, &signed_in.id, &bob.id, &totp, t0())
            .await
            .unwrap()
    );
    assert!(
        s.add_session_factor(s.pool(), P, &signed_in.id, &ada.id, &totp, t0())
            .await
            .unwrap()
    );
    let found = s
        .find_active_session_by_token_hash(P, &cookie, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.factors, vec![password_factor(t0()), totp.clone()]);

    let (anonymous, _) = session(s, P).await;
    assert!(
        !s.add_session_factor(s.pool(), P, &anonymous.id, &ada.id, &totp, t0())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn revoking_a_session_revokes_its_refresh_tokens() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (one, _) = signed_in_session(s, P, &ada).await;
    let (two, _) = signed_in_session(s, P, &ada).await;
    let in_one = refresh_token(s, P, &ada, Some(&one.id)).await;
    let in_two = refresh_token(s, P, &ada, Some(&two.id)).await;

    assert!(s.revoke_session(s.pool(), P, &one.id, t0()).await.unwrap());
    assert!(is_revoked(s, &in_one.id).await);
    assert!(!is_revoked(s, &in_two.id).await);
}

#[tokio::test]
async fn revoke_user_sessions_keeps_only_the_excepted_one() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (current, current_cookie) = signed_in_session(s, P, &ada).await;
    let (other, other_cookie) = signed_in_session(s, P, &ada).await;
    let (third, _) = signed_in_session(s, P, &ada).await;
    let (bobs, bobs_cookie) = signed_in_session(s, P, &bob).await;
    let in_current = refresh_token(s, P, &ada, Some(&current.id)).await;
    let in_other = refresh_token(s, P, &ada, Some(&other.id)).await;
    let detached = refresh_token(s, P, &ada, None).await;
    let bobs_token = refresh_token(s, P, &bob, Some(&bobs.id)).await;

    let mut revoked = s
        .revoke_user_sessions(s.pool(), P, &ada.id, Some(&current.id), t0())
        .await
        .unwrap();
    revoked.sort();
    let mut expected = vec![other.id.clone(), third.id.clone()];
    expected.sort();
    assert_eq!(revoked, expected);

    assert!(
        s.find_active_session_by_token_hash(P, &current_cookie, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &other_cookie, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &bobs_cookie, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(!is_revoked(s, &in_current.id).await);
    assert!(is_revoked(s, &in_other.id).await);
    assert!(is_revoked(s, &detached.id).await);
    assert!(!is_revoked(s, &bobs_token.id).await);

    let listed = s
        .list_signed_in_sessions_for_user(P, &ada.id, t0(), &[])
        .await
        .unwrap();
    assert_eq!(
        listed.iter().map(|x| x.id.clone()).collect::<Vec<_>>(),
        vec![current.id.clone()]
    );

    let all = s
        .revoke_user_sessions(s.pool(), P, &ada.id, None, t0())
        .await
        .unwrap();
    assert_eq!(all, vec![current.id]);
    assert!(is_revoked(s, &in_current.id).await);
}
