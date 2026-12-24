use time::Duration;
use weldid_core::ids::{RefreshFamilyId, RefreshTokenId};
use weldid_store::refresh_tokens::{RetryWindows, RotateResult, Rotation};
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store};

use crate::support::{
    hash, is_revoked, minutes, new_refresh_token, refresh_token, signed_in_session, t0, user,
};

const P: Issuer = Issuer::Platform;
const CLIENT: &str = "weldsuite-web";

/// The grace window for two tabs, without the retry after a lost reply.
const GRACE: RetryWindows = RetryWindows {
    grace: Duration::seconds(10),
    lost_reply: Duration::ZERO,
};
/// Both windows, as by default.
const BOTH: RetryWindows = RetryWindows {
    grace: Duration::seconds(10),
    lost_reply: Duration::minutes(10),
};

fn rotation(idle_expires_at: time::OffsetDateTime) -> Rotation {
    Rotation {
        id: RefreshTokenId::generate(),
        token_hash: hash(),
        idle_expires_at,
    }
}

#[tokio::test]
async fn rotation_replaces_the_token_within_the_family() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (session, _) = signed_in_session(s, P, &ada).await;
    let old = refresh_token(s, P, &ada, Some(&session.id)).await;
    let at = t0() + minutes(10);
    let next = rotation(at + Duration::days(30));

    let RotateResult::Rotated(new) = s
        .rotate_refresh_token(s.pool(), P, &old.token_hash, CLIENT, &next, at)
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    assert_eq!(new.id, next.id);
    assert_eq!(new.family_id, old.family_id);
    assert_eq!(new.expires_at, old.expires_at);
    assert_eq!(new.idle_expires_at, at + Duration::days(30));
    assert_eq!(new.session_id.as_ref(), Some(&session.id));
    assert_eq!(
        (new.scope.as_str(), new.amr.clone(), new.auth_time),
        (old.scope.as_str(), old.amr.clone(), old.auth_time)
    );
    assert!(
        s.find_active_refresh_token(P, &old.token_hash, at)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_refresh_token(P, &new.token_hash, at)
            .await
            .unwrap()
            .is_some()
    );

    // The idle expiry never passes the family's absolute expiry.
    let late = t0() + Duration::days(20);
    let capped = rotation(late + Duration::days(80));
    let RotateResult::Rotated(last) = s
        .rotate_refresh_token(s.pool(), P, &new.token_hash, CLIENT, &capped, late)
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    assert_eq!(last.idle_expires_at, old.expires_at);
}

#[tokio::test]
async fn reusing_a_rotated_token_revokes_the_family() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let old = refresh_token(s, P, &ada, None).await;
    let other_family = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(new) = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };

    let replay = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            t0(),
        )
        .await
        .unwrap();
    let RotateResult::ReuseDetected {
        family_id, user_id, ..
    } = replay
    else {
        panic!("reuse expected, got {replay:?}");
    };
    assert_eq!(
        (family_id, user_id),
        (old.family_id.clone(), ada.id.clone())
    );
    assert!(is_revoked(s, &new.id).await);
    assert!(
        s.find_active_refresh_token(P, &new.token_hash, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(!is_revoked(s, &other_family.id).await);

    // The legitimate holder of the successor is out too.
    let after = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &new.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            t0(),
        )
        .await
        .unwrap();
    assert!(
        matches!(after, RotateResult::ReuseDetected { .. }),
        "{after:?}"
    );
}

#[tokio::test]
async fn presenting_a_revoked_token_revokes_the_family() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let token = refresh_token(s, P, &ada, None).await;
    assert_eq!(
        s.revoke_refresh_token(s.pool(), P, &token.token_hash, CLIENT, t0())
            .await
            .unwrap(),
        Some(token.family_id.clone())
    );
    let outcome = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &token.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            t0(),
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, RotateResult::ReuseDetected { .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn expired_unknown_or_foreign_tokens_change_nothing() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let token = refresh_token(s, P, &ada, None).await;
    let next = rotation(t0() + minutes(60));

    let unknown = s
        .rotate_refresh_token(s.pool(), P, &hash(), CLIENT, &next, t0())
        .await
        .unwrap();
    assert!(matches!(unknown, RotateResult::NotFound));
    let foreign = s
        .rotate_refresh_token(s.pool(), P, &token.token_hash, "other-client", &next, t0())
        .await
        .unwrap();
    assert!(matches!(foreign, RotateResult::NotFound));
    let idle_expired = t0() + Duration::days(30);
    let expired = s
        .rotate_refresh_token(s.pool(), P, &token.token_hash, CLIENT, &next, idle_expired)
        .await
        .unwrap();
    assert!(matches!(expired, RotateResult::NotFound));

    assert!(
        s.find_active_refresh_token(P, &token.token_hash, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_active_refresh_token(P, &token.token_hash, idle_expired)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.revoke_refresh_token(s.pool(), P, &token.token_hash, "other-client", t0())
            .await
            .unwrap(),
        None
    );
    assert!(!is_revoked(s, &token.id).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_rotations_of_one_token_rotate_it_once() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let token = refresh_token(s, P, &ada, None).await;
    let tasks: Vec<_> = (0..5)
        .map(|_| {
            let (s, presented) = (s.clone(), token.token_hash.clone());
            tokio::spawn(async move {
                s.rotate_refresh_token(
                    s.pool(),
                    P,
                    &presented,
                    CLIENT,
                    &rotation(t0() + minutes(60)),
                    t0(),
                )
                .await
                .unwrap()
            })
        })
        .collect();
    let mut rotated = 0;
    for task in tasks {
        match task.await.unwrap() {
            RotateResult::Rotated(_) => rotated += 1,
            RotateResult::ReuseDetected { .. } => {}
            RotateResult::NotFound => panic!("the token exists"),
            RotateResult::RotatedWithinGrace(_) | RotateResult::RotatedAfterLostReply(_) => {
                panic!("no windows here")
            }
        }
    }
    assert_eq!(rotated, 1);
    // The racing replays revoked the family, the new token included.
    let live: i64 = sqlx::query_scalar(
        "select count(*) from refresh_tokens where family_id = $1 and revoked_at is null",
    )
    .bind(token.family_id.as_str())
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(live, 0);
}

#[tokio::test]
async fn bulk_revocations() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (session, _) = signed_in_session(s, P, &ada).await;
    let in_session = refresh_token(s, P, &ada, Some(&session.id)).await;
    let detached = refresh_token(s, P, &ada, None).await;
    let bobs = refresh_token(s, P, &bob, None).await;

    assert_eq!(
        s.revoke_refresh_tokens_for_session(s.pool(), P, &session.id, t0())
            .await
            .unwrap(),
        1
    );
    assert!(is_revoked(s, &in_session.id).await);
    assert!(!is_revoked(s, &detached.id).await);

    assert_eq!(
        s.revoke_refresh_family(s.pool(), P, &detached.family_id, t0())
            .await
            .unwrap(),
        1
    );
    assert!(is_revoked(s, &detached.id).await);

    let another = refresh_token(s, P, &ada, None).await;
    assert_eq!(
        s.revoke_refresh_tokens_for_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap(),
        1
    );
    assert!(is_revoked(s, &another.id).await);
    assert!(!is_revoked(s, &bobs.id).await);
    assert!(
        !format!("{another:?}").contains("token_hash"),
        "Debug leaves the hash out"
    );
}

#[tokio::test]
async fn a_token_rotated_within_the_grace_window_rotates_again() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let old = refresh_token(s, P, &ada, None).await;
    let grace = GRACE;
    let RotateResult::Rotated(first) = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            grace,
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };

    // The second tab, nine seconds later: another successor, same family.
    let at = t0() + Duration::seconds(9);
    let next = rotation(at + minutes(60));
    let RotateResult::RotatedWithinGrace(second) = s
        .rotate_refresh_token_with_grace(s.pool(), P, &old.token_hash, CLIENT, &next, grace, at)
        .await
        .unwrap()
    else {
        panic!("rotation within the grace window");
    };
    assert_eq!(second.id, next.id);
    assert_eq!(second.family_id, old.family_id);
    assert_eq!(second.expires_at, old.expires_at);
    assert_eq!(second.scope, old.scope);
    for live in [&first, &second] {
        assert!(!is_revoked(s, &live.id).await);
        assert!(
            s.find_active_refresh_token(P, &live.token_hash, at)
                .await
                .unwrap()
                .is_some()
        );
    }
    // The window counts from the first rotation: presenting it again does
    // not extend it.
    let rotated_at: time::OffsetDateTime =
        sqlx::query_scalar("select rotated_at from refresh_tokens where id = $1")
            .bind(old.id.as_str())
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(rotated_at, t0());

    // Ten seconds after the first rotation it is reuse: the family goes.
    let late = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            grace,
            t0() + grace.grace,
        )
        .await
        .unwrap();
    assert!(
        matches!(late, RotateResult::ReuseDetected { .. }),
        "{late:?}"
    );
    assert!(is_revoked(s, &first.id).await);
    assert!(is_revoked(s, &second.id).await);
}

#[tokio::test]
async fn the_grace_window_never_revives_a_revoked_family() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let old = refresh_token(s, P, &ada, None).await;
    let grace = GRACE;
    let RotateResult::Rotated(new) = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            grace,
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    // The successor is revoked (RFC 7009), not the rotated token itself.
    s.revoke_refresh_token(s.pool(), P, &new.token_hash, CLIENT, t0())
        .await
        .unwrap();
    let replay = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &old.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            grace,
            t0() + Duration::seconds(1),
        )
        .await
        .unwrap();
    assert!(
        matches!(replay, RotateResult::ReuseDetected { .. }),
        "{replay:?}"
    );

    // Another client, inside the window: not found, nothing changes.
    let other = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(_) = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &other.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            grace,
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    let foreign = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &other.token_hash,
            "other-client",
            &rotation(t0() + minutes(60)),
            grace,
            t0() + Duration::seconds(1),
        )
        .await
        .unwrap();
    assert!(matches!(foreign, RotateResult::NotFound), "{foreign:?}");

    // A zero window is no window.
    let zero = s
        .rotate_refresh_token_with_grace(
            s.pool(),
            P,
            &other.token_hash,
            CLIENT,
            &rotation(t0() + minutes(60)),
            RetryWindows::NONE,
            t0(),
        )
        .await
        .unwrap();
    assert!(
        matches!(zero, RotateResult::ReuseDetected { .. }),
        "{zero:?}"
    );
}

/// Presents a token `seconds` after t0 with [`BOTH`] windows.
async fn present(s: &Store, token_hash: &[u8], seconds: i64) -> RotateResult {
    let at = t0() + Duration::seconds(seconds);
    let next = rotation(at + Duration::days(30));
    s.rotate_refresh_token_with_grace(s.pool(), P, token_hash, CLIENT, &next, BOTH, at)
        .await
        .unwrap()
}

/// The tokens of a family that still work.
async fn live(s: &Store, family: &RefreshFamilyId) -> i64 {
    sqlx::query_scalar(
        "select count(*) from refresh_tokens
         where family_id = $1 and revoked_at is null and rotated_at is null",
    )
    .bind(family.as_str())
    .fetch_one(s.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn a_lost_reply_retry_supersedes_the_unused_successors() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let old = refresh_token(s, P, &ada, None).await;
    // Two replies lost, one of them to a retry inside the grace window.
    let RotateResult::Rotated(first) = present(s, &old.token_hash, 0).await else {
        panic!("rotation");
    };
    let RotateResult::RotatedWithinGrace(second) = present(s, &old.token_hash, 9).await else {
        panic!("rotation within the grace window");
    };
    assert_eq!(live(s, &old.family_id).await, 2);
    let RotateResult::RotatedAfterLostReply(third) = present(s, &old.token_hash, 30).await else {
        panic!("retry after a lost reply");
    };
    assert_eq!(third.family_id, old.family_id);
    assert_eq!(third.expires_at, old.expires_at);
    assert_eq!(third.scope, old.scope);
    assert_eq!(live(s, &old.family_id).await, 1, "one token, not three");
    for unused in [&first, &second] {
        let unused = s
            .find_refresh_token(P, &unused.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert!(unused.superseded_at.is_some() && unused.revoked_at.is_some());
    }

    // Whoever has a superseded token after all: the family goes, at once
    // and for good.
    let reused = present(s, &first.token_hash, 31).await;
    assert!(
        matches!(reused, RotateResult::ReuseDetected { .. }),
        "{reused:?}"
    );
    assert_eq!(live(s, &old.family_id).await, 0);
    let retried = present(s, &old.token_hash, 32).await;
    assert!(
        matches!(retried, RotateResult::ReuseDetected { .. }),
        "{retried:?}"
    );
}

#[tokio::test]
async fn a_lost_reply_retry_never_revives_a_family() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;

    // The unused successor was revoked (RFC 7009): the app had it.
    let old = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(new) = present(s, &old.token_hash, 0).await else {
        panic!("rotation");
    };
    s.revoke_refresh_token(s.pool(), P, &new.token_hash, CLIENT, t0())
        .await
        .unwrap();
    let replay = present(s, &old.token_hash, 30).await;
    assert!(
        matches!(replay, RotateResult::ReuseDetected { .. }),
        "{replay:?}"
    );

    // One successor of the two was used.
    let old = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(_) = present(s, &old.token_hash, 0).await else {
        panic!("rotation");
    };
    let RotateResult::RotatedWithinGrace(second) = present(s, &old.token_hash, 5).await else {
        panic!("rotation within the grace window");
    };
    let RotateResult::Rotated(_) = present(s, &second.token_hash, 6).await else {
        panic!("rotation");
    };
    let replay = present(s, &old.token_hash, 30).await;
    assert!(
        matches!(replay, RotateResult::ReuseDetected { .. }),
        "{replay:?}"
    );
    assert_eq!(live(s, &old.family_id).await, 0);

    // Rotated before WeldID recorded what a token was issued for: nothing
    // says the successor is unused.
    let old = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(new) = present(s, &old.token_hash, 0).await else {
        panic!("rotation");
    };
    sqlx::query("update refresh_tokens set predecessor_id = null where id = $1")
        .bind(new.id.as_str())
        .execute(s.pool())
        .await
        .unwrap();
    let replay = present(s, &old.token_hash, 30).await;
    assert!(
        matches!(replay, RotateResult::ReuseDetected { .. }),
        "{replay:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reply_retry_races_its_successor_safely() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    // The old token and its successor are presented at the same moment:
    // whichever comes first, the other is reuse, and never do both go on.
    for _ in 0..20 {
        let old = refresh_token(s, P, &ada, None).await;
        let RotateResult::Rotated(new) = present(s, &old.token_hash, 0).await else {
            panic!("rotation");
        };
        let [retry, next] = [old.token_hash.clone(), new.token_hash.clone()].map(|presented| {
            let s = s.clone();
            tokio::spawn(async move { present(&s, &presented, 30).await })
        });
        let outcomes = (retry.await.unwrap(), next.await.unwrap());
        assert!(
            matches!(
                outcomes,
                (
                    RotateResult::RotatedAfterLostReply(_),
                    RotateResult::ReuseDetected { .. }
                ) | (RotateResult::ReuseDetected { .. }, RotateResult::Rotated(_))
            ),
            "{outcomes:?}"
        );
        assert_eq!(live(s, &old.family_id).await, 0);
    }
}

#[tokio::test]
async fn find_refresh_token_sees_every_state() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let token = refresh_token(s, P, &ada, None).await;
    s.revoke_refresh_token(s.pool(), P, &token.token_hash, CLIENT, t0())
        .await
        .unwrap();
    let found = s
        .find_refresh_token(P, &token.token_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, token.id);
    assert!(found.revoked_at.is_some());
    assert!(
        s.find_refresh_token(Issuer::Staff, &token.token_hash)
            .await
            .unwrap()
            .is_none(),
        "another issuer's token is invisible"
    );
    assert!(s.find_refresh_token(P, &hash()).await.unwrap().is_none());
}

#[tokio::test]
async fn the_tenant_of_a_family_is_kept_through_rotation() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (session, _) = signed_in_session(s, P, &ada).await;
    let mut first = new_refresh_token(&ada, Some(&session.id), None);
    first.tenant_ref = Some(String::from("ws_01JD7Q4V9Z8K3M2N6P5R4S3T2W"));
    let old = s
        .create_refresh_token(s.pool(), P, &first, t0())
        .await
        .unwrap();
    assert_eq!(old.tenant_ref, first.tenant_ref);
    let mut presented = old.token_hash.clone();
    for step in 1..=2 {
        let at = t0() + minutes(step);
        let next = rotation(at + Duration::days(30));
        let RotateResult::Rotated(new) = s
            .rotate_refresh_token(s.pool(), P, &presented, CLIENT, &next, at)
            .await
            .unwrap()
        else {
            panic!("rotation");
        };
        assert_eq!(new.tenant_ref, first.tenant_ref, "rotation {step}");
        presented = new.token_hash.clone();
    }
    // Without the step, no tenant.
    assert_eq!(refresh_token(s, P, &ada, None).await.tenant_ref, None);
}
