use serde_json::json;
use time::{Duration, OffsetDateTime};
use weldid_core::ids::KeyId;
use weldid_store::Issuer;
use weldid_store::signing_keys::NewSigningKey;
use weldid_store::testing::TestDb;

use crate::support::t0;

const P: Issuer = Issuer::Platform;

fn days(n: i64) -> Duration {
    Duration::days(n)
}

/// A key created at `created`, signing from `activates` for 90 days,
/// published until a day after it retires.
fn key(activates: OffsetDateTime) -> NewSigningKey {
    NewSigningKey {
        kid: KeyId::generate(),
        alg: String::from("ES256"),
        public_jwk: json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }),
        private_sealed: vec![1, 2, 3],
        activates_at: activates,
        retires_at: activates + days(90),
        expires_at: activates + days(91),
    }
}

#[tokio::test]
async fn publication_and_signing_windows() {
    let db = TestDb::new().await;
    let s = &db.store;
    assert!(s.latest_signing_key(P).await.unwrap().is_none());
    assert!(s.active_signing_key(P, t0()).await.unwrap().is_none());

    // First key: created and active at t0. Second: created 7 days before
    // the first retires, active when it does.
    let first = s
        .insert_signing_key(s.pool(), P, &key(t0()), t0())
        .await
        .unwrap();
    let second = s
        .insert_signing_key(s.pool(), P, &key(t0() + days(90)), t0() + days(83))
        .await
        .unwrap();
    assert!(
        !format!("{first:?}").contains("private_sealed"),
        "Debug leaves the sealed key out"
    );

    let kids = |keys: Vec<weldid_store::signing_keys::SigningKey>| {
        keys.into_iter().map(|k| k.kid).collect::<Vec<_>>()
    };
    assert_eq!(
        kids(s.list_published_signing_keys(P, t0()).await.unwrap()),
        vec![first.kid.clone()]
    );
    // Before the second key is created, it isn't published.
    assert_eq!(
        kids(
            s.list_published_signing_keys(P, t0() + days(82))
                .await
                .unwrap()
        ),
        vec![first.kid.clone()]
    );
    // Both published while the first still signs.
    let both = t0() + days(85);
    assert_eq!(
        kids(s.list_published_signing_keys(P, both).await.unwrap()),
        vec![second.kid.clone(), first.kid.clone()]
    );
    assert_eq!(
        s.active_signing_key(P, both).await.unwrap().unwrap().kid,
        first.kid
    );
    // The second signs from the first's retirement; the first stays published a day.
    let rotated = t0() + days(90);
    assert_eq!(
        s.active_signing_key(P, rotated).await.unwrap().unwrap().kid,
        second.kid
    );
    assert_eq!(
        s.list_published_signing_keys(P, rotated)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        kids(
            s.list_published_signing_keys(P, t0() + days(91))
                .await
                .unwrap()
        ),
        vec![second.kid.clone()]
    );

    assert_eq!(
        s.latest_signing_key(P).await.unwrap().unwrap().kid,
        second.kid
    );
    assert_eq!(
        s.latest_signing_key(P)
            .await
            .unwrap()
            .unwrap()
            .private_sealed,
        vec![1, 2, 3]
    );
}
