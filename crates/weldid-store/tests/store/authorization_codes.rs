use weldid_core::ids::RefreshTokenId;
use weldid_store::authorization_codes::{ConsumeResult, NewAuthorizationCode};
use weldid_store::refresh_tokens::{RotateResult, Rotation};
use weldid_store::testing::TestDb;
use weldid_store::users::User;
use weldid_store::{Issuer, Store};

use crate::support::{hash, is_revoked, minutes, new_refresh_token, signed_in_session, t0, user};

const P: Issuer = Issuer::Platform;

/// A code for `ada` in a new session, valid for 60 seconds from `t0`.
async fn code(s: &Store, ada: &User) -> Vec<u8> {
    let (session, _) = signed_in_session(s, P, ada).await;
    let code_hash = hash();
    s.create_authorization_code(
        s.pool(),
        P,
        &NewAuthorizationCode {
            code_hash: code_hash.clone(),
            client_id: String::from("weldsuite-web"),
            redirect_uri: String::from("https://app.example.com/auth/sso-callback"),
            user_id: ada.id.clone(),
            session_id: session.id,
            scope: String::from("openid offline_access"),
            nonce: Some(String::from("n-0S6_WzA2Mj")),
            code_challenge: String::from("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            auth_time: t0(),
            amr: vec![
                String::from("pwd"),
                String::from("otp"),
                String::from("mfa"),
            ],
            acr: Some(String::from("mfa")),
            expires_at: t0() + time::Duration::seconds(60),
            tenant_ref: None,
        },
        t0(),
    )
    .await
    .unwrap();
    code_hash
}

#[tokio::test]
async fn a_code_is_consumed_once_and_reuse_is_reported() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let code_hash = code(s, &ada).await;

    let ConsumeResult::Consumed(first) = s
        .consume_authorization_code(s.pool(), P, &code_hash, t0())
        .await
        .unwrap()
    else {
        panic!("first use must consume");
    };
    assert_eq!(first.user_id, ada.id);
    assert_eq!(first.amr, vec!["pwd", "otp", "mfa"]);
    assert_eq!(first.consumed_at, Some(t0()));

    let second = s
        .consume_authorization_code(s.pool(), P, &code_hash, t0())
        .await
        .unwrap();
    assert!(
        matches!(second, ConsumeResult::AlreadyConsumed(ref row) if row.client_id == "weldsuite-web"),
        "{second:?}"
    );
    let unknown = s
        .consume_authorization_code(s.pool(), P, &hash(), t0())
        .await
        .unwrap();
    assert!(matches!(unknown, ConsumeResult::NotFound));
}

#[tokio::test]
async fn a_replayed_code_marks_its_client_and_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let code_hash = code(s, &ada).await;
    let ConsumeResult::Consumed(row) = s
        .consume_authorization_code(s.pool(), P, &code_hash, t0())
        .await
        .unwrap()
    else {
        panic!("first use must consume");
    };
    let session = row.session_id.as_str();
    let reused = |client: &'static str, at: time::OffsetDateTime| async move {
        s.code_reused_since(P, session, client, at).await.unwrap()
    };
    assert!(!reused("weldsuite-web", t0()).await);

    // Replayed at t0 + 30 s, and again later: the first replay counts.
    let replay = t0() + time::Duration::seconds(30);
    s.mark_authorization_code_reused(s.pool(), P, &code_hash, replay)
        .await
        .unwrap();
    s.mark_authorization_code_reused(s.pool(), P, &code_hash, replay + minutes(5))
        .await
        .unwrap();
    // Tokens issued up to the replay are covered; later ones, another
    // client's and another issuer's are not.
    assert!(reused("weldsuite-web", t0()).await);
    assert!(reused("weldsuite-web", replay).await);
    assert!(!reused("weldsuite-web", replay + time::Duration::seconds(1)).await);
    assert!(!reused("other-client", t0()).await);
    assert!(
        !s.code_reused_since(Issuer::Staff, session, "weldsuite-web", t0())
            .await
            .unwrap()
    );

    // An unused code can't be marked.
    let fresh = code(s, &ada).await;
    s.mark_authorization_code_reused(s.pool(), P, &fresh, replay)
        .await
        .unwrap();
    let ConsumeResult::Consumed(fresh_row) = s
        .consume_authorization_code(s.pool(), P, &fresh, t0())
        .await
        .unwrap()
    else {
        panic!("an unused code must still consume");
    };
    assert!(
        !s.code_reused_since(P, fresh_row.session_id.as_str(), "weldsuite-web", t0())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn an_expired_code_is_not_found() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let code_hash = code(s, &ada).await;
    let late = t0() + minutes(1);
    let outcome = s
        .consume_authorization_code(s.pool(), P, &code_hash, late)
        .await
        .unwrap();
    assert!(matches!(outcome, ConsumeResult::NotFound), "{outcome:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_consumes_give_the_code_to_exactly_one() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let code_hash = code(s, &ada).await;
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let (s, code_hash) = (s.clone(), code_hash.clone());
            tokio::spawn(async move {
                s.consume_authorization_code(s.pool(), P, &code_hash, t0())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut consumed = 0;
    for task in tasks {
        match task.await.unwrap() {
            ConsumeResult::Consumed(_) => consumed += 1,
            ConsumeResult::AlreadyConsumed(_) => {}
            ConsumeResult::NotFound => panic!("the code exists"),
        }
    }
    assert_eq!(consumed, 1);
}

#[tokio::test]
async fn reuse_revokes_every_family_the_code_started() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let code_hash = code(s, &ada).await;
    let first = s
        .create_refresh_token(
            s.pool(),
            P,
            &new_refresh_token(&ada, None, Some(&code_hash)),
            t0(),
        )
        .await
        .unwrap();
    let RotateResult::Rotated(successor) = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &first.token_hash,
            "weldsuite-web",
            &Rotation {
                id: RefreshTokenId::generate(),
                token_hash: hash(),
                idle_expires_at: t0() + minutes(60),
            },
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    let unrelated = s
        .create_refresh_token(s.pool(), P, &new_refresh_token(&ada, None, None), t0())
        .await
        .unwrap();

    let revoked = s
        .revoke_refresh_tokens_by_authorization_code(s.pool(), P, &code_hash, t0())
        .await
        .unwrap();
    assert_eq!(revoked, 2);
    assert!(is_revoked(s, &successor.id).await);
    assert!(!is_revoked(s, &unrelated.id).await);
}
