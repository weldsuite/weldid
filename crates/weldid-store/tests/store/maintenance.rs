use time::Duration;
use weldid_store::authorization_codes::{ConsumeResult, NewAuthorizationCode};
use weldid_store::flows::FlowKind;
use weldid_store::refresh_tokens::{RetryWindows, RotateResult, Rotation};
use weldid_store::testing::TestDb;
use weldid_store::users::User;
use weldid_store::{Issuer, Store};

use crate::support::{
    auth_request, flow, hash, is_revoked, minutes, new_refresh_token, refresh_token, session,
    signed_in_session, t0, user,
};

const P: Issuer = Issuer::Platform;

async fn count(s: &Store, table: &str) -> i64 {
    let sql = match table {
        "sessions" => "select count(*) from sessions",
        "auth_requests" => "select count(*) from auth_requests",
        "flows" => "select count(*) from flows",
        "codes" => "select count(*) from codes",
        "authorization_codes" => "select count(*) from authorization_codes",
        "refresh_tokens" => "select count(*) from refresh_tokens",
        "client_assertions" => "select count(*) from client_assertions",
        _ => unreachable!("unknown table {table}"),
    };
    sqlx::query_scalar(sql).fetch_one(s.pool()).await.unwrap()
}

async fn authorization_code(
    s: &Store,
    ada: &User,
    session_id: &weldid_core::ids::SessionId,
) -> Vec<u8> {
    let code_hash = hash();
    s.create_authorization_code(
        s.pool(),
        P,
        &NewAuthorizationCode {
            code_hash: code_hash.clone(),
            client_id: String::from("weldsuite-web"),
            redirect_uri: String::from("https://app.example.com/cb"),
            user_id: ada.id.clone(),
            session_id: session_id.clone(),
            scope: String::from("openid"),
            nonce: None,
            code_challenge: String::from("challenge"),
            auth_time: t0(),
            amr: vec![String::from("pwd")],
            acr: None,
            expires_at: t0() + Duration::seconds(60),
            tenant_ref: None,
        },
        t0(),
    )
    .await
    .unwrap();
    code_hash
}

#[tokio::test]
async fn purge_deletes_what_can_no_longer_be_used() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (anonymous, _) = session(s, P).await;
    auth_request(s, P, &anonymous.id).await;
    let sign_in = flow(s, P, &anonymous.id, FlowKind::SignIn).await;
    let code = weldid_store::codes::NewCode {
        id: weldid_core::ids::CodeId::generate(),
        flow_id: sign_in.id.clone(),
        purpose: String::from("sign_in"),
        code_hash: hash(),
        max_attempts: 5,
        expires_at: t0() + minutes(10),
    };
    assert!(s.create_code(s.pool(), P, &code, t0()).await.unwrap());
    let (signed_in, cookie) = signed_in_session(s, P, &ada).await;
    let unused_code = authorization_code(s, &ada, &signed_in.id).await;
    let used_code = authorization_code(s, &ada, &signed_in.id).await;
    assert!(matches!(
        s.consume_authorization_code(s.pool(), P, &used_code, t0())
            .await
            .unwrap(),
        ConsumeResult::Consumed(_)
    ));
    s.record_client_assertion(s.pool(), P, "backend", "jti", t0() + minutes(5))
        .await
        .unwrap();
    let live_token = refresh_token(s, P, &ada, Some(&signed_in.id)).await;
    let rotated = refresh_token(s, P, &ada, None).await;
    let RotateResult::Rotated(successor) = s
        .rotate_refresh_token(
            s.pool(),
            P,
            &rotated.token_hash,
            "weldsuite-web",
            &Rotation {
                id: weldid_core::ids::RefreshTokenId::generate(),
                token_hash: hash(),
                idle_expires_at: t0() + Duration::days(60),
            },
            t0(),
        )
        .await
        .unwrap()
    else {
        panic!("rotation");
    };
    // Staff rows are another issuer's business.
    let (staff_anonymous, _) = session(s, Issuer::Staff).await;

    // Two hours on: the short-lived rows are gone, the signed-in state stays.
    let report = s
        .purge_expired(P, t0() + Duration::hours(2), &[])
        .await
        .unwrap();
    assert_eq!(report.auth_requests, 1);
    assert_eq!(report.flows, 1);
    assert_eq!(report.authorization_codes, 1);
    assert_eq!(report.client_assertions, 1);
    assert_eq!(report.refresh_tokens, 0);
    assert_eq!(report.sessions, 1);
    assert_eq!(count(s, "codes").await, 0);
    assert!(
        s.find_active_session_by_token_hash(P, &cookie, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        s.consume_authorization_code(s.pool(), P, &used_code, t0())
            .await
            .unwrap(),
        ConsumeResult::AlreadyConsumed(_)
    ));
    assert!(matches!(
        s.consume_authorization_code(s.pool(), P, &unused_code, t0())
            .await
            .unwrap(),
        ConsumeResult::NotFound
    ));
    assert!(
        s.find_active_session(Issuer::Staff, &staff_anonymous.id, t0())
            .await
            .unwrap()
            .is_some()
    );

    // Fifteen days on: the session went idle at day 7, more than the
    // retention ago. Its live refresh token is revoked before the session
    // goes; the token rotated at t0 is past retention too.
    let report = s
        .purge_expired(P, t0() + Duration::days(15), &[])
        .await
        .unwrap();
    assert_eq!(report.sessions, 1);
    assert_eq!(report.authorization_codes, 1);
    assert_eq!(report.refresh_tokens, 1);
    assert_eq!(
        count(s, "sessions").await,
        1,
        "only the staff session is left"
    );
    assert_eq!(count(s, "authorization_codes").await, 0);
    let (session_id, revoked): (Option<String>, bool) = sqlx::query_as(
        "select session_id, revoked_at is not null from refresh_tokens where id = $1",
    )
    .bind(live_token.id.as_str())
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!((session_id, revoked), (None, true));
    assert!(
        s.find_active_refresh_token(P, &successor.token_hash, t0() + Duration::days(15))
            .await
            .unwrap()
            .is_some()
    );
}

/// A refresh token of a native app with its own lifetimes (one year, 90
/// days idle), issued in `session` at t0.
async fn native_token(
    s: &Store,
    ada: &User,
    session: &weldid_core::ids::SessionId,
) -> weldid_store::refresh_tokens::RefreshToken {
    let mut new = new_refresh_token(ada, Some(session), None);
    new.client_id = String::from(NATIVE);
    new.expires_at = t0() + Duration::days(365);
    new.idle_expires_at = t0() + Duration::days(90);
    s.create_refresh_token(s.pool(), P, &new, t0())
        .await
        .unwrap()
}

const NATIVE: &str = "weldsuite-mobile";

#[tokio::test]
async fn purge_keeps_a_session_a_native_apps_refresh_token_needs() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (ada_session, _) = signed_in_session(s, P, &ada).await;
    let ada_app = native_token(s, &ada, &ada_session.id).await;
    let bob = user(s, P, "bob@example.com").await;
    let (bob_session, _) = signed_in_session(s, P, &bob).await;
    let bob_app = native_token(s, &bob, &bob_session.id).await;

    // Day 15: both sessions went idle at day 7, past the retention, but
    // the app's live tokens keep them: nothing goes, nothing is revoked.
    let day = |n: i64| t0() + Duration::days(n);
    let report = s.purge_expired(P, day(15), &[NATIVE]).await.unwrap();
    assert_eq!(report.sessions, 0);
    assert!(!is_revoked(s, &ada_app.id).await);
    // Still where Ada is signed in, and nowhere for a client that isn't
    // one keeping its sessions.
    let listed = s
        .list_signed_in_sessions_for_user(P, &ada.id, day(15), &[NATIVE])
        .await
        .unwrap();
    assert_eq!(
        listed.iter().map(|x| x.id.clone()).collect::<Vec<_>>(),
        vec![ada_session.id.clone()]
    );
    assert!(
        s.list_signed_in_sessions_for_user(P, &ada.id, day(15), &["weldsuite-web"])
            .await
            .unwrap()
            .is_empty()
    );
    // Its expiry still counts everywhere else.
    assert!(
        s.find_active_session(P, &ada_session.id, day(15))
            .await
            .unwrap()
            .is_none()
    );

    // Ada signs the app out (the family is revoked): her session is no
    // longer kept and goes; Bob's still is.
    s.revoke_refresh_family(s.pool(), P, &ada_app.family_id, day(16))
        .await
        .unwrap();
    let report = s.purge_expired(P, day(16), &[NATIVE]).await.unwrap();
    assert_eq!(report.sessions, 1);
    assert!(s.find_session(P, &ada_session.id).await.unwrap().is_none());
    assert!(s.find_session(P, &bob_session.id).await.unwrap().is_some());

    // Bob's app goes unused past its 90-day idle expiry: the session goes
    // too, and the token is revoked first, as for any purged session.
    let report = s.purge_expired(P, day(91), &[NATIVE]).await.unwrap();
    assert_eq!(report.sessions, 1);
    assert!(s.find_session(P, &bob_session.id).await.unwrap().is_none());
    assert!(is_revoked(s, &bob_app.id).await);
}

#[tokio::test]
async fn purge_keeps_a_superseded_token_until_its_family_expires() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let mut new = new_refresh_token(&ada, None, None);
    new.expires_at = t0() + Duration::days(365);
    new.idle_expires_at = t0() + Duration::days(90);
    let old = s
        .create_refresh_token(s.pool(), P, &new, t0())
        .await
        .unwrap();
    let windows = RetryWindows {
        grace: Duration::ZERO,
        lost_reply: minutes(10),
    };
    let present = async |token_hash: &[u8], at: time::OffsetDateTime| {
        let next = Rotation {
            id: weldid_core::ids::RefreshTokenId::generate(),
            token_hash: hash(),
            idle_expires_at: at + Duration::days(90),
        };
        s.rotate_refresh_token_with_grace(
            s.pool(),
            P,
            token_hash,
            &old.client_id,
            &next,
            windows,
            at,
        )
        .await
        .unwrap()
    };
    // The app keeps the successor and isn't opened again for months; a
    // thief retries with the old token and goes on refreshing.
    let RotateResult::Rotated(kept) = present(&old.token_hash, t0()).await else {
        panic!("rotation");
    };
    let RotateResult::RotatedAfterLostReply(stolen) =
        present(&old.token_hash, t0() + minutes(1)).await
    else {
        panic!("retry after a lost reply");
    };
    let day = |n: i64| t0() + Duration::days(n);
    let RotateResult::Rotated(stolen) = present(&stolen.token_hash, day(80)).await else {
        panic!("rotation");
    };

    // Past the retention and past the superseded token's own idle expiry,
    // it is still there to be recognised.
    s.purge_expired(P, day(150), &[]).await.unwrap();
    let opened = present(&kept.token_hash, day(150)).await;
    assert!(
        matches!(opened, RotateResult::ReuseDetected { .. }),
        "{opened:?}"
    );
    assert!(is_revoked(s, &stolen.id).await);

    // The family's absolute expiry ends it, after the usual retention.
    s.purge_expired(P, day(373), &[]).await.unwrap();
    assert_eq!(count(s, "refresh_tokens").await, 0);
}
