use weldid_core::ids::{CodeId, FlowId};
use weldid_store::codes::{CodeCheck, NewCode};
use weldid_store::flows::FlowKind;
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store};

use crate::support::{flow, hash, minutes, session, t0};

const P: Issuer = Issuer::Platform;
const PURPOSE: &str = "sign_in";

fn new_code(flow_id: &FlowId, code_hash: &[u8]) -> NewCode {
    NewCode {
        id: CodeId::generate(),
        flow_id: flow_id.clone(),
        purpose: PURPOSE.to_owned(),
        code_hash: code_hash.to_vec(),
        max_attempts: 5,
        expires_at: t0() + minutes(10),
    }
}

/// A sign-in flow with one code; returns the flow id and the code's hash.
async fn flow_with_code(s: &Store) -> (FlowId, Vec<u8>) {
    let (browser, _) = session(s, P).await;
    let created = flow(s, P, &browser.id, FlowKind::SignIn).await;
    let code = hash();
    assert!(
        s.create_code(s.pool(), P, &new_code(&created.id, &code), t0())
            .await
            .unwrap()
    );
    (created.id, code)
}

async fn attempts(s: &Store, flow_id: &FlowId) -> i32 {
    sqlx::query_scalar("select attempts from codes where flow_id = $1 and consumed_at is null")
        .bind(flow_id.as_str())
        .fetch_one(s.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn the_right_code_succeeds_once() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, code) = flow_with_code(s).await;
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &code, t0())
            .await
            .unwrap(),
        CodeCheck::Ok
    );
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &code, t0())
            .await
            .unwrap(),
        CodeCheck::NotFound
    );
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, "verify_email", &code, t0())
            .await
            .unwrap(),
        CodeCheck::NotFound
    );
}

#[tokio::test]
async fn attempts_run_out_after_max() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, code) = flow_with_code(s).await;
    for remaining in (0..5).rev() {
        let outcome = s
            .check_code(s.pool(), P, &flow_id, PURPOSE, &hash(), t0())
            .await
            .unwrap();
        assert_eq!(outcome, CodeCheck::Wrong { remaining });
    }
    assert_eq!(attempts(s, &flow_id).await, 5);
    // Even the right code is refused now, and refusing counts no attempt.
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &code, t0())
            .await
            .unwrap(),
        CodeCheck::Exhausted
    );
    assert_eq!(attempts(s, &flow_id).await, 5);
}

#[tokio::test]
async fn an_expired_code_is_refused() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, code) = flow_with_code(s).await;
    let late = t0() + minutes(10);
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &code, late)
            .await
            .unwrap(),
        CodeCheck::Expired
    );
}

#[tokio::test]
async fn a_new_code_replaces_the_old_one() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, old) = flow_with_code(s).await;
    assert!(matches!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &hash(), t0())
            .await
            .unwrap(),
        CodeCheck::Wrong { remaining: 4 }
    ));
    let new = hash();
    assert!(
        s.create_code(s.pool(), P, &new_code(&flow_id, &new), t0())
            .await
            .unwrap()
    );
    // The old code no longer works, and the new one has fresh attempts.
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &old, t0())
            .await
            .unwrap(),
        CodeCheck::Wrong { remaining: 4 }
    );
    assert_eq!(
        s.check_code(s.pool(), P, &flow_id, PURPOSE, &new, t0())
            .await
            .unwrap(),
        CodeCheck::Ok
    );
}

#[tokio::test]
async fn no_code_for_a_consumed_or_foreign_flow() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let created = flow(s, P, &browser.id, FlowKind::VerifyEmail).await;
    assert!(
        s.consume_flow(s.pool(), P, &created.id, &browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.create_code(s.pool(), P, &new_code(&created.id, &hash()), t0())
            .await
            .unwrap()
    );

    let open = flow(s, P, &browser.id, FlowKind::VerifyEmail).await;
    let staff = s
        .create_code(s.pool(), Issuer::Staff, &new_code(&open.id, &hash()), t0())
        .await
        .unwrap();
    assert!(!staff, "a platform flow takes no staff code");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_checks_of_the_right_code_succeed_once() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, code) = flow_with_code(s).await;
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let (s, flow_id, code) = (s.clone(), flow_id.clone(), code.clone());
            tokio::spawn(async move {
                s.check_code(s.pool(), P, &flow_id, PURPOSE, &code, t0())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut ok = 0;
    for task in tasks {
        match task.await.unwrap() {
            CodeCheck::Ok => ok += 1,
            CodeCheck::NotFound => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(ok, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_wrong_checks_never_exceed_max_attempts() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (flow_id, _) = flow_with_code(s).await;
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (s, flow_id) = (s.clone(), flow_id.clone());
            tokio::spawn(async move {
                s.check_code(s.pool(), P, &flow_id, PURPOSE, &hash(), t0())
                    .await
                    .unwrap()
            })
        })
        .collect();
    let (mut wrong, mut exhausted) = (0, 0);
    for task in tasks {
        match task.await.unwrap() {
            CodeCheck::Wrong { .. } => wrong += 1,
            CodeCheck::Exhausted => exhausted += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((wrong, exhausted), (5, 3));
    assert_eq!(attempts(s, &flow_id).await, 5);
}
