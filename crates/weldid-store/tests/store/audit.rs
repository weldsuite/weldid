use serde_json::json;
use weldid_core::ids::UserId;
use weldid_store::Issuer;
use weldid_store::audit::NewAuditEvent;
use weldid_store::testing::TestDb;

use crate::support::{minutes, t0};

const P: Issuer = Issuer::Platform;

fn event(user_id: &UserId, kind: &str, minute: i64) -> NewAuditEvent {
    NewAuditEvent {
        at: t0() + minutes(minute),
        kind: kind.to_owned(),
        user_id: Some(user_id.clone()),
        session_id: None,
        client_id: Some(String::from("weldsuite-web")),
        ip: Some(String::from("192.0.2.1")),
        user_agent: None,
        data: json!({ "method": "password" }),
    }
}

#[tokio::test]
async fn events_are_listed_newest_first() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = UserId::generate();
    let bob = UserId::generate();
    for (kind, minute) in [
        ("sign_in", 1),
        ("password_changed", 3),
        ("sign_in_failed", 2),
    ] {
        s.append_audit_event(s.pool(), P, &event(&ada, kind, minute))
            .await
            .unwrap();
    }
    s.append_audit_event(s.pool(), P, &event(&bob, "sign_in", 4))
        .await
        .unwrap();

    let listed = s.list_audit_events_for_user(P, &ada, 10).await.unwrap();
    let kinds: Vec<_> = listed.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["password_changed", "sign_in_failed", "sign_in"]);
    assert_eq!(listed[0].data, json!({ "method": "password" }));
    assert_eq!(
        s.list_audit_events_for_user(P, &ada, 1)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn the_log_is_append_only() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = UserId::generate();
    s.append_audit_event(s.pool(), P, &event(&ada, "sign_in", 0))
        .await
        .unwrap();

    for refused in [
        "update audit_events set kind = 'forged'",
        "delete from audit_events",
        "truncate audit_events",
    ] {
        let error = sqlx::query(refused)
            .execute(s.pool())
            .await
            .expect_err(refused);
        assert!(
            error.to_string().contains("append-only"),
            "{refused}: {error}"
        );
    }
    assert_eq!(
        s.list_audit_events_for_user(P, &ada, 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn retention_deletes_only_old_events_of_the_issuer() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = UserId::generate();
    s.append_audit_event(s.pool(), P, &event(&ada, "old", 0))
        .await
        .unwrap();
    s.append_audit_event(s.pool(), P, &event(&ada, "new", 10))
        .await
        .unwrap();
    s.append_audit_event(s.pool(), Issuer::Staff, &event(&ada, "staff_old", 0))
        .await
        .unwrap();

    assert_eq!(s.purge_audit_events(P, t0() + minutes(5)).await.unwrap(), 1);
    let kinds: Vec<_> = s
        .list_audit_events_for_user(P, &ada, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, ["new"]);
    assert_eq!(
        s.list_audit_events_for_user(Issuer::Staff, &ada, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    // The retention switch is transaction-local: plain deletes are refused again.
    assert!(
        sqlx::query("delete from audit_events")
            .execute(s.pool())
            .await
            .is_err()
    );
}
