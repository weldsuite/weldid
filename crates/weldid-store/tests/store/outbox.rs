use std::time::Duration;

use serde_json::json;
use weldid_store::Issuer;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::testing::TestDb;
use weldid_store::users::ProfileUpdate;

use crate::support::{t0, user};

const P: Issuer = Issuer::Platform;

fn event(kind: &str) -> NewOutboxEvent {
    NewOutboxEvent {
        at: t0(),
        kind: kind.to_owned(),
        user_id: None,
        data: json!({}),
    }
}

#[tokio::test]
async fn events_page_in_id_order_per_issuer() {
    let db = TestDb::new().await;
    let s = &db.store;
    let mut ids = Vec::new();
    for kind in ["user.created", "user.updated", "user.deleted"] {
        ids.push(
            s.append_outbox_event(s.pool(), P, &event(kind))
                .await
                .unwrap(),
        );
    }
    s.append_outbox_event(s.pool(), Issuer::Staff, &event("user.created"))
        .await
        .unwrap();

    let first = s.list_outbox_events_after(P, 0, 2).await.unwrap();
    assert_eq!(first.iter().map(|e| e.id).collect::<Vec<_>>(), ids[..2]);
    let rest = s
        .list_outbox_events_after(P, first[1].id, 10)
        .await
        .unwrap();
    assert_eq!(
        rest.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        ["user.deleted"]
    );
}

#[tokio::test]
async fn an_event_commits_or_rolls_back_with_its_change() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let update = ProfileUpdate {
        name: Some(String::from("Ada King")),
        ..ProfileUpdate::default()
    };

    let mut tx = s.begin().await.unwrap();
    s.update_user_profile(&mut *tx, P, &ada.id, &update, t0())
        .await
        .unwrap()
        .unwrap();
    s.append_outbox_event(
        &mut *tx,
        P,
        &NewOutboxEvent {
            user_id: Some(ada.id.clone()),
            ..event("user.updated")
        },
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        s.list_outbox_events_after(P, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        s.find_user_by_id(P, &ada.id).await.unwrap().unwrap().name,
        "Ada Lovelace"
    );

    let mut tx = s.begin().await.unwrap();
    s.update_user_profile(&mut *tx, P, &ada.id, &update, t0())
        .await
        .unwrap()
        .unwrap();
    s.append_outbox_event(
        &mut *tx,
        P,
        &NewOutboxEvent {
            user_id: Some(ada.id.clone()),
            ..event("user.updated")
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let events = s.list_outbox_events_after(P, 0, 10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].user_id.as_ref(), Some(&ada.id));
}

/// Ids must become visible in increasing order: while one transaction holds
/// an unpublished event, a second writer waits instead of taking a later id
/// that a reader could see first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_writer_waits_for_the_first_to_commit() {
    let db = TestDb::new().await;
    let s = &db.store;
    let mut first = s.begin().await.unwrap();
    let first_id = s
        .append_outbox_event(&mut *first, P, &event("user.created"))
        .await
        .unwrap();

    let second = {
        let s = s.clone();
        tokio::spawn(async move {
            s.append_outbox_event(s.pool(), P, &event("user.updated"))
                .await
                .unwrap()
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !second.is_finished(),
        "the second writer must wait for the first transaction"
    );
    assert!(
        s.list_outbox_events_after(P, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );

    first.commit().await.unwrap();
    let second_id = second.await.unwrap();
    assert!(second_id > first_id);
    let ids: Vec<_> = s
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(ids, [first_id, second_id]);
}

#[tokio::test]
async fn retention_deletes_only_old_events_of_the_issuer() {
    let db = TestDb::new().await;
    let s = &db.store;
    let old = s
        .append_outbox_event(s.pool(), P, &event("user.created"))
        .await
        .unwrap();
    let mut recent = event("user.updated");
    recent.at = t0() + time::Duration::days(31);
    let kept = s.append_outbox_event(s.pool(), P, &recent).await.unwrap();
    let staff = s
        .append_outbox_event(s.pool(), Issuer::Staff, &event("user.created"))
        .await
        .unwrap();

    let cutoff = t0() + time::Duration::days(31) - weldid_store::maintenance::OUTBOX_RETENTION;
    assert_eq!(s.purge_outbox_events(P, cutoff).await.unwrap(), 1);
    let left: Vec<i64> = s
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(left, vec![kept]);
    assert!(!left.contains(&old));
    // The other issuer's feed is untouched.
    let staff_left = s
        .list_outbox_events_after(Issuer::Staff, 0, 10)
        .await
        .unwrap();
    assert_eq!(staff_left.len(), 1);
    assert_eq!(staff_left[0].id, staff);
}
