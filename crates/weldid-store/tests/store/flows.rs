use serde_json::json;
use weldid_store::Issuer;
use weldid_store::flows::FlowKind;
use weldid_store::testing::TestDb;

use crate::support::{flow, minutes, session, t0};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn a_flow_is_only_found_by_its_own_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let (other_browser, _) = session(s, P).await;
    let created = flow(s, P, &browser.id, FlowKind::SignIn).await;
    assert_eq!(created.kind, FlowKind::SignIn);

    let found = s
        .find_active_flow(P, &created.id, &browser.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.data, json!({ "step": "email" }));
    assert!(
        s.find_active_flow(P, &created.id, &other_browser.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_flow(P, &created.id, &browser.id, t0() + minutes(30))
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        !s.update_flow_data(
            s.pool(),
            P,
            &created.id,
            &other_browser.id,
            &json!({ "x": 1 }),
            t0()
        )
        .await
        .unwrap()
    );
    assert!(
        !s.consume_flow(s.pool(), P, &created.id, &other_browser.id, t0())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn data_updates_and_single_consumption() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let created = flow(s, P, &browser.id, FlowKind::ResetPassword).await;

    let step = json!({ "step": "code", "sent": 1 });
    assert!(
        s.update_flow_data(s.pool(), P, &created.id, &browser.id, &step, t0())
            .await
            .unwrap()
    );
    let found = s
        .find_active_flow(P, &created.id, &browser.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.data, step);
    assert!(
        !format!("{found:?}").contains("sent"),
        "Debug leaves the flow data out"
    );

    assert!(
        s.consume_flow(s.pool(), P, &created.id, &browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.consume_flow(s.pool(), P, &created.id, &browser.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.find_active_flow(P, &created.id, &browser.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !s.update_flow_data(s.pool(), P, &created.id, &browser.id, &step, t0())
            .await
            .unwrap()
    );
}
