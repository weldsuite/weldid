use weldid_store::instance_settings::PASSKEYS_RP_ID;
use weldid_store::testing::TestDb;

use crate::support::{minutes, t0};

#[tokio::test]
async fn recorded_once_and_replaced_only_on_purpose() {
    let db = TestDb::new().await;
    let s = &db.store;
    s.ping().await.unwrap();
    assert_eq!(s.instance_setting(PASSKEYS_RP_ID).await.unwrap(), None);

    assert!(
        s.insert_instance_setting(s.pool(), PASSKEYS_RP_ID, "example.com", t0())
            .await
            .unwrap()
    );
    // A second insert keeps the first value.
    assert!(
        !s.insert_instance_setting(s.pool(), PASSKEYS_RP_ID, "other.example", t0())
            .await
            .unwrap()
    );
    assert_eq!(
        s.instance_setting(PASSKEYS_RP_ID).await.unwrap().as_deref(),
        Some("example.com")
    );

    s.replace_instance_setting(
        s.pool(),
        PASSKEYS_RP_ID,
        "auth.example.com",
        t0() + minutes(1),
    )
    .await
    .unwrap();
    assert_eq!(
        s.instance_setting(PASSKEYS_RP_ID).await.unwrap().as_deref(),
        Some("auth.example.com")
    );
    assert_eq!(s.instance_setting("unknown").await.unwrap(), None);
}
