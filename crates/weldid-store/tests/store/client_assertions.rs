use weldid_store::Issuer;
use weldid_store::testing::TestDb;

use crate::support::{minutes, t0};

#[tokio::test]
async fn a_jti_is_accepted_once_per_client() {
    let db = TestDb::new().await;
    let s = &db.store;
    let exp = t0() + minutes(5);
    assert!(
        s.record_client_assertion(s.pool(), Issuer::Platform, "backend", "jti-1", exp)
            .await
            .unwrap()
    );
    assert!(
        !s.record_client_assertion(s.pool(), Issuer::Platform, "backend", "jti-1", exp)
            .await
            .unwrap()
    );
    assert!(
        s.record_client_assertion(s.pool(), Issuer::Platform, "other", "jti-1", exp)
            .await
            .unwrap()
    );
    assert!(
        s.record_client_assertion(s.pool(), Issuer::Staff, "backend", "jti-1", exp)
            .await
            .unwrap()
    );
}
