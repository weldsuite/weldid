//! Repository tests against a real Postgres: an embedded one per test
//! process, or `WELDID_TEST_DATABASE_URL` (see `weldid_store::testing`).
//! Every test gets its own database.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    unreachable_pub,
    reason = "tests: a failed unwrap is a failed test, and a scenario reads best in one function"
)]

mod audit;
mod auth_requests;
mod authorization_codes;
mod client_assertions;
mod client_grants;
mod codes;
mod federation;
mod flows;
mod instance_settings;
mod isolation;
mod maintenance;
mod outbox;
mod refresh_tokens;
mod registered_clients;
mod second_factors;
mod sessions;
mod signing_keys;
mod sso;
mod support;
mod users;

use weldid_store::testing::TestDb;

#[tokio::test]
async fn harness_gives_each_test_its_own_migrated_database() {
    let a = TestDb::new().await;
    let b = TestDb::new().await;
    sqlx::query("insert into client_assertions (issuer, client_id, jti, expires_at) values ('platform', 'c', 'j', now())")
        .execute(a.store.pool())
        .await
        .unwrap();
    let in_b: i64 = sqlx::query_scalar("select count(*) from client_assertions")
        .fetch_one(b.store.pool())
        .await
        .unwrap();
    assert_eq!(in_b, 0);
}
