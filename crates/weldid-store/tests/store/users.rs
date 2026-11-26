use serde_json::json;
use weldid_core::locale::Locale;
use weldid_store::users::{ProfileUpdate, UserStatus};
use weldid_store::{Issuer, StoreError};

use weldid_store::testing::TestDb;

use crate::support::{minutes, new_user, refresh_token, signed_in_session, t0, user};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn create_and_find() {
    let db = TestDb::new().await;
    let s = &db.store;
    let mut new = new_user("Ada@Example.com");
    new.locale = Some(Locale::Nl);
    new.metadata = json!({ "source": "test" });
    let created = s.create_user(s.pool(), P, &new, t0()).await.unwrap();
    assert_eq!(created.id, new.id);
    assert_eq!(created.issuer, P);
    assert_eq!(created.status, UserStatus::Active);
    assert_eq!(created.locale, Some(Locale::Nl));
    assert_eq!(created.password_changed_at, Some(t0()));
    assert_eq!(created.created_at, t0());

    let by_id = s.find_user_by_id(P, &new.id).await.unwrap().unwrap();
    assert_eq!(by_id.email, "Ada@Example.com");
    assert_eq!(by_id.metadata, json!({ "source": "test" }));
    let by_email = s
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_email.id, new.id);
    assert!(
        s.find_user_by_email(P, "nobody@example.com")
            .await
            .unwrap()
            .is_none()
    );

    let mut passwordless = new_user("bob@example.com");
    passwordless.password_hash = None;
    let bob = s
        .create_user(s.pool(), P, &passwordless, t0())
        .await
        .unwrap();
    assert_eq!(bob.password_changed_at, None);
}

#[tokio::test]
async fn email_is_unique_per_issuer_among_live_users() {
    let db = TestDb::new().await;
    let s = &db.store;
    user(s, P, "ada@example.com").await;
    let again = s
        .create_user(s.pool(), P, &new_user("ADA@example.com"), t0())
        .await;
    assert!(matches!(again, Err(StoreError::EmailTaken)), "{again:?}");
    // The other issuer has its own users.
    s.create_user(s.pool(), Issuer::Staff, &new_user("ada@example.com"), t0())
        .await
        .unwrap();
}

#[tokio::test]
async fn profile_update_is_partial() {
    let db = TestDb::new().await;
    let s = &db.store;
    let mut new = new_user("ada@example.com");
    new.picture_url = Some(String::from("https://example.com/ada.png"));
    let ada = s.create_user(s.pool(), P, &new, t0()).await.unwrap();

    let update = ProfileUpdate {
        given_name: Some(Some(String::from("Augusta Ada"))),
        picture_url: Some(None),
        locale: Some(Some(Locale::En)),
        ..ProfileUpdate::default()
    };
    let later = t0() + minutes(5);
    let updated = s
        .update_user_profile(s.pool(), P, &ada.id, &update, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.name, "Ada Lovelace");
    assert_eq!(updated.given_name.as_deref(), Some("Augusta Ada"));
    assert_eq!(updated.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(updated.picture_url, None);
    assert_eq!(updated.locale, Some(Locale::En));
    assert_eq!(updated.updated_at, later);

    let renamed = ProfileUpdate {
        name: Some(String::from("Ada")),
        metadata: Some(json!({ "a": 1 })),
        ..ProfileUpdate::default()
    };
    let updated = s
        .update_user_profile(s.pool(), P, &ada.id, &renamed, later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.name, "Ada");
    assert_eq!(updated.given_name.as_deref(), Some("Augusta Ada"));
    assert_eq!(updated.metadata, json!({ "a": 1 }));
}

#[tokio::test]
async fn password_verification_email_and_status() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let later = t0() + minutes(10);

    assert!(
        s.set_user_password(s.pool(), P, &ada.id, Some("$argon2id$new"), later)
            .await
            .unwrap()
    );
    let found = s.find_user_by_id(P, &ada.id).await.unwrap().unwrap();
    assert_eq!(found.password_hash.as_deref(), Some("$argon2id$new"));
    assert_eq!(found.password_changed_at, Some(later));
    assert!(
        !format!("{found:?}").contains("argon2id"),
        "Debug must not print the hash"
    );

    // Only the address the code went to gets verified, and the first time stays.
    assert!(
        !s.mark_user_email_verified(s.pool(), P, &ada.id, "other@example.com", later)
            .await
            .unwrap()
    );
    assert!(
        s.mark_user_email_verified(s.pool(), P, &ada.id, "ada@example.com", later)
            .await
            .unwrap()
    );
    assert!(
        s.mark_user_email_verified(s.pool(), P, &ada.id, "ada@example.com", later + minutes(1))
            .await
            .unwrap()
    );
    let found = s.find_user_by_id(P, &ada.id).await.unwrap().unwrap();
    assert_eq!(found.email_verified_at, Some(later));

    let bob = user(s, P, "bob@example.com").await;
    let taken = s
        .change_user_email(
            s.pool(),
            P,
            &ada.id,
            "Bob@example.com",
            "bob@example.com",
            Some(later),
            later,
        )
        .await;
    assert!(matches!(taken, Err(StoreError::EmailTaken)), "{taken:?}");
    let changed = s
        .change_user_email(
            s.pool(),
            P,
            &ada.id,
            "Ada@New.example",
            "ada@new.example",
            Some(later),
            later,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed.email_normalized, "ada@new.example");
    assert_eq!(changed.email_verified_at, Some(later));
    assert!(
        s.find_user_by_email(P, "ada@example.com")
            .await
            .unwrap()
            .is_none()
    );

    assert!(
        s.set_user_status(s.pool(), P, &bob.id, UserStatus::Disabled, later)
            .await
            .unwrap()
    );
    assert_eq!(
        s.find_user_by_id(P, &bob.id).await.unwrap().unwrap().status,
        UserStatus::Disabled
    );
    let refused = s
        .set_user_status(s.pool(), P, &bob.id, UserStatus::Deleted, later)
        .await;
    assert!(
        matches!(refused, Err(StoreError::Invalid(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn soft_delete_anonymises_and_revokes() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (session, cookie) = signed_in_session(s, P, &ada).await;
    let token = refresh_token(s, P, &ada, Some(&session.id)).await;
    let detached = refresh_token(s, P, &ada, None).await;
    let later = t0() + minutes(1);

    assert!(
        s.soft_delete_user(s.pool(), P, &ada.id, later)
            .await
            .unwrap()
    );
    assert!(s.find_user_by_id(P, &ada.id).await.unwrap().is_none());
    assert!(
        s.find_user_by_email(P, "ada@example.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &cookie, later)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_refresh_token(P, &token.token_hash, later)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_refresh_token(P, &detached.token_hash, later)
            .await
            .unwrap()
            .is_none()
    );

    let row: (String, String, String, Option<String>, serde_json::Value) = sqlx::query_as(
        "select email, status, name, password_hash, metadata from users where id = $1",
    )
    .bind(ada.id.as_str())
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(row.0, format!("deleted+{}@invalid", ada.id));
    assert_eq!(row.1, "deleted");
    assert_eq!(row.2, "");
    assert_eq!(row.3, None);
    assert_eq!(row.4, json!({}));

    // Deleting twice, or writing to a deleted user, does nothing.
    assert!(
        !s.soft_delete_user(s.pool(), P, &ada.id, later)
            .await
            .unwrap()
    );
    assert!(
        !s.set_user_password(s.pool(), P, &ada.id, Some("x"), later)
            .await
            .unwrap()
    );
    assert!(
        s.update_user_profile(s.pool(), P, &ada.id, &ProfileUpdate::default(), later)
            .await
            .unwrap()
            .is_none()
    );
    // The address is free again.
    user(s, P, "ada@example.com").await;
}

#[tokio::test]
async fn writes_join_the_callers_transaction() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let mut tx = s.begin().await.unwrap();
    assert!(
        s.set_user_password(&mut *tx, P, &ada.id, Some("$argon2id$rolled-back"), t0())
            .await
            .unwrap()
    );
    assert!(s.soft_delete_user(&mut tx, P, &ada.id, t0()).await.unwrap());
    tx.rollback().await.unwrap();
    let found = s.find_user_by_id(P, &ada.id).await.unwrap().unwrap();
    assert_ne!(
        found.password_hash.as_deref(),
        Some("$argon2id$rolled-back")
    );
}

/// A password check binds a session, and upgrades the hash, only over the
/// hash it verified: a reset, change or claim made meanwhile wins.
#[tokio::test]
async fn a_password_check_holds_only_over_the_hash_it_verified() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let later = t0() + minutes(10);
    assert!(
        s.set_user_password(s.pool(), P, &ada.id, Some("$bcrypt$old"), later)
            .await
            .unwrap()
    );

    let mut tx = s.begin().await.unwrap();
    assert!(
        s.lock_user_if_password_is(&mut *tx, P, &ada.id, Some("$bcrypt$old"))
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    for other in [Some("$bcrypt$other"), None] {
        assert!(
            !s.lock_user_if_password_is(s.pool(), P, &ada.id, other)
                .await
                .unwrap(),
            "{other:?}"
        );
    }

    // The upgrade replaces the verified hash only.
    assert!(
        s.rehash_user_password(s.pool(), P, &ada.id, "$bcrypt$old", "$argon2id$up", later)
            .await
            .unwrap()
    );
    let found = s.find_user_by_id(P, &ada.id).await.unwrap().unwrap();
    assert_eq!(found.password_hash.as_deref(), Some("$argon2id$up"));
    assert_eq!(found.password_changed_at, Some(later));
    assert!(
        !s.rehash_user_password(s.pool(), P, &ada.id, "$bcrypt$old", "$argon2id$x", later)
            .await
            .unwrap()
    );

    // Claimed (no password any more): only a check of no password matches.
    assert!(
        s.set_user_password(s.pool(), P, &ada.id, None, later)
            .await
            .unwrap()
    );
    assert!(
        s.lock_user_if_password_is(s.pool(), P, &ada.id, None)
            .await
            .unwrap()
    );
    assert!(
        !s.lock_user_if_password_is(s.pool(), P, &ada.id, Some("$argon2id$up"))
            .await
            .unwrap()
    );
}
