//! `federation_states` and `federated_identities`: a state works once, a
//! stored identity is used once by its own session, and an outside identity
//! is linked to one user at most (rule 6).

use weldid_core::ids::generate;
use weldid_store::federation::{
    Awaiting, FederationCompletion, FederationPurpose, LINKED_IDENTITY_CONSTRAINT,
    NewFederationState, NewLinkedIdentity,
};
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store, StoreError};

use crate::support::{hash, minutes, session, t0, user};

const P: Issuer = Issuer::Platform;
const STAFF: Issuer = Issuer::Staff;

fn new_state(session_id: &weldid_core::ids::SessionId) -> NewFederationState {
    NewFederationState {
        id: generate("fst"),
        state_hash: hash(),
        session_id: session_id.clone(),
        binding_hash: hash(),
        provider_id: "google".to_owned(),
        purpose: FederationPurpose::SignIn,
        auth_request_id: None,
        link_user_id: None,
        pending_sealed: vec![1, 2, 3],
        expires_at: t0() + minutes(10),
    }
}

fn link(user_id: &weldid_core::ids::UserId, subject: &str) -> NewLinkedIdentity {
    NewLinkedIdentity {
        id: generate("fid"),
        user_id: user_id.clone(),
        provider_id: "google".to_owned(),
        provider_issuer: "https://accounts.google.com".to_owned(),
        subject: subject.to_owned(),
        email: Some("ada@example.com".to_owned()),
    }
}

async fn consumed_and_completed(
    s: &Store,
    session_id: &weldid_core::ids::SessionId,
    awaiting: Awaiting,
) -> String {
    let row = s
        .create_federation_state(s.pool(), P, &new_state(session_id), t0())
        .await
        .unwrap();
    assert!(
        s.consume_federation_state(s.pool(), P, &row.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.complete_federation_state(
            s.pool(),
            P,
            &row.id,
            &FederationCompletion {
                identity_sealed: vec![9],
                awaiting,
                link_user_id: None,
                expires_at: t0() + minutes(10),
            },
            None,
            t0(),
        )
        .await
        .unwrap()
    );
    row.id
}

#[tokio::test]
async fn rule_06_a_state_is_consumed_once_even_in_parallel() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let new = new_state(&browser.id);
    let row = s
        .create_federation_state(s.pool(), P, &new, t0())
        .await
        .unwrap();
    let found = s
        .find_federation_state_by_state_hash(P, &new.state_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, row.id);
    assert_eq!(found.purpose, FederationPurpose::SignIn);
    assert_eq!(found.awaiting(), None);
    // Another issuer doesn't see it.
    assert!(
        s.find_federation_state_by_state_hash(STAFF, &new.state_hash)
            .await
            .unwrap()
            .is_none()
    );

    let attempts = (0..8).map(|_| {
        let s = s.clone();
        let id = row.id.clone();
        tokio::spawn(async move { s.consume_federation_state(s.pool(), P, &id, t0()).await })
    });
    let mut won = 0;
    for attempt in attempts {
        if attempt.await.unwrap().unwrap() {
            won += 1;
        }
    }
    assert_eq!(won, 1, "exactly one callback consumes a state");
}

#[tokio::test]
async fn rule_06_an_expired_state_cannot_be_consumed() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let row = s
        .create_federation_state(s.pool(), P, &new_state(&browser.id), t0())
        .await
        .unwrap();
    assert!(
        !s.consume_federation_state(s.pool(), P, &row.id, t0() + minutes(10))
            .await
            .unwrap()
    );
    // Purged once expired.
    assert_eq!(s.purge_federation_states(P, t0()).await.unwrap(), 0);
    assert_eq!(
        s.purge_federation_states(P, t0() + minutes(10))
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn rule_06_a_stored_identity_is_used_once_by_its_own_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (browser, _) = session(s, P).await;
    let (other, _) = session(s, P).await;
    let id = consumed_and_completed(s, &browser.id, Awaiting::Finish).await;
    // Not completed twice.
    assert!(
        !s.complete_federation_state(
            s.pool(),
            P,
            &id,
            &FederationCompletion {
                identity_sealed: vec![1],
                awaiting: Awaiting::Link,
                link_user_id: None,
                expires_at: t0() + minutes(10),
            },
            None,
            t0(),
        )
        .await
        .unwrap()
    );
    let use_it = |session_id, awaiting, at| {
        let s = s.clone();
        let id = id.clone();
        async move {
            s.use_federation_state(s.pool(), P, &id, session_id, awaiting, at)
                .await
                .unwrap()
        }
    };
    assert!(use_it(&other.id, Awaiting::Finish, t0()).await.is_none());
    assert!(use_it(&browser.id, Awaiting::Link, t0()).await.is_none());
    assert!(
        use_it(&browser.id, Awaiting::Finish, t0() + minutes(10))
            .await
            .is_none()
    );
    let used = use_it(&browser.id, Awaiting::Finish, t0()).await.unwrap();
    assert_eq!(used.identity_sealed.as_deref(), Some(&[9][..]));
    assert_eq!(used.awaiting(), Some(Awaiting::Finish));
    assert!(use_it(&browser.id, Awaiting::Finish, t0()).await.is_none());

    // The finish step hands the identity on to the next wait, once.
    let next = FederationCompletion {
        identity_sealed: vec![9],
        awaiting: Awaiting::Link,
        link_user_id: None,
        expires_at: t0() + minutes(10),
    };
    for expected in [true, false] {
        assert_eq!(
            s.complete_federation_state(s.pool(), P, &id, &next, Some(Awaiting::Finish), t0())
                .await
                .unwrap(),
            expected
        );
    }
    assert!(use_it(&browser.id, Awaiting::Link, t0()).await.is_some());
}

#[tokio::test]
async fn a_pending_link_is_found_for_its_session_and_user() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let (browser, _) = session(s, P).await;
    let row = s
        .create_federation_state(s.pool(), P, &new_state(&browser.id), t0())
        .await
        .unwrap();
    s.consume_federation_state(s.pool(), P, &row.id, t0())
        .await
        .unwrap();
    s.complete_federation_state(
        s.pool(),
        P,
        &row.id,
        &FederationCompletion {
            identity_sealed: vec![7],
            awaiting: Awaiting::Link,
            link_user_id: Some(ada.id.clone()),
            expires_at: t0() + minutes(10),
        },
        None,
        t0(),
    )
    .await
    .unwrap();
    let found = s
        .find_pending_federation_link(P, &browser.id, &ada.id, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, row.id);
    assert!(
        s.find_pending_federation_link(P, &browser.id, &bob.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_pending_federation_link(P, &browser.id, &ada.id, t0() + minutes(10))
            .await
            .unwrap()
            .is_none()
    );

    // Another user's sign-in replaces the session: the waiting identity
    // moves to the replacement (the same browser), nothing else does.
    let (replacement, _) = session(s, P).await;
    let finish = consumed_and_completed(s, &browser.id, Awaiting::Finish).await;
    assert_eq!(
        s.move_pending_federation_links(s.pool(), STAFF, &browser.id, &replacement.id, t0())
            .await
            .unwrap(),
        0,
        "never across issuers"
    );
    assert_eq!(
        s.move_pending_federation_links(s.pool(), P, &browser.id, &replacement.id, t0())
            .await
            .unwrap(),
        1
    );
    assert!(
        s.find_pending_federation_link(P, &browser.id, &ada.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.find_pending_federation_link(P, &replacement.id, &ada.id, t0())
            .await
            .unwrap()
            .unwrap()
            .id,
        row.id
    );
    let left = s.find_federation_state(P, &finish).await.unwrap().unwrap();
    assert_eq!(left.session_id, browser.id);
}

#[tokio::test]
async fn rule_06_an_outside_identity_is_linked_to_one_user() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let linked = s
        .create_linked_identity(s.pool(), P, &link(&ada.id, "sub-1"), t0())
        .await
        .unwrap();
    assert_eq!(linked.last_used_at, Some(t0()));
    match s
        .create_linked_identity(s.pool(), P, &link(&bob.id, "sub-1"), t0())
        .await
    {
        Err(StoreError::Conflict { constraint }) => {
            assert_eq!(constraint, LINKED_IDENTITY_CONSTRAINT);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    // The same subject at another provider issuer (a Microsoft tenant) is
    // another identity.
    let mut other_tenant = link(&bob.id, "sub-1");
    other_tenant.provider_issuer = "https://login.microsoftonline.com/x/v2.0".to_owned();
    s.create_linked_identity(s.pool(), P, &other_tenant, t0())
        .await
        .unwrap();

    let found = s
        .find_linked_identity(P, "google", "https://accounts.google.com", "sub-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.user_id, ada.id);
    assert!(
        s.find_linked_identity(STAFF, "google", "https://accounts.google.com", "sub-1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.touch_linked_identity(
            s.pool(),
            P,
            &found.id,
            Some("ada@new.example"),
            t0() + minutes(1)
        )
        .await
        .unwrap()
    );
    let listed = s.list_linked_identities(P, &ada.id).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].email.as_deref(), Some("ada@new.example"));

    // Only its own user unlinks it.
    assert!(
        !s.delete_linked_identity(s.pool(), P, &found.id, &bob.id)
            .await
            .unwrap()
    );
    assert!(
        s.delete_linked_identity(s.pool(), P, &found.id, &ada.id)
            .await
            .unwrap()
    );
    assert!(
        s.list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn deleting_a_user_unlinks_its_identities() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    s.create_linked_identity(s.pool(), P, &link(&ada.id, "sub-1"), t0())
        .await
        .unwrap();
    assert!(
        s.soft_delete_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap()
    );
    assert!(
        s.find_linked_identity(P, "google", "https://accounts.google.com", "sub-1")
            .await
            .unwrap()
            .is_none()
    );
}
