//! Second factors: authenticator apps (a time step works once), passkeys
//! (credential ids unique per issuer, counters only move forward), recovery
//! codes (each works once, even under concurrency), passkey ceremonies
//! (single use, bound to the session) and the summary the assessment reads.

use serde_json::json;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{CeremonyId, PasskeyId, RecoveryCodeId, TotpCredentialId};
use weldid_store::Issuer;
use weldid_store::passkey_ceremonies::{CeremonyPurpose, NewPasskeyCeremony};
use weldid_store::recovery_codes::NewRecoveryCode;
use weldid_store::second_factors::EnrolledFactors;
use weldid_store::testing::TestDb;
use weldid_store::totp_credentials::NewTotpSetup;
use weldid_store::webauthn_credentials::{NewWebauthnCredential, WebauthnUse};

use crate::support::{hash, minutes, session, signed_in_session, t0, user};

const P: Issuer = Issuer::Platform;
const S: Issuer = Issuer::Staff;

fn setup(
    user_id: &weldid_core::ids::UserId,
    session_id: &weldid_core::ids::SessionId,
) -> NewTotpSetup {
    NewTotpSetup {
        id: TotpCredentialId::generate(),
        user_id: user_id.clone(),
        secret_sealed: hash(),
        session_id: session_id.clone(),
        expires_at: t0() + minutes(10),
    }
}

#[tokio::test]
async fn totp_setup_is_bound_to_its_session_and_confirmed_once() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (mine, _) = signed_in_session(s, P, &ada).await;
    let (other, _) = signed_in_session(s, P, &ada).await;
    let new = setup(&ada.id, &mine.id);
    s.create_totp_setup(s.pool(), P, &new, t0()).await.unwrap();

    // Only the session that started it sees it, and not after it expires.
    assert!(
        s.find_totp_setup(P, &new.id, &ada.id, &mine.id, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_totp_setup(P, &new.id, &ada.id, &other.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_totp_setup(S, &new.id, &ada.id, &mine.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_totp_setup(P, &new.id, &ada.id, &mine.id, t0() + minutes(10))
            .await
            .unwrap()
            .is_none()
    );
    // Not enrolled until confirmed.
    assert_eq!(
        s.enrolled_second_factors(P, &ada.id).await.unwrap(),
        EnrolledFactors::default()
    );
    assert!(s.find_totp_credential(P, &ada.id).await.unwrap().is_none());

    // Another session can't confirm it; an expired setup can't be confirmed.
    assert!(
        !s.confirm_totp_setup(s.pool(), P, &new.id, &ada.id, &other.id, 100, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.confirm_totp_setup(
            s.pool(),
            P,
            &new.id,
            &ada.id,
            &mine.id,
            100,
            t0() + minutes(11)
        )
        .await
        .unwrap()
    );
    assert!(
        s.confirm_totp_setup(s.pool(), P, &new.id, &ada.id, &mine.id, 100, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.confirm_totp_setup(s.pool(), P, &new.id, &ada.id, &mine.id, 101, t0())
            .await
            .unwrap()
    );
    let confirmed = s.find_totp_credential(P, &ada.id).await.unwrap().unwrap();
    assert_eq!(confirmed.last_used_step, Some(100));
    assert!(confirmed.setup_session_id.is_none());
    assert!(s.enrolled_second_factors(P, &ada.id).await.unwrap().totp);

    // A second app can't be confirmed while one is set up.
    let second = setup(&ada.id, &mine.id);
    s.create_totp_setup(s.pool(), P, &second, t0())
        .await
        .unwrap();
    assert!(
        !s.confirm_totp_setup(s.pool(), P, &second.id, &ada.id, &mine.id, 200, t0())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_totp_step_is_accepted_once_and_never_an_older_one() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (session, _) = signed_in_session(s, P, &ada).await;
    let new = setup(&ada.id, &session.id);
    s.create_totp_setup(s.pool(), P, &new, t0()).await.unwrap();
    assert!(
        s.confirm_totp_setup(s.pool(), P, &new.id, &ada.id, &session.id, 100, t0())
            .await
            .unwrap()
    );

    // The step that confirmed it, and anything older, is a replay.
    assert!(
        !s.use_totp_step(s.pool(), P, &new.id, &ada.id, 100, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.use_totp_step(s.pool(), P, &new.id, &ada.id, 99, t0())
            .await
            .unwrap()
    );
    assert!(
        s.use_totp_step(s.pool(), P, &new.id, &ada.id, 101, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.use_totp_step(s.pool(), P, &new.id, &ada.id, 101, t0())
            .await
            .unwrap()
    );
    // Another issuer or user can't use it.
    assert!(
        !s.use_totp_step(s.pool(), S, &new.id, &ada.id, 105, t0())
            .await
            .unwrap()
    );
    let bob = user(s, P, "bob@example.com").await;
    assert!(
        !s.use_totp_step(s.pool(), P, &new.id, &bob.id, 105, t0())
            .await
            .unwrap()
    );

    // Eight requests with the same code at once: one wins.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = s.clone();
        let id = new.id.clone();
        let user_id = ada.id.clone();
        tasks.push(tokio::spawn(async move {
            store
                .use_totp_step(store.pool(), P, &id, &user_id, 102, t0())
                .await
                .unwrap()
        }));
    }
    let mut wins = 0;
    for task in tasks {
        wins += usize::from(task.await.unwrap());
    }
    assert_eq!(wins, 1);

    assert!(
        s.delete_totp_credentials(s.pool(), P, &ada.id)
            .await
            .unwrap()
    );
    assert!(
        !s.delete_totp_credentials(s.pool(), P, &ada.id)
            .await
            .unwrap()
    );
    assert!(!s.enrolled_second_factors(P, &ada.id).await.unwrap().totp);
}

fn codes(n: usize) -> Vec<(NewRecoveryCode, Vec<u8>)> {
    (0..n)
        .map(|_| {
            let code_hash = hash();
            (
                NewRecoveryCode {
                    id: RecoveryCodeId::generate(),
                    code_hash: code_hash.clone(),
                },
                code_hash,
            )
        })
        .collect()
}

#[tokio::test]
async fn a_recovery_code_works_once_even_under_concurrency() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let set = codes(10);
    let new: Vec<NewRecoveryCode> = set
        .iter()
        .map(|(code, _)| NewRecoveryCode {
            id: code.id.clone(),
            code_hash: code.code_hash.clone(),
        })
        .collect();
    s.replace_recovery_codes(s.pool(), P, &ada.id, &new, t0())
        .await
        .unwrap();
    assert_eq!(s.count_unused_recovery_codes(P, &ada.id).await.unwrap(), 10);

    let first = &set[0].1;
    assert!(
        s.consume_recovery_code(s.pool(), P, &ada.id, first, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.consume_recovery_code(s.pool(), P, &ada.id, first, t0())
            .await
            .unwrap()
    );
    // Another user or issuer can't use Ada's code; an unknown hash fails.
    let bob = user(s, P, "bob@example.com").await;
    assert!(
        !s.consume_recovery_code(s.pool(), P, &bob.id, &set[1].1, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.consume_recovery_code(s.pool(), S, &ada.id, &set[1].1, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.consume_recovery_code(s.pool(), P, &ada.id, &hash(), t0())
            .await
            .unwrap()
    );

    // Eight requests with the same code at once: exactly one succeeds.
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = s.clone();
        let user_id = ada.id.clone();
        let code_hash = set[2].1.clone();
        tasks.push(tokio::spawn(async move {
            store
                .consume_recovery_code(store.pool(), P, &user_id, &code_hash, t0())
                .await
                .unwrap()
        }));
    }
    let mut wins = 0;
    for task in tasks {
        wins += usize::from(task.await.unwrap());
    }
    assert_eq!(wins, 1);
    assert_eq!(s.count_unused_recovery_codes(P, &ada.id).await.unwrap(), 8);

    // A new set replaces the old one, used codes included.
    let fresh = codes(10);
    let new: Vec<NewRecoveryCode> = fresh
        .iter()
        .map(|(code, _)| NewRecoveryCode {
            id: code.id.clone(),
            code_hash: code.code_hash.clone(),
        })
        .collect();
    s.replace_recovery_codes(s.pool(), P, &ada.id, &new, t0())
        .await
        .unwrap();
    assert_eq!(s.count_unused_recovery_codes(P, &ada.id).await.unwrap(), 10);
    assert!(
        !s.consume_recovery_code(s.pool(), P, &ada.id, &set[3].1, t0())
            .await
            .unwrap()
    );
    assert_eq!(
        s.delete_recovery_codes(s.pool(), P, &ada.id).await.unwrap(),
        10
    );
}

fn credential(user_id: &weldid_core::ids::UserId, credential_id: &[u8]) -> NewWebauthnCredential {
    NewWebauthnCredential {
        id: PasskeyId::generate(),
        user_id: user_id.clone(),
        credential_id: credential_id.to_vec(),
        user_handle: vec![7; 16],
        passkey: json!({ "cred": { "counter": 0 } }),
        name: String::from("Laptop"),
        sign_count: 0,
        backup_eligible: true,
        backup_state: true,
    }
}

#[tokio::test]
async fn passkeys_are_unique_per_issuer_and_counters_only_move_forward() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let bob = user(s, P, "bob@example.com").await;
    let staff_ada = user(s, S, "ada@example.com").await;
    let new = credential(&ada.id, b"credential-1");
    let row = s
        .insert_webauthn_credential(s.pool(), P, &new, t0())
        .await
        .unwrap();
    assert_eq!(row.name, "Laptop");

    // The same credential id again: refused for anyone of the issuer...
    let duplicate = s
        .insert_webauthn_credential(s.pool(), P, &credential(&bob.id, b"credential-1"), t0())
        .await;
    assert!(matches!(
        duplicate,
        Err(weldid_store::StoreError::Conflict { .. })
    ));
    // ...but another issuer is another relying party's user base.
    s.insert_webauthn_credential(
        s.pool(),
        S,
        &credential(&staff_ada.id, b"credential-1"),
        t0(),
    )
    .await
    .unwrap();
    let found = s
        .find_webauthn_credential_by_credential_id(P, b"credential-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.user_id, ada.id);
    assert!(
        s.find_webauthn_credential_by_credential_id(P, b"nope")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.webauthn_user_handle(P, &ada.id).await.unwrap(),
        Some(vec![7; 16])
    );
    assert_eq!(s.webauthn_user_handle(P, &bob.id).await.unwrap(), None);

    let used = |count: i64| WebauthnUse {
        passkey: json!({ "cred": { "counter": count } }),
        sign_count: count,
        backup_eligible: true,
        backup_state: false,
    };
    // A counter of 0 stays 0 (synced passkeys have none).
    assert!(
        s.record_webauthn_use(s.pool(), P, &new.id, &ada.id, &used(0), t0())
            .await
            .unwrap()
    );
    assert!(
        s.record_webauthn_use(s.pool(), P, &new.id, &ada.id, &used(5), t0())
            .await
            .unwrap()
    );
    // Equal or lower: refused (a cloned authenticator, or a race lost).
    assert!(
        !s.record_webauthn_use(s.pool(), P, &new.id, &ada.id, &used(5), t0())
            .await
            .unwrap()
    );
    assert!(
        !s.record_webauthn_use(s.pool(), P, &new.id, &ada.id, &used(4), t0())
            .await
            .unwrap()
    );
    assert!(
        !s.record_webauthn_use(s.pool(), P, &new.id, &ada.id, &used(0), t0())
            .await
            .unwrap()
    );
    // Only the owner's.
    assert!(
        !s.record_webauthn_use(s.pool(), P, &new.id, &bob.id, &used(9), t0())
            .await
            .unwrap()
    );
    let row = s.list_webauthn_credentials(P, &ada.id).await.unwrap();
    assert_eq!(row.len(), 1);
    assert_eq!(row[0].sign_count, 5);
    assert!(!row[0].backup_state);
    assert_eq!(row[0].last_used_at, Some(t0()));

    assert!(
        !s.rename_webauthn_credential(s.pool(), P, &new.id, &bob.id, "Mine")
            .await
            .unwrap()
    );
    assert!(
        s.rename_webauthn_credential(s.pool(), P, &new.id, &ada.id, "Phone")
            .await
            .unwrap()
    );
    assert!(
        !s.delete_webauthn_credential(s.pool(), P, &new.id, &bob.id)
            .await
            .unwrap()
    );
    assert!(
        !s.delete_webauthn_credential(s.pool(), S, &new.id, &ada.id)
            .await
            .unwrap()
    );
    assert_eq!(
        s.enrolled_second_factors(P, &ada.id)
            .await
            .unwrap()
            .passkeys,
        1
    );
    assert!(
        s.delete_webauthn_credential(s.pool(), P, &new.id, &ada.id)
            .await
            .unwrap()
    );
    assert_eq!(
        s.enrolled_second_factors(P, &ada.id)
            .await
            .unwrap()
            .passkeys,
        0
    );
}

fn ceremony(
    session_id: &weldid_core::ids::SessionId,
    purpose: CeremonyPurpose,
    state: &[u8],
) -> NewPasskeyCeremony {
    NewPasskeyCeremony {
        id: CeremonyId::generate(),
        session_id: session_id.clone(),
        user_id: None,
        purpose,
        state_sealed: state.to_vec(),
        expires_at: t0() + minutes(5),
    }
}

#[tokio::test]
async fn a_passkey_ceremony_is_single_use_and_bound_to_its_session() {
    let db = TestDb::new().await;
    let s = &db.store;
    let (mine, _) = session(s, P).await;
    let (other, _) = session(s, P).await;
    assert!(
        s.put_passkey_ceremony(
            s.pool(),
            P,
            &ceremony(&mine.id, CeremonyPurpose::SignIn, b"one"),
            t0()
        )
        .await
        .unwrap()
    );
    // A new one of the same purpose replaces it.
    assert!(
        s.put_passkey_ceremony(
            s.pool(),
            P,
            &ceremony(&mine.id, CeremonyPurpose::SignIn, b"two"),
            t0()
        )
        .await
        .unwrap()
    );
    // Another session, purpose or issuer gets nothing.
    assert!(
        s.take_passkey_ceremony(s.pool(), P, &other.id, CeremonyPurpose::SignIn, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.take_passkey_ceremony(s.pool(), P, &mine.id, CeremonyPurpose::Register, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.take_passkey_ceremony(s.pool(), S, &mine.id, CeremonyPurpose::SignIn, t0())
            .await
            .unwrap()
            .is_none()
    );
    let taken = s
        .take_passkey_ceremony(s.pool(), P, &mine.id, CeremonyPurpose::SignIn, t0())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(taken.state_sealed, b"two");
    // Once.
    assert!(
        s.take_passkey_ceremony(s.pool(), P, &mine.id, CeremonyPurpose::SignIn, t0())
            .await
            .unwrap()
            .is_none()
    );

    // An expired one is gone for good, even though it was found.
    s.put_passkey_ceremony(
        s.pool(),
        P,
        &ceremony(&mine.id, CeremonyPurpose::Authenticate, b"x"),
        t0(),
    )
    .await
    .unwrap();
    assert!(
        s.take_passkey_ceremony(
            s.pool(),
            P,
            &mine.id,
            CeremonyPurpose::Authenticate,
            t0() + minutes(5)
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        s.take_passkey_ceremony(s.pool(), P, &mine.id, CeremonyPurpose::Authenticate, t0())
            .await
            .unwrap()
            .is_none()
    );

    // A revoked session can't start one.
    s.revoke_session(s.pool(), P, &other.id, t0())
        .await
        .unwrap();
    assert!(
        !s.put_passkey_ceremony(
            s.pool(),
            P,
            &ceremony(&other.id, CeremonyPurpose::SignIn, b"y"),
            t0()
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn enrolled_kinds_and_deleting_the_user_removes_every_factor() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (session, _) = signed_in_session(s, P, &ada).await;
    let new = setup(&ada.id, &session.id);
    s.create_totp_setup(s.pool(), P, &new, t0()).await.unwrap();
    assert!(
        s.confirm_totp_setup(s.pool(), P, &new.id, &ada.id, &session.id, 1, t0())
            .await
            .unwrap()
    );
    s.insert_webauthn_credential(s.pool(), P, &credential(&ada.id, b"c"), t0())
        .await
        .unwrap();
    let set: Vec<NewRecoveryCode> = codes(10).into_iter().map(|(code, _)| code).collect();
    s.replace_recovery_codes(s.pool(), P, &ada.id, &set, t0())
        .await
        .unwrap();
    let enrolled = s.enrolled_second_factors(P, &ada.id).await.unwrap();
    assert_eq!(
        enrolled.kinds(),
        [
            FactorKind::Passkey,
            FactorKind::Totp,
            FactorKind::RecoveryCode
        ]
    );
    assert!(enrolled.has_primary());
    // The other issuer sees nothing of it.
    assert_eq!(
        s.enrolled_second_factors(S, &ada.id).await.unwrap(),
        EnrolledFactors::default()
    );

    assert!(
        s.soft_delete_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap()
    );
    assert_eq!(
        s.enrolled_second_factors(P, &ada.id).await.unwrap(),
        EnrolledFactors::default()
    );
    let left: i64 = sqlx::query_scalar(
        "select (select count(*) from totp_credentials) + (select count(*) from webauthn_credentials)
             + (select count(*) from recovery_codes)",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn purging_removes_only_expired_ceremonies_and_setups() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, P, "ada@example.com").await;
    let (sign_in, _) = session(s, P).await;
    let (setting_up, _) = signed_in_session(s, P, &ada).await;
    s.put_passkey_ceremony(
        s.pool(),
        P,
        &ceremony(&sign_in.id, CeremonyPurpose::SignIn, b"state"),
        t0(),
    )
    .await
    .unwrap();
    s.create_totp_setup(s.pool(), P, &setup(&ada.id, &setting_up.id), t0())
        .await
        .unwrap();
    // Neither has expired yet (5 and 10 minutes): nothing goes.
    assert_eq!(
        s.purge_second_factor_leftovers(P, t0() + minutes(4))
            .await
            .unwrap(),
        0
    );
    // The other issuer's purge never touches them.
    assert_eq!(
        s.purge_second_factor_leftovers(S, t0() + minutes(60))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        s.purge_second_factor_leftovers(P, t0() + minutes(11))
            .await
            .unwrap(),
        2
    );
    let left: i64 = sqlx::query_scalar(
        "select (select count(*) from passkey_ceremonies) + (select count(*) from totp_credentials)",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(left, 0);
}
