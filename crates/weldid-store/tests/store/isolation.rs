//! A row of one issuer is invisible to, and untouchable by, the other.

use serde_json::json;
use weldid_core::ids::{CodeId, KeyId, RefreshTokenId};
use weldid_store::Issuer;
use weldid_store::audit::NewAuditEvent;
use weldid_store::authorization_codes::{ConsumeResult, NewAuthorizationCode};
use weldid_store::codes::{CodeCheck, NewCode};
use weldid_store::flows::FlowKind;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::refresh_tokens::{RotateResult, Rotation};
use weldid_store::signing_keys::NewSigningKey;
use weldid_store::testing::TestDb;
use weldid_store::users::UserStatus;

use crate::support::{
    auth_request, flow, hash, minutes, refresh_token, signed_in_session, t0, user,
};

const STAFF: Issuer = Issuer::Staff;
const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn staff_rows_are_invisible_to_platform() {
    let db = TestDb::new().await;
    let s = &db.store;
    let ada = user(s, STAFF, "ada@example.com").await;
    let (session, cookie) = signed_in_session(s, STAFF, &ada).await;
    let request = auth_request(s, STAFF, &session.id).await;
    let sign_in = flow(s, STAFF, &session.id, FlowKind::SignIn).await;
    let code = hash();
    let new_code = NewCode {
        id: CodeId::generate(),
        flow_id: sign_in.id.clone(),
        purpose: String::from("sign_in"),
        code_hash: code.clone(),
        max_attempts: 5,
        expires_at: t0() + minutes(10),
    };
    assert!(
        s.create_code(s.pool(), STAFF, &new_code, t0())
            .await
            .unwrap()
    );
    let authorization_code = hash();
    s.create_authorization_code(
        s.pool(),
        STAFF,
        &NewAuthorizationCode {
            code_hash: authorization_code.clone(),
            client_id: String::from("staff-console"),
            redirect_uri: String::from("https://admin.example.com/cb"),
            user_id: ada.id.clone(),
            session_id: session.id.clone(),
            scope: String::from("openid"),
            nonce: None,
            code_challenge: String::from("challenge"),
            auth_time: t0(),
            amr: vec![String::from("pwd")],
            acr: None,
            expires_at: t0() + minutes(1),
            tenant_ref: None,
        },
        t0(),
    )
    .await
    .unwrap();
    let token = refresh_token(s, STAFF, &ada, Some(&session.id)).await;
    s.insert_signing_key(
        s.pool(),
        STAFF,
        &NewSigningKey {
            kid: KeyId::generate(),
            alg: String::from("ES256"),
            public_jwk: json!({}),
            private_sealed: vec![0],
            activates_at: t0(),
            retires_at: t0() + minutes(60),
            expires_at: t0() + minutes(120),
        },
        t0(),
    )
    .await
    .unwrap();
    let audit = NewAuditEvent {
        at: t0(),
        kind: String::from("sign_in"),
        user_id: Some(ada.id.clone()),
        session_id: Some(session.id.clone()),
        client_id: None,
        ip: None,
        user_agent: None,
        data: json!({}),
    };
    s.append_audit_event(s.pool(), STAFF, &audit).await.unwrap();
    let outbox = NewOutboxEvent {
        at: t0(),
        kind: String::from("user.created"),
        user_id: Some(ada.id.clone()),
        data: json!({}),
    };
    s.append_outbox_event(s.pool(), STAFF, &outbox)
        .await
        .unwrap();

    // Reads.
    assert!(s.find_user_by_id(P, &ada.id).await.unwrap().is_none());
    assert!(
        s.find_user_by_email(P, "ada@example.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session_by_token_hash(P, &cookie, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_session(P, &session.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.list_signed_in_sessions_for_user(P, &ada.id, t0(), &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.find_auth_request(P, &request.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_flow(P, &sign_in.id, &session.id, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.find_active_refresh_token(P, &token.token_hash, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.list_published_signing_keys(P, t0())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(s.active_signing_key(P, t0()).await.unwrap().is_none());
    assert!(s.latest_signing_key(P).await.unwrap().is_none());
    assert!(
        s.list_audit_events_for_user(P, &ada.id, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.list_outbox_events_after(P, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Single-use checks and writes.
    assert_eq!(
        s.check_code(s.pool(), P, &sign_in.id, "sign_in", &code, t0())
            .await
            .unwrap(),
        CodeCheck::NotFound
    );
    assert!(matches!(
        s.consume_authorization_code(s.pool(), P, &authorization_code, t0())
            .await
            .unwrap(),
        ConsumeResult::NotFound
    ));
    let next = Rotation {
        id: RefreshTokenId::generate(),
        token_hash: hash(),
        idle_expires_at: t0() + minutes(60),
    };
    assert!(matches!(
        s.rotate_refresh_token(s.pool(), P, &token.token_hash, "staff-console", &next, t0())
            .await
            .unwrap(),
        RotateResult::NotFound
    ));
    assert!(
        !s.set_user_password(s.pool(), P, &ada.id, None, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.set_user_status(s.pool(), P, &ada.id, UserStatus::Disabled, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.soft_delete_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.touch_session(s.pool(), P, &session.id, t0(), t0() + minutes(5))
            .await
            .unwrap()
    );
    assert!(
        !s.revoke_session(s.pool(), P, &session.id, t0())
            .await
            .unwrap()
    );
    let revoked = s
        .revoke_user_sessions(s.pool(), P, &ada.id, None, t0())
        .await
        .unwrap();
    assert_eq!(revoked, Vec::new());
    assert!(
        !s.mark_auth_request_completed(s.pool(), P, &request.id, &session.id, t0())
            .await
            .unwrap()
    );
    assert!(
        !s.consume_flow(s.pool(), P, &sign_in.id, &session.id, t0())
            .await
            .unwrap()
    );
    assert_eq!(
        s.revoke_refresh_tokens_for_user(s.pool(), P, &ada.id, t0())
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        s.revoke_refresh_family(s.pool(), P, &token.family_id, t0())
            .await
            .unwrap(),
        0
    );
    let purged = s
        .purge_expired(P, t0() + minutes(60 * 24 * 365), &[])
        .await
        .unwrap();
    assert_eq!(purged, weldid_store::maintenance::PurgeReport::default());

    // All of it is still there for staff.
    assert!(s.find_user_by_id(STAFF, &ada.id).await.unwrap().is_some());
    assert!(
        s.find_active_session_by_token_hash(STAFF, &cookie, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_active_refresh_token(STAFF, &token.token_hash, t0())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        s.check_code(s.pool(), STAFF, &sign_in.id, "sign_in", &code, t0())
            .await
            .unwrap(),
        CodeCheck::Ok
    );
    assert!(matches!(
        s.consume_authorization_code(s.pool(), STAFF, &authorization_code, t0())
            .await
            .unwrap(),
        ConsumeResult::Consumed(_)
    ));
}
