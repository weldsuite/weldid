//! Enterprise SSO connections and domains: platform only, scoped by
//! workspace, a domain verified for one connection at a time, routing by
//! verified domain of an enabled connection.

use time::Duration;
use weldid_core::ids::SsoConnectionId;
use weldid_store::StoreError;
use weldid_store::federation::NewLinkedIdentity;
use weldid_store::sso::{
    DOMAIN_OF_CONNECTION_CONSTRAINT, DOMAIN_VERIFIED_CONSTRAINT, DomainCheck, DomainState,
    DomainStatus, NewSamlConnection, NewSsoConnection, SsoConnectionChange, SsoDomain,
};
use weldid_store::testing::TestDb;
use weldid_store::{Issuer, Store};

use crate::support::{t0, user};

const P: Issuer = Issuer::Platform;

fn new_connection(tenant: &str) -> NewSsoConnection {
    NewSsoConnection {
        id: SsoConnectionId::generate(),
        tenant_ref: tenant.to_owned(),
        display_name: "Acme SSO".to_owned(),
        oidc_issuer: "https://idp.acme.example".to_owned(),
        client_id: "weldid".to_owned(),
        client_secret_sealed: Some(vec![1, 2, 3]),
        scopes: "groups".to_owned(),
        trust_emails: false,
        enabled: true,
        enforce_sso: false,
    }
}

fn verified(at: time::OffsetDateTime) -> DomainState {
    DomainState {
        status: DomainStatus::Verified,
        last_check: DomainCheck::Found,
        checked_at: at,
        verified_at: Some(at),
        failing_since: None,
        next_check_at: at + Duration::hours(1),
    }
}

async fn verify(s: &Store, domain: &SsoDomain) -> Result<Option<SsoDomain>, StoreError> {
    s.set_sso_domain_state(s.pool(), P, &domain.id, domain.status, &verified(t0()))
        .await
}

#[tokio::test]
async fn sso_connections_are_scoped_by_workspace_and_platform_only() {
    let db = TestDb::new().await;
    let s = &db.store;
    let new = new_connection("ws_acme");
    let created = s
        .create_sso_connection(s.pool(), P, &new, t0())
        .await
        .unwrap();
    assert_eq!(created.protocol, "oidc");
    assert_eq!(created.scope_list(), ["groups"]);
    // Only the owning workspace finds, changes or deletes it.
    assert!(
        s.find_sso_connection(P, "ws_acme", &new.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.find_sso_connection(P, "ws_globex", &new.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.list_sso_connections(P, "ws_globex")
            .await
            .unwrap()
            .is_empty()
    );
    let change = SsoConnectionChange {
        enabled: Some(false),
        ..SsoConnectionChange::default()
    };
    assert!(
        s.update_sso_connection(s.pool(), P, "ws_globex", &new.id, &change, t0())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !s.delete_sso_connection(s.pool(), P, "ws_globex", &new.id)
            .await
            .unwrap()
    );
    // The secret is replaced, cleared or left.
    let cleared = s
        .update_sso_connection(
            s.pool(),
            P,
            "ws_acme",
            &new.id,
            &SsoConnectionChange {
                client_secret_sealed: Some(None),
                ..SsoConnectionChange::default()
            },
            t0(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(cleared.client_secret_sealed.is_none() && cleared.enabled);
    let left = s
        .update_sso_connection(s.pool(), P, "ws_acme", &new.id, &change, t0())
        .await
        .unwrap()
        .unwrap();
    assert!(left.client_secret_sealed.is_none() && !left.enabled);
    // The staff issuer has no SSO: the table refuses it.
    assert!(
        s.create_sso_connection(s.pool(), Issuer::Staff, &new_connection("ws_acme"), t0())
            .await
            .is_err()
    );
    assert!(
        s.find_sso_connection_by_id(Issuer::Staff, &new.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.delete_sso_connection(s.pool(), P, "ws_acme", &new.id)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_domain_is_verified_for_one_connection_at_a_time() {
    let db = TestDb::new().await;
    let s = &db.store;
    let acme = s
        .create_sso_connection(s.pool(), P, &new_connection("ws_acme"), t0())
        .await
        .unwrap();
    let globex = s
        .create_sso_connection(s.pool(), P, &new_connection("ws_globex"), t0())
        .await
        .unwrap();
    let a = s
        .create_sso_domain(s.pool(), P, &acme.id, "acme.com", "token-a", t0())
        .await
        .unwrap();
    // A connection lists a domain once.
    match s
        .create_sso_domain(s.pool(), P, &acme.id, "acme.com", "token-x", t0())
        .await
    {
        Err(StoreError::Conflict { constraint }) => {
            assert_eq!(constraint, DOMAIN_OF_CONNECTION_CONSTRAINT);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    // Another workspace may add it pending, but not verify it meanwhile.
    let g = s
        .create_sso_domain(s.pool(), P, &globex.id, "acme.com", "token-g", t0())
        .await
        .unwrap();
    assert!(verify(s, &a).await.unwrap().is_some());
    match verify(s, &g).await {
        Err(StoreError::Conflict { constraint }) => {
            assert_eq!(constraint, DOMAIN_VERIFIED_CONSTRAINT);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    assert_eq!(
        s.verified_sso_domain_holder(P, "acme.com").await.unwrap(),
        Some(acme.id.clone())
    );
    // A write against a stale status changes nothing.
    assert!(verify(s, &a).await.unwrap().is_none());
    // Suspended, the domain is free for the other connection.
    let suspended = DomainState {
        status: DomainStatus::Suspended,
        last_check: DomainCheck::Missing,
        ..verified(t0())
    };
    s.set_sso_domain_state(s.pool(), P, &a.id, DomainStatus::Verified, &suspended)
        .await
        .unwrap()
        .unwrap();
    assert!(verify(s, &g).await.unwrap().is_some());
    assert_eq!(
        s.verified_sso_domain_holder(P, "acme.com").await.unwrap(),
        Some(globex.id.clone())
    );
}

#[tokio::test]
async fn sso_routes_only_verified_domains_of_enabled_connections() {
    let db = TestDb::new().await;
    let s = &db.store;
    let acme = s
        .create_sso_connection(s.pool(), P, &new_connection("ws_acme"), t0())
        .await
        .unwrap();
    let domain = s
        .create_sso_domain(s.pool(), P, &acme.id, "acme.com", "token-a", t0())
        .await
        .unwrap();
    // Pending: nowhere.
    assert!(s.find_sso_route(P, "acme.com").await.unwrap().is_none());
    assert!(
        !s.is_verified_sso_domain_of(P, &acme.id, "acme.com")
            .await
            .unwrap()
    );
    verify(s, &domain).await.unwrap().unwrap();
    let route = s.find_sso_route(P, "acme.com").await.unwrap().unwrap();
    assert_eq!(route.id, acme.id);
    assert!(s.find_sso_route(P, "other.com").await.unwrap().is_none());
    assert!(
        s.find_sso_route(Issuer::Staff, "acme.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.is_verified_sso_domain_of(P, &acme.id, "acme.com")
            .await
            .unwrap()
    );
    // Disabled: nowhere, though the domain stays verified.
    s.update_sso_connection(
        s.pool(),
        P,
        "ws_acme",
        &acme.id,
        &SsoConnectionChange {
            enabled: Some(false),
            ..SsoConnectionChange::default()
        },
        t0(),
    )
    .await
    .unwrap();
    assert!(s.find_sso_route(P, "acme.com").await.unwrap().is_none());
    // Due checks come most overdue first.
    let due = s
        .list_due_sso_domains(P, t0() + Duration::hours(2), 10)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert!(
        s.list_due_sso_domains(P, t0(), 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn deleting_a_connection_takes_its_domains_and_identities() {
    let db = TestDb::new().await;
    let s = &db.store;
    let acme = s
        .create_sso_connection(s.pool(), P, &new_connection("ws_acme"), t0())
        .await
        .unwrap();
    s.create_sso_domain(s.pool(), P, &acme.id, "acme.com", "token-a", t0())
        .await
        .unwrap();
    let ada = user(s, P, "ada@acme.com").await;
    s.create_linked_identity(
        s.pool(),
        P,
        &NewLinkedIdentity {
            id: weldid_core::ids::generate("fid"),
            user_id: ada.id.clone(),
            provider_id: acme.id.as_str().to_owned(),
            provider_issuer: "https://idp.acme.example".to_owned(),
            subject: "ada".to_owned(),
            email: Some("ada@acme.com".to_owned()),
        },
        t0(),
    )
    .await
    .unwrap();
    let mut tx = s.begin().await.unwrap();
    assert_eq!(
        s.delete_linked_identities_of_provider(&mut *tx, P, acme.id.as_str())
            .await
            .unwrap(),
        1
    );
    assert!(
        s.delete_sso_connection(&mut *tx, P, "ws_acme", &acme.id)
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert!(s.list_sso_domains(P, &[acme.id]).await.unwrap().is_empty());
    assert!(
        s.list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
}

fn new_saml_connection(tenant: &str) -> NewSamlConnection {
    NewSamlConnection {
        id: SsoConnectionId::generate(),
        tenant_ref: tenant.to_owned(),
        display_name: "Acme SAML".to_owned(),
        idp_entity_id: "https://sts.windows.net/acme/".to_owned(),
        sso_url: "https://login.microsoftonline.com/acme/saml2".to_owned(),
        certificates: vec![vec![0x30, 1, 2], vec![0x30, 3, 4]],
        metadata_url: Some("https://login.microsoftonline.com/acme/metadata.xml".to_owned()),
        trust_emails: true,
        enabled: true,
        enforce_sso: false,
    }
}

#[tokio::test]
async fn a_saml_connection_round_trips_and_never_mixes_with_oidc_fields() {
    let db = TestDb::new().await;
    let s = &db.store;
    let created = s
        .create_saml_connection(s.pool(), P, &new_saml_connection("ws_acme"), t0())
        .await
        .unwrap();
    assert!(created.is_saml());
    assert_eq!(created.saml_certificates().len(), 2);
    assert_eq!(created.oidc_issuer, None);
    assert_eq!(created.client_id, None);
    // Found by its workspace, and routed like any connection.
    assert!(
        s.find_sso_connection(P, "ws_acme", &created.id)
            .await
            .unwrap()
            .is_some()
    );
    // New metadata, from an upload now: certificates replaced, URL cleared.
    let updated = s
        .update_sso_connection(
            s.pool(),
            P,
            "ws_acme",
            &created.id,
            &SsoConnectionChange {
                saml_certificates: Some(vec![vec![0x30, 9]]),
                saml_metadata_url: Some(None),
                ..SsoConnectionChange::default()
            },
            t0(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.saml_certificates(), &[vec![0x30, 9]]);
    assert_eq!(updated.saml_metadata_url, None);
    assert_eq!(updated.saml_idp_entity_id, created.saml_idp_entity_id);
    // The table refuses a SAML connection with OpenID Connect fields, one
    // without certificates, and an OpenID Connect one with SAML fields.
    for change in [
        SsoConnectionChange {
            client_id: Some("x".to_owned()),
            ..SsoConnectionChange::default()
        },
        SsoConnectionChange {
            saml_certificates: Some(vec![]),
            ..SsoConnectionChange::default()
        },
    ] {
        assert!(
            s.update_sso_connection(s.pool(), P, "ws_acme", &created.id, &change, t0())
                .await
                .is_err()
        );
    }
    let oidc = s
        .create_sso_connection(s.pool(), P, &new_connection("ws_acme"), t0())
        .await
        .unwrap();
    assert!(!oidc.is_saml());
    let mix = SsoConnectionChange {
        saml_sso_url: Some("https://idp.example/saml".to_owned()),
        ..SsoConnectionChange::default()
    };
    assert!(
        s.update_sso_connection(s.pool(), P, "ws_acme", &oidc.id, &mix, t0())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rule_07_a_saml_assertion_is_used_once_per_connection_until_it_expires() {
    let db = TestDb::new().await;
    let s = &db.store;
    let acme = s
        .create_saml_connection(s.pool(), P, &new_saml_connection("ws_acme"), t0())
        .await
        .unwrap();
    let globex = s
        .create_saml_connection(s.pool(), P, &new_saml_connection("ws_globex"), t0())
        .await
        .unwrap();
    let until = t0() + Duration::minutes(6);
    // Two uses at once: exactly one wins.
    let (first, second) = tokio::join!(
        s.use_saml_assertion(s.pool(), P, &acme.id, "_a1", t0(), until),
        s.use_saml_assertion(s.pool(), P, &acme.id, "_a1", t0(), until),
    );
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .iter()
            .filter(|won| **won)
            .count(),
        1
    );
    assert!(
        !s.use_saml_assertion(s.pool(), P, &acme.id, "_a1", t0(), until)
            .await
            .unwrap()
    );
    // Another connection's cache is its own (the assertion would fail its
    // audience there anyway).
    assert!(
        s.use_saml_assertion(s.pool(), P, &globex.id, "_a1", t0(), until)
            .await
            .unwrap()
    );
    // Kept until it expires, then purged.
    assert_eq!(
        s.purge_saml_assertion_uses(P, until - Duration::seconds(1))
            .await
            .unwrap(),
        0
    );
    assert_eq!(s.purge_saml_assertion_uses(P, until).await.unwrap(), 2);
    // Deleting a connection deletes its entries.
    s.use_saml_assertion(s.pool(), P, &acme.id, "_a2", t0(), until)
        .await
        .unwrap();
    assert!(
        s.delete_sso_connection(s.pool(), P, "ws_acme", &acme.id)
            .await
            .unwrap()
    );
    assert_eq!(s.purge_saml_assertion_uses(P, until).await.unwrap(), 0);
}
