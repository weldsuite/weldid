//! The DNS proof of SSO domains: verified by the TXT record
//! `_weldsuite-sso.<domain>` with the domain's token, refused for public
//! mailbox domains and public suffixes, held by one connection at a time,
//! re-checked by the jobs loop and suspended when the record stays gone.

use http::{Method, StatusCode};
use serde_json::json;
use time::Duration;
use weldid_core::Issuer;
use weldid_server::sso::dns::TxtAnswer;

use crate::sso_support::{
    ACME, GLOBEX, add_domain, admin_call, connect, connections_path, create_connection, email_step,
    is_sso_page, patch_connection, publish, sso_app, verify_domain,
};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn a_domain_is_verified_by_its_txt_record() {
    let (idp, app) = sso_app().await;
    let connection = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    let domain = add_domain(&app, ACME, id, "Acme.COM.").await;
    let domain_id = domain["id"].as_str().unwrap();
    assert_eq!(domain["domain"], "acme.com");
    assert_eq!(domain["status"], "pending");
    assert_eq!(domain["recordName"], "_weldsuite-sso.acme.com");
    let value = domain["recordValue"].as_str().unwrap();
    assert!(value.starts_with("weldsuite-sso-verification="));
    assert_eq!(value.len(), "weldsuite-sso-verification=".len() + 32);

    // No record yet.
    let missing = verify_domain(&app, ACME, id, domain_id).await;
    assert_eq!(missing.status, StatusCode::OK);
    assert_eq!(missing.json()["data"]["status"], "pending");
    assert_eq!(missing.json()["data"]["lastCheck"], "missing");
    // Looked up fully qualified: no search domain gets a say.
    assert_eq!(app.dns().lookups(), ["_weldsuite-sso.acme.com."]);

    // A record with another token (another workspace's claim, or a typo).
    app.dns().set_txt(
        "_weldsuite-sso.acme.com.",
        &["weldsuite-sso-verification=00000000000000000000000000000000"],
    );
    let wrong = verify_domain(&app, ACME, id, domain_id).await;
    assert_eq!(wrong.json()["data"]["status"], "pending");
    assert_eq!(wrong.json()["data"]["lastCheck"], "mismatch");

    // A resolver that doesn't answer concludes nothing.
    app.dns().set("_weldsuite-sso.acme.com.", TxtAnswer::Failed);
    let failed = verify_domain(&app, ACME, id, domain_id).await;
    assert_eq!(failed.json()["data"]["status"], "pending");
    assert_eq!(failed.json()["data"]["lastCheck"], "lookup_failed");

    // The right record, among others.
    publish(&app, &domain);
    let found = verify_domain(&app, ACME, id, domain_id).await;
    assert_eq!(found.status, StatusCode::OK);
    let found = found.json()["data"].clone();
    assert_eq!(found["status"], "verified");
    assert_eq!(found["lastCheck"], "found");
    assert!(found["verifiedAt"].is_string());
    let audits: Vec<String> =
        sqlx::query_scalar("select kind from audit_events where kind = 'sso_domain_verified'")
            .fetch_all(app.store().pool())
            .await
            .unwrap();
    assert_eq!(audits.len(), 1);
}

#[tokio::test]
async fn one_domain_is_never_verified_for_two_connections() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    // Another workspace (or the same one, through another connection) adds
    // the domain and publishes its own record next to Acme's.
    let globex = create_connection(&app, &idp, GLOBEX, "globex", json!({})).await;
    let globex_id = globex["id"].as_str().unwrap();
    let claim = add_domain(&app, GLOBEX, globex_id, "acme.com").await;
    let acme_record = app
        .store()
        .list_sso_domains(
            P,
            &[weldid_core::ids::SsoConnectionId::parse(acme["id"].as_str().unwrap()).unwrap()],
        )
        .await
        .unwrap();
    app.dns().set_txt(
        "_weldsuite-sso.acme.com.",
        &[
            &weldid_core::sso::record_value(&acme_record[0].token),
            claim["recordValue"].as_str().unwrap(),
        ],
    );
    let refused = verify_domain(&app, GLOBEX, globex_id, claim["id"].as_str().unwrap()).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.json()["error"]["code"], "domain_in_use");
    // Still Acme's route.
    let route = app
        .store()
        .find_sso_route(P, "acme.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(route.id.as_str(), acme["id"].as_str().unwrap());
    // The same connection can't list it twice either.
    let twice = admin_call(
        &app,
        Method::POST,
        &format!("{}/{}/domains", connections_path(GLOBEX), globex_id),
        Some(&json!({ "domain": "acme.com" })),
    )
    .await;
    assert_eq!(twice.status, StatusCode::CONFLICT);
    assert_eq!(twice.json()["error"]["code"], "domain_exists");
}

#[tokio::test]
async fn public_mailbox_domains_and_public_suffixes_are_refused() {
    let (idp, app) = sso_app().await;
    let connection = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let path = format!(
        "{}/{}/domains",
        connections_path(ACME),
        connection["id"].as_str().unwrap()
    );
    for (domain, code) in [
        ("gmail.com", "public_mailbox_domain"),
        ("Outlook.com", "public_mailbox_domain"),
        ("hotmail.co.uk", "public_mailbox_domain"),
        ("co.uk", "public_suffix"),
        ("com", "invalid_domain"),
        ("127.0.0.1", "invalid_domain"),
        ("ada@acme.com", "invalid_domain"),
        ("https://acme.com", "invalid_domain"),
    ] {
        let response = admin_call(
            &app,
            Method::POST,
            &path,
            Some(&json!({ "domain": domain })),
        )
        .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{domain}");
        assert_eq!(response.json()["error"]["code"], code, "{domain}");
    }
}

#[tokio::test]
async fn a_removed_record_suspends_the_domain_after_the_grace_period() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let route = || async { app.store().find_sso_route(P, "acme.com").await.unwrap() };
    assert!(route().await.is_some());
    let status = || async {
        let row: (String, Option<time::OffsetDateTime>) =
            sqlx::query_as("select status, failing_since from sso_domains")
                .fetch_one(app.store().pool())
                .await
                .unwrap();
        row
    };

    // Rechecked hourly while the record is there.
    app.advance(Duration::minutes(61));
    weldid_server::sso::domains::recheck_due(&app.state).await;
    assert_eq!(status().await, ("verified".to_owned(), None));

    // The record goes: still verified (and routed) during the grace period.
    app.dns().remove("_weldsuite-sso.acme.com.");
    app.advance(Duration::minutes(61));
    weldid_server::sso::domains::recheck_due(&app.state).await;
    let (state, since) = status().await;
    assert_eq!(state, "verified");
    assert_eq!(since, Some(app.now()));
    // A lookup failure changes nothing.
    app.dns().set("_weldsuite-sso.acme.com.", TxtAnswer::Failed);
    app.advance(Duration::hours(24));
    weldid_server::sso::domains::recheck_due(&app.state).await;
    assert_eq!(status().await.0, "verified");
    assert!(route().await.is_some());
    // Gone for the whole grace period: suspended, routed nowhere.
    app.dns().remove("_weldsuite-sso.acme.com.");
    for _ in 0..50 {
        app.advance(Duration::minutes(61));
        weldid_server::sso::domains::recheck_due(&app.state).await;
    }
    assert_eq!(status().await.0, "suspended");
    assert!(route().await.is_none());
    let suspended: i64 =
        sqlx::query_scalar("select count(*) from audit_events where kind = 'sso_domain_suspended'")
            .fetch_one(app.store().pool())
            .await
            .unwrap();
    assert_eq!(suspended, 1);

    // The record comes back: verified again by the next check.
    let token: String = sqlx::query_scalar("select token from sso_domains")
        .fetch_one(app.store().pool())
        .await
        .unwrap();
    app.dns().set_txt(
        "_weldsuite-sso.acme.com.",
        &[&weldid_core::sso::record_value(&token)],
    );
    app.advance(Duration::minutes(61));
    weldid_server::sso::domains::recheck_due(&app.state).await;
    assert_eq!(status().await, ("verified".to_owned(), None));
    assert!(route().await.is_some());
}

#[tokio::test]
async fn a_pending_domain_verifies_by_itself_once_its_record_appears() {
    let (idp, app) = sso_app().await;
    let connection = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let domain = add_domain(&app, ACME, connection["id"].as_str().unwrap(), "acme.com").await;
    weldid_server::sso::domains::recheck_due(&app.state).await;
    publish(&app, &domain);
    app.advance(Duration::minutes(61));
    weldid_server::sso::domains::recheck_due(&app.state).await;
    let status: String = sqlx::query_scalar("select status from sso_domains")
        .fetch_one(app.store().pool())
        .await
        .unwrap();
    assert_eq!(status, "verified");
}

/// Pointing a connection at another IdP puts its domains back to pending
/// with new records: whoever holds the admin credential can't re-point a
/// verified domain at an IdP of their own and sign in as its people. The
/// values the connection has, sent again, change nothing.
#[tokio::test]
async fn another_idp_proves_its_domains_again() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();

    let same = patch_connection(
        &app,
        ACME,
        id,
        &json!({
            "issuer": acme["issuer"],
            "clientId": acme["clientId"],
            "displayName": "Acme",
        }),
    )
    .await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.text());
    let before = same.json()["data"]["domains"][0].clone();
    assert_eq!(before["status"], "verified");

    let moved = patch_connection(&app, ACME, id, &json!({ "clientId": "someone-else" })).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.text());
    let after = moved.json()["data"]["domains"][0].clone();
    assert_eq!(after["status"], "pending");
    assert_eq!(after["verifiedAt"], serde_json::Value::Null);
    assert_ne!(after["recordValue"], before["recordValue"]);

    // Nothing routes there now, and the old record proves nothing.
    let mut browser = app.client();
    let page = email_step(&mut browser, "ada@acme.com").await;
    assert!(!is_sso_page(&page));
    let domain_id = after["id"].as_str().unwrap();
    let checked = verify_domain(&app, ACME, id, domain_id).await;
    assert_ne!(
        checked.json()["data"]["status"],
        "verified",
        "{}",
        checked.text()
    );

    // The new record does.
    publish(&app, &after);
    let checked = verify_domain(&app, ACME, id, domain_id).await;
    assert_eq!(checked.status, StatusCode::OK, "{}", checked.text());
    assert_eq!(checked.json()["data"]["status"], "verified");
}
