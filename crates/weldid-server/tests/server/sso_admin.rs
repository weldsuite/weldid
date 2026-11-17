//! The SSO admin API (`/admin/v1/tenants/{tenantRef}/sso/…`): scope
//! `weldid:sso`, workspace isolation (rule 13), the write-only client
//! secret, input checks and the audit trail.

use http::{Method, StatusCode};
use serde_json::json;
use weldid_server::testing::TestApp;

use crate::signin_support::{admin, admin_token};
use crate::sso_support::{
    ACME, GLOBEX, SSO_SECRET, add_domain, admin_call, connections_path, create_connection,
    patch_connection, sso_app, verify_domain,
};

#[tokio::test]
async fn sso_connections_are_scoped_to_their_workspace() {
    let (idp, app) = sso_app().await;
    let acme = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    let domain = add_domain(&app, ACME, id, "acme.com").await;
    let domain_id = domain["id"].as_str().unwrap();
    assert_eq!(acme["tenantRef"], ACME);

    // The owner sees it.
    let own = admin_call(
        &app,
        Method::GET,
        &format!("{}/{id}", connections_path(ACME)),
        None,
    )
    .await;
    assert_eq!(own.status, StatusCode::OK);
    assert_eq!(own.json()["data"]["domains"][0]["domain"], "acme.com");
    let listed = admin_call(&app, Method::GET, &connections_path(ACME), None).await;
    assert_eq!(listed.json()["data"].as_array().unwrap().len(), 1);

    // Another workspace naming the same id gets 404 on every route, and
    // nothing changes.
    let other = connections_path(GLOBEX);
    let attempts = [
        (Method::GET, format!("{other}/{id}"), None),
        (
            Method::PATCH,
            format!("{other}/{id}"),
            Some(json!({ "enabled": false, "enforceSso": true })),
        ),
        (Method::DELETE, format!("{other}/{id}"), None),
        (
            Method::POST,
            format!("{other}/{id}/domains"),
            Some(json!({ "domain": "globex.com" })),
        ),
        (
            Method::DELETE,
            format!("{other}/{id}/domains/{domain_id}"),
            None,
        ),
        (
            Method::POST,
            format!("{other}/{id}/domains/{domain_id}/verify"),
            None,
        ),
    ];
    for (method, path, body) in attempts {
        let response = admin_call(&app, method.clone(), &path, body.as_ref()).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(response.json()["error"]["code"], "not_found");
    }
    let theirs = admin_call(&app, Method::GET, &other, None).await;
    assert_eq!(theirs.status, StatusCode::OK);
    assert_eq!(theirs.json()["data"], serde_json::json!([]));
    let still = admin_call(
        &app,
        Method::GET,
        &format!("{}/{id}", connections_path(ACME)),
        None,
    )
    .await
    .json();
    assert_eq!(still["data"]["enabled"], true);
    assert_eq!(still["data"]["enforceSso"], false);
    assert_eq!(still["data"]["domains"].as_array().unwrap().len(), 1);
    // A workspace reference that isn't one names nothing.
    let bad = admin_call(&app, Method::GET, &connections_path("ws%20x"), None).await;
    assert_eq!(bad.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_client_secret_is_never_returned() {
    let (idp, app) = sso_app().await;
    let created = create_connection(
        &app,
        &idp,
        ACME,
        "acme",
        json!({ "scopes": ["groups", "openid"] }),
    )
    .await;
    let id = created["id"].as_str().unwrap();
    assert_eq!(created["hasClientSecret"], true);
    assert_eq!(created["scopes"], json!(["groups"]));
    assert_eq!(
        created["redirectUri"],
        format!("{}/sso/{id}/callback", TestApp::PUBLIC_URL)
    );
    assert!(created.get("clientSecret").is_none());
    let mut seen = vec![created.to_string()];
    seen.push(
        admin_call(
            &app,
            Method::GET,
            &format!("{}/{id}", connections_path(ACME)),
            None,
        )
        .await
        .text(),
    );
    seen.push(
        admin_call(&app, Method::GET, &connections_path(ACME), None)
            .await
            .text(),
    );
    let replaced = patch_connection(
        &app,
        ACME,
        id,
        &json!({ "clientSecret": "another-secret-value" }),
    )
    .await;
    assert_eq!(replaced.status, StatusCode::OK);
    seen.push(replaced.text());
    for text in &seen {
        assert!(!text.contains(SSO_SECRET), "{text}");
        assert!(!text.contains("another-secret-value"), "{text}");
    }
    // Stored sealed, never in plain text; the audit trail names the field only.
    let stored: Vec<u8> = sqlx::query_scalar("select client_secret_sealed from sso_connections")
        .fetch_one(app.store().pool())
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains("another-secret-value"));
    let audits: Vec<serde_json::Value> =
        sqlx::query_scalar("select data from audit_events where kind like 'sso_%'")
            .fetch_all(app.store().pool())
            .await
            .unwrap();
    for audit in &audits {
        let text = audit.to_string();
        assert!(!text.contains(SSO_SECRET) && !text.contains("another-secret-value"));
    }
    assert!(
        audits
            .iter()
            .any(|audit| audit["changed"] == json!(["clientSecret"]))
    );
    // Removed: a public client from now on.
    let removed = patch_connection(&app, ACME, id, &json!({ "clientSecret": null })).await;
    assert_eq!(removed.json()["data"]["hasClientSecret"], false);
}

#[tokio::test]
async fn sso_admin_routes_need_the_sso_scope() {
    let (idp, app) = sso_app().await;
    let created = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let id = created["id"].as_str().unwrap();
    let token = admin_token(
        &app,
        "weldid:users.read weldid:users.write weldid:sessions weldid:events.read",
    )
    .await;
    let mut client = app.client();
    let create = json!({
        "displayName": "Acme",
        "issuer": idp.issuer("sso-acme"),
        "clientId": "weldid",
    });
    for (method, path, body) in [
        (Method::GET, connections_path(ACME), None),
        (Method::POST, connections_path(ACME), Some(create)),
        (
            Method::GET,
            format!("{}/{id}", connections_path(ACME)),
            None,
        ),
        (
            Method::PATCH,
            format!("{}/{id}", connections_path(ACME)),
            Some(json!({ "enabled": true })),
        ),
        (
            Method::DELETE,
            format!("{}/{id}", connections_path(ACME)),
            None,
        ),
        (
            Method::POST,
            format!("{}/{id}/domains", connections_path(ACME)),
            Some(json!({ "domain": "acme.com" })),
        ),
    ] {
        let response = admin(
            &mut client,
            method.clone(),
            &path,
            Some(&token),
            body.as_ref(),
        )
        .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(response.json()["error"]["code"], "insufficient_scope");
    }
    // A user's token is refused whatever its scopes.
    let user = app
        .create_user(
            weldid_core::Issuer::Platform,
            "ada@acme.com",
            TestApp::PASSWORD,
        )
        .await;
    let user_token = app
        .mint_access_token(
            weldid_core::Issuer::Platform,
            TestApp::JWT_CLIENT,
            user.id.as_str(),
            "weldid:sso",
        )
        .await;
    let refused = admin(
        &mut client,
        Method::GET,
        &connections_path(ACME),
        Some(&user_token),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn connection_input_is_checked() {
    let (idp, app) = sso_app().await;
    let good = json!({
        "displayName": "Acme SSO",
        "issuer": idp.issuer("sso-acme"),
        "clientId": "weldid",
    });
    let with = |field: &str, value: serde_json::Value| {
        let mut body = good.clone();
        body[field] = value;
        body
    };
    for body in [
        with("displayName", json!("")),
        with("displayName", json!("Acme\u{202e}OSS")),
        with("issuer", json!("http://idp.example.com")),
        with("issuer", json!("https://idp.example.com/?tenant=1")),
        with("issuer", json!("not a url")),
        with("clientId", json!("")),
        with("clientSecret", json!("")),
        with("scopes", json!(["bad scope"])),
        with("protocol", json!("saml")),
        with("protocol", json!("ldap")),
        with("unknownField", json!(true)),
    ] {
        let response = admin_call(&app, Method::POST, &connections_path(ACME), Some(&body)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
    }
    // Disabled unless asked, no domains yet, and nothing enforced.
    let created = admin_call(&app, Method::POST, &connections_path(ACME), Some(&good)).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let created = created.json()["data"].clone();
    assert_eq!(created["enabled"], false);
    assert_eq!(created["enforceSso"], false);
    assert_eq!(created["trustEmails"], false);
    assert_eq!(created["protocol"], "oidc");
    assert_eq!(created["hasClientSecret"], false);
    assert_eq!(created["domains"], json!([]));
}

#[tokio::test]
async fn sso_connection_changes_are_audited() {
    let (idp, app) = sso_app().await;
    let created = create_connection(&app, &idp, ACME, "acme", json!({})).await;
    let id = created["id"].as_str().unwrap();
    let domain = add_domain(&app, ACME, id, "acme.com").await;
    patch_connection(
        &app,
        ACME,
        id,
        &json!({ "enforceSso": true, "displayName": "Acme" }),
    )
    .await;
    verify_domain(&app, ACME, id, domain["id"].as_str().unwrap()).await;
    let removed = admin_call(
        &app,
        Method::DELETE,
        &format!(
            "{}/{id}/domains/{}",
            connections_path(ACME),
            domain["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let deleted = admin_call(
        &app,
        Method::DELETE,
        &format!("{}/{id}", connections_path(ACME)),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = admin_call(
        &app,
        Method::GET,
        &format!("{}/{id}", connections_path(ACME)),
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);

    let rows: Vec<(String, Option<String>, serde_json::Value)> = sqlx::query_as(
        "select kind, client_id, data from audit_events where kind like 'sso_%' order by id",
    )
    .fetch_all(app.store().pool())
    .await
    .unwrap();
    let kinds: Vec<&str> = rows.iter().map(|(kind, _, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "sso_connection_created",
            "sso_domain_added",
            "sso_connection_updated",
            "sso_domain_removed",
            "sso_connection_deleted",
        ]
    );
    for (kind, client, data) in &rows {
        assert_eq!(client.as_deref(), Some(TestApp::JWT_CLIENT), "{kind}");
        assert_eq!(data["tenantRef"], ACME, "{kind}");
        assert_eq!(data["connectionId"], id, "{kind}");
    }
    assert_eq!(rows[2].2["changed"], json!(["displayName", "enforceSso"]));
}
