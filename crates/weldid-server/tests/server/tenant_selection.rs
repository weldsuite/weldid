//! The tenant selection step: an authorization request for a resource
//! waits, after its consent check, for the relying party to record which
//! tenant the grant is for (`registration.platform.tenant_selection_url`,
//! the admin API's `/admin/v1/tenant-selections/{challenge}`, the
//! continuation `P/tenant?ar=`); the access tokens of the grant carry it as
//! `tenant`. Rules 2, 8, 12 and 14.

use axum::body::Body;
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use weldid_core::ids::AuthRequestId;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::consent_support::{
    MCP_RESOURCE, P, PARTNER, PARTNER_NAME, PARTNER_REDIRECT, consent_page, decide, toml_with,
};
use crate::oidc_support::{AuthorizeRequest, authorize, code_for, payload, token_request};
use crate::signin_support::{ALL_SCOPES, admin, admin_token};

/// The relying party's selection page (with a query of its own, which the
/// challenge is added to).
const SELECT_URL: &str = "https://app.example.com/mcp/select?via=weldid";
const TENANT: &str = "ws_01JD7Q4V9Z8K3M2N6P5R4S3T2W";

fn toml() -> String {
    toml_with(&format!(
        "dynamic = true\nmetadata_documents = true\nresources = [\"{MCP_RESOURCE}\"]\ntenant_selection_url = \"{SELECT_URL}\""
    ))
}

async fn app() -> TestApp {
    TestApp::with_toml(&toml()).await
}

/// The challenge of a redirect to the selection page (asserting it is one).
fn selection_challenge(response: &TestResponse) -> String {
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with(&format!("{SELECT_URL}&challenge=wtc_")),
        "{location}"
    );
    assert!(response.location_param("code").is_none());
    response.location_param("challenge").unwrap()
}

fn selection_path(challenge: &str) -> String {
    format!("/admin/v1/tenant-selections/{challenge}")
}

async fn read_selection(app: &TestApp, challenge: &str) -> TestResponse {
    let token = admin_token(app, "weldid:tenants").await;
    admin(
        &mut app.client(),
        Method::GET,
        &selection_path(challenge),
        Some(&token),
        None,
    )
    .await
}

async fn record(app: &TestApp, challenge: &str, body: &Value) -> TestResponse {
    let token = admin_token(app, "weldid:tenants").await;
    admin(
        &mut app.client(),
        Method::POST,
        &selection_path(challenge),
        Some(&token),
        Some(body),
    )
    .await
}

/// Records `body` and returns the continuation's path (asserting it is
/// `P/tenant?ar=` on `public_url`).
async fn record_ok(app: &TestApp, challenge: &str, body: &Value) -> String {
    let response = record(app, challenge, body).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let redirect_to = response.json()["redirectTo"].as_str().unwrap().to_owned();
    let path = redirect_to
        .strip_prefix(TestApp::PUBLIC_URL)
        .unwrap_or_else(|| panic!("{redirect_to}"))
        .to_owned();
    assert!(path.starts_with("/tenant?ar=ar_"), "{path}");
    path
}

fn assert_not_found(response: &TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::NOT_FOUND,
        "{}",
        response.text()
    );
    assert_eq!(response.json()["error"]["code"], "not_found");
}

/// An authorization request of the first-party public client for the MCP
/// server.
fn mcp_request(challenge: &str) -> AuthorizeRequest<'static> {
    AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email offline_access")
        .challenge(challenge)
        .with("resource", MCP_RESOURCE)
}

async fn redeem(
    browser: &mut TestClient,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Value {
    let response = token_request(
        browser,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", code),
            ("code_verifier", verifier),
            ("resource", MCP_RESOURCE),
        ],
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

async fn refresh(browser: &mut TestClient, client_id: &str, refresh_token: &str) -> Value {
    let response = token_request(
        browser,
        P,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", refresh_token),
            ("resource", MCP_RESOURCE),
        ],
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

async fn userinfo(browser: &mut TestClient, token: &str) -> Value {
    let response = browser
        .request(
            Request::get("/oauth/userinfo")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

async fn audit_kinds(app: &TestApp, user: &weldid_store::users::User) -> Vec<(String, Value)> {
    app.store()
        .list_audit_events_for_user(P, &user.id, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|event| (event.kind, event.data))
        .collect()
}

#[tokio::test]
async fn the_code_waits_for_the_tenant_and_every_access_token_carries_it() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;

    // A client that isn't first-party: consent first, then the tenant.
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid email offline_access")
        .challenge(&challenge)
        .with("resource", MCP_RESOURCE);
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    // Allowing ends at the selection page, which form-action must allow.
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("form-action 'self' https://reports.acme.example https://app.example.com;"),
        "{csp}"
    );
    let ar = AuthRequestId::parse(&page.form_field("ar").unwrap()).unwrap();
    let stored = app
        .store()
        .find_auth_request(P, &ar, app.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.resource.as_deref(), Some(MCP_RESOURCE));
    let response = decide(&mut browser, &page, "allow").await;
    let challenge = selection_challenge(&response);
    assert_eq!(challenge.len(), 4 + 43);

    // The relying party reads who is choosing, for what.
    let read = read_selection(&app, &challenge).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert_eq!(read.header("cache-control"), Some("no-store"));
    let body = read.json();
    assert_eq!(body["userId"], ada.id.as_str());
    assert_eq!(body["clientId"], PARTNER);
    assert_eq!(body["clientName"], PARTNER_NAME);
    assert_eq!(body["redirectHost"], "reports.acme.example");
    assert_eq!(body["resource"], MCP_RESOURCE);
    let expires_at = OffsetDateTime::parse(body["expiresAt"].as_str().unwrap(), &Rfc3339).unwrap();
    assert_eq!(expires_at, app.now() + Duration::minutes(10));
    assert!(body.get("data").is_none(), "the object itself, no envelope");

    // It records the tenant, once.
    let path = record_ok(
        &app,
        &challenge,
        &json!({ "decision": "allow", "tenantRef": TENANT }),
    )
    .await;
    assert_eq!(path, format!("/tenant?ar={}", ar.as_str()));
    assert_not_found(&read_selection(&app, &challenge).await);
    assert_not_found(&record(&app, &challenge, &json!({ "decision": "deny" })).await);

    // Back at WeldID: the code, without asking for consent again.
    let response = browser.get(&path).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with(&format!("{PARTNER_REDIRECT}?code=")),
        "{location}"
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert_eq!(
        response.location_param("iss").as_deref(),
        Some(TestApp::PUBLIC_URL)
    );
    let code = response.location_param("code").unwrap();
    // The request is done: the continuation now shows the expired page.
    let again = browser.get(&path).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.location().is_none());

    // The access token says which tenant; the ID token and userinfo don't.
    let tokens = redeem(&mut browser, PARTNER, PARTNER_REDIRECT, &code, &verifier).await;
    let access = payload(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["tenant"], TENANT);
    assert_eq!(access["aud"], "weldsuite-api");
    assert!(
        payload(tokens["id_token"].as_str().unwrap())
            .get("tenant")
            .is_none()
    );
    let info = userinfo(&mut browser, tokens["access_token"].as_str().unwrap()).await;
    assert!(info.get("tenant").is_none(), "{info}");

    // Every refresh of the family keeps it.
    let mut refresh_token = tokens["refresh_token"].as_str().unwrap().to_owned();
    for _ in 0..2 {
        let refreshed = refresh(&mut browser, PARTNER, &refresh_token).await;
        assert_eq!(
            payload(refreshed["access_token"].as_str().unwrap())["tenant"],
            TENANT
        );
        assert!(
            payload(refreshed["id_token"].as_str().unwrap())
                .get("tenant")
                .is_none()
        );
        refresh_token = refreshed["refresh_token"].as_str().unwrap().to_owned();
    }

    // Audited: the choice, and the code it went into.
    let audit = audit_kinds(&app, &ada).await;
    let selected = audit
        .iter()
        .find(|(kind, _)| kind == "tenant_selected")
        .unwrap();
    assert_eq!(selected.1["tenant_ref"], TENANT);
    assert_eq!(selected.1["auth_request"], ar.as_str());
    let issued = audit
        .iter()
        .find(|(kind, _)| kind == "code_issued")
        .unwrap();
    assert_eq!(issued.1["tenant_ref"], TENANT);
}

#[tokio::test]
async fn without_a_resource_or_the_setting_the_code_comes_as_before() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    // No resource: no step.
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid offline_access")
        .challenge(&challenge);
    let code = code_for(&mut browser, &request, TestApp::PUBLIC_URL).await;
    let response = token_request(
        &mut browser,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::PUBLIC_CLIENT),
            ("redirect_uri", TestApp::PUBLIC_REDIRECT),
            ("code", &code),
            ("code_verifier", &verifier),
        ],
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert!(
        payload(response.json()["access_token"].as_str().unwrap())
            .get("tenant")
            .is_none()
    );

    // The setting off: a resource changes nothing.
    let off = TestApp::with_toml(&crate::consent_support::toml()).await;
    let ada = off
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = off.client();
    off.sign_in_as(&mut browser, P, &ada).await;
    let (verifier, challenge) = pkce_pair();
    let code = code_for(&mut browser, &mcp_request(&challenge), TestApp::PUBLIC_URL).await;
    let tokens = redeem(
        &mut browser,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    let access = payload(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["aud"], "weldsuite-api");
    assert!(access.get("tenant").is_none());
    let refreshed = refresh(
        &mut browser,
        TestApp::PUBLIC_CLIENT,
        tokens["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert!(
        payload(refreshed["access_token"].as_str().unwrap())
            .get("tenant")
            .is_none()
    );
}

#[tokio::test]
async fn prompt_none_is_interaction_required() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let response = authorize(
        &mut browser,
        &mcp_request(&challenge).with("prompt", "none"),
    )
    .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT)
    );
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("interaction_required")
    );
    assert_eq!(
        response.location_param("error_description").as_deref(),
        Some("The user must choose a workspace, which can't be done without interaction.")
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert_eq!(
        response.location_param("iss").as_deref(),
        Some(TestApp::PUBLIC_URL)
    );
    assert!(response.location_param("code").is_none());
    let challenges: i64 = sqlx::query_scalar(
        "select count(*) from auth_requests where tenant_challenge_hash is not null",
    )
    .fetch_one(app.store().pool())
    .await
    .unwrap();
    assert_eq!(challenges, 0, "no challenge without interaction");
}

#[tokio::test]
async fn denying_returns_access_denied_and_ends_the_request() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&challenge)).await;
    let challenge = selection_challenge(&response);
    let path = record_ok(&app, &challenge, &json!({ "decision": "deny" })).await;

    let response = browser.get(&path).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT)
    );
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        response.location_param("error_description").as_deref(),
        Some("The user didn't choose a workspace.")
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert_eq!(
        response.location_param("iss").as_deref(),
        Some(TestApp::PUBLIC_URL)
    );
    assert!(response.location_param("code").is_none());
    // Ended: never a second redirect to the client.
    let again = browser.get(&path).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.location().is_none());
    let audit = audit_kinds(&app, &ada).await;
    assert!(
        audit
            .iter()
            .any(|(kind, _)| kind == "tenant_selection_denied")
    );
    assert!(!audit.iter().any(|(kind, _)| kind == "code_issued"));
}

#[tokio::test]
async fn without_a_decision_the_browser_goes_back_to_the_page() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (verifier, challenge) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&challenge)).await;
    let first = selection_challenge(&response);
    assert_eq!(read_selection(&app, &first).await.status, StatusCode::OK);
    let ar = sqlx::query_scalar::<_, String>("select id from auth_requests")
        .fetch_one(app.store().pool())
        .await
        .unwrap();

    // Back without a decision: a new challenge replaces the first.
    let response = browser.get(&format!("/tenant?ar={ar}")).await;
    let second = selection_challenge(&response);
    assert_ne!(first, second);
    assert_not_found(&read_selection(&app, &first).await);
    let read = read_selection(&app, &second).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text());
    assert_eq!(
        read.json()["clientName"],
        TestApp::PUBLIC_CLIENT,
        "no name: the id"
    );

    // Then decided: the code, for this tenant.
    let path = record_ok(
        &app,
        &second,
        &json!({ "decision": "allow", "tenantRef": "ws_b" }),
    )
    .await;
    let response = browser.get(&path).await;
    let code = response.location_param("code").unwrap();
    let tokens = redeem(
        &mut browser,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(
        payload(tokens["access_token"].as_str().unwrap())["tenant"],
        "ws_b"
    );
}

#[tokio::test]
async fn prompt_consent_is_not_asked_twice() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("resource", MCP_RESOURCE)
        .with("prompt", "consent");
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    let response = decide(&mut browser, &page, "allow").await;
    let challenge = selection_challenge(&response);
    let path = record_ok(
        &app,
        &challenge,
        &json!({ "decision": "allow", "tenantRef": TENANT }),
    )
    .await;
    let response = browser.get(&path).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with(&format!("{PARTNER_REDIRECT}?code=")),
        "not the consent page again: {location}"
    );
    // The consent page itself doesn't ask again either: the request is done.
    let consent = browser
        .get(&format!("/consent?ar={}", page.form_field("ar").unwrap()))
        .await;
    assert_eq!(consent.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_continuation_is_only_for_the_session_that_owns_the_request() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&challenge)).await;
    let challenge = selection_challenge(&response);
    let path = record_ok(
        &app,
        &challenge,
        &json!({ "decision": "allow", "tenantRef": TENANT }),
    )
    .await;

    // Another browser of the same person, and one signed out: the expired
    // page, never a redirect to the client.
    let mut other = app.client();
    app.sign_in_as(&mut other, P, &ada).await;
    let mut anonymous = app.client();
    for client in [&mut other, &mut anonymous] {
        let response = client.get(&path).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            response.text()
        );
        assert!(response.location().is_none());
    }
    for path in [
        "/tenant",
        "/tenant?ar=nonsense",
        "/tenant?ar=ar_00000000000000000000000000",
    ] {
        let response = browser.get(path).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(response.location().is_none());
    }
    // The owner still gets the code.
    let response = browser.get(&path).await;
    assert!(response.location_param("code").is_some());
}

#[tokio::test]
async fn unusable_challenges_answer_404_alike() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let allow = json!({ "decision": "allow", "tenantRef": TENANT });

    // Unknown, or not a challenge at all.
    let unknown = format!("wtc_{}", weldid_core::crypto::new_token());
    for challenge in [
        unknown.as_str(),
        "abc",
        "wtc_",
        "ar_00000000000000000000000000",
    ] {
        assert_not_found(&read_selection(&app, challenge).await);
        assert_not_found(&record(&app, challenge, &allow).await);
    }

    // Expired.
    let (_, pkce) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&pkce)).await;
    let expired = selection_challenge(&response);
    app.advance(Duration::minutes(10));
    assert_not_found(&read_selection(&app, &expired).await);
    assert_not_found(&record(&app, &expired, &allow).await);

    // Its auth request completed (the request ended another way).
    let (_, pkce) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&pkce)).await;
    let completed = selection_challenge(&response);
    let ar = sqlx::query_scalar::<_, String>(
        "select id from auth_requests where tenant_challenge_hash is not null and tenant_challenge_expires_at > $1",
    )
    .bind(app.now())
    .fetch_one(app.store().pool())
    .await
    .unwrap();
    assert_eq!(
        read_selection(&app, &completed).await.status,
        StatusCode::OK
    );
    assert!(
        app.store()
            .mark_auth_request_completed(
                app.store().pool(),
                P,
                &AuthRequestId::parse(&ar).unwrap(),
                &session.id,
                app.now()
            )
            .await
            .unwrap()
    );
    assert_not_found(&read_selection(&app, &completed).await);
    assert_not_found(&record(&app, &completed, &allow).await);

    // Its sign-in ended (the session revoked).
    let (_, pkce) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&pkce)).await;
    let signed_out = selection_challenge(&response);
    assert_eq!(
        read_selection(&app, &signed_out).await.status,
        StatusCode::OK
    );
    app.store()
        .revoke_session(app.store().pool(), P, &session.id, app.now())
        .await
        .unwrap();
    assert_not_found(&read_selection(&app, &signed_out).await);
    assert_not_found(&record(&app, &signed_out, &allow).await);
}

#[tokio::test]
async fn decisions_are_checked_before_anything_is_recorded() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, pkce) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&pkce)).await;
    let challenge = selection_challenge(&response);

    let long = "a".repeat(65);
    for tenant in [
        json!(null),
        json!(""),
        json!("ws 1"),
        json!("ws/1"),
        json!(long),
        json!(7),
    ] {
        let body = if tenant.is_null() {
            json!({ "decision": "allow" })
        } else {
            json!({ "decision": "allow", "tenantRef": tenant })
        };
        let response = record(&app, &challenge, &body).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
        let code = response.json()["error"]["code"].clone();
        if tenant.is_number() {
            // Not a string at all: the body doesn't parse.
            assert_eq!(code, "invalid_request", "{body}");
        } else {
            assert_eq!(code, "invalid_tenant_ref", "{body}");
        }
    }
    for body in [
        json!({ "decision": "maybe" }),
        json!({}),
        json!({ "decision": "allow", "tenantRef": TENANT, "workspace": "ws_2" }),
        json!({ "decision": "deny", "tenantRef": TENANT }),
    ] {
        let response = record(&app, &challenge, &body).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            response.json()["error"]["code"],
            "invalid_request",
            "{body}"
        );
    }
    // Nothing was recorded: the challenge still works.
    record_ok(
        &app,
        &challenge,
        &json!({ "decision": "allow", "tenantRef": TENANT }),
    )
    .await;
}

#[tokio::test]
async fn the_admin_routes_need_the_tenants_scope() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, pkce) = pkce_pair();
    let response = authorize(&mut browser, &mcp_request(&pkce)).await;
    let challenge = selection_challenge(&response);
    let path = selection_path(&challenge);
    let body = json!({ "decision": "allow", "tenantRef": TENANT });

    let others: Vec<&str> = ALL_SCOPES
        .split(' ')
        .filter(|scope| *scope != "weldid:tenants")
        .collect();
    let token = admin_token(&app, &others.join(" ")).await;
    let mut client = app.client();
    for (method, body) in [(Method::GET, None), (Method::POST, Some(&body))] {
        let refused = admin(&mut client, method.clone(), &path, Some(&token), body).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{method}");
        assert_eq!(refused.json()["error"]["code"], "insufficient_scope");
        let none = admin(&mut client, method.clone(), &path, None, body).await;
        assert_eq!(none.status, StatusCode::UNAUTHORIZED, "{method}");
        // A user's token of the MCP client is no admin token.
        let user_token = app
            .mint_access_token(P, TestApp::PUBLIC_CLIENT, ada.id.as_str(), "weldid:tenants")
            .await;
        let refused = admin(&mut client, method.clone(), &path, Some(&user_token), body).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{method}");
    }
    // Nothing was decided.
    assert_eq!(
        read_selection(&app, &challenge).await.status,
        StatusCode::OK
    );
}
