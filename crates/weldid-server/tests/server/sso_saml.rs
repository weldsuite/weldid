//! Enterprise SSO over SAML (phase 5b) end to end: connections created from
//! the IdP's metadata (XML or URL), WeldID's SP metadata, the start, the
//! IdP's cross-site POST at the ACS and the same-site finish, and the rules
//! around them: the browser that started it (rule 6), only the connection
//! its state names (IdP confusion), the replay cache, the domain rule, and
//! an ACS that never echoes what it was sent. The profile itself is tested
//! rule by rule in weldid-federation (`tests/saml_rules.rs`). A test IdP
//! signs its responses with xmlsec, so this file runs on Linux and macOS
//! only.
#![cfg(not(windows))]

use std::collections::HashMap;
use std::io::Read;
use std::sync::OnceLock;

use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use url::Url;
use weldid_core::Issuer;
use weldid_core::ids::SsoConnectionId;
use weldid_federation::saml::SpConfig;
use weldid_federation::saml::testing::{TestIdp, TestResponse as SamlResponse};
use weldid_server::testing::{TestApp, TestClient, TestResponse};

use crate::federation_support::{FED_COOKIE, set_cookies};
use crate::signin_support::flow_of;
use crate::sso_support::{
    ACME, GLOBEX, add_domain, admin_call, connections_path, email_step, events_of, is_sso_page,
    is_sso_refused, patch_connection, publish, sso_app, verify_domain,
};

const P: Issuer = Issuer::Platform;
const ACME_ENTITY: &str = "https://idp.acme.example/saml";
const ACME_SSO: &str = "https://idp.acme.example/saml/sso?tenant=acme";
const GLOBEX_ENTITY: &str = "https://idp.globex.example/saml";
const GLOBEX_SSO: &str = "https://idp.globex.example/saml/sso";

/// RSA key generation is slow in debug builds: one key per IdP, shared.
fn acme_idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::new(ACME_ENTITY, ACME_SSO))
}

fn globex_idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::new(GLOBEX_ENTITY, GLOBEX_SSO))
}

/// A SAML connection of `tenant` from `idp`'s metadata (201 asserted):
/// enabled and trusting its IdP's emails unless `extra` says otherwise.
async fn saml_connection(app: &TestApp, tenant: &str, idp: &TestIdp, extra: Value) -> Value {
    let mut body = json!({
        "protocol": "saml",
        "displayName": "Acme SAML",
        "metadataXml": idp.metadata(),
        "trustEmails": true,
        "enabled": true,
    });
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    let response = admin_call(app, Method::POST, &connections_path(tenant), Some(&body)).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["data"].clone()
}

/// A SAML connection with `domain` verified.
async fn saml_connect(
    app: &TestApp,
    tenant: &str,
    idp: &TestIdp,
    domain: &str,
    extra: Value,
) -> Value {
    let connection = saml_connection(app, tenant, idp, extra).await;
    let id = connection["id"].as_str().unwrap();
    let added = add_domain(app, tenant, id, domain).await;
    publish(app, &added);
    let verified = verify_domain(app, tenant, id, added["id"].as_str().unwrap()).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    connection
}

/// A SAML sign-in sent to the IdP: what the browser carries there.
#[derive(Debug, Clone)]
struct SamlStarted {
    connection: String,
    request_id: String,
    relay_state: String,
    binding: String,
    acs: String,
    entity_id: String,
}

/// The email step and `P/sso/start`, asserting the redirect to the IdP
/// with a deflated `AuthnRequest`, and the `SameSite=None` binding cookie.
async fn begin_saml(client: &mut TestClient, email: &str, sso_url: &str) -> SamlStarted {
    let page = email_step(client, email).await;
    assert!(is_sso_page(&page), "not the SSO page: {}", page.text());
    let response = client
        .post_form("/sso/start", &[("flow", &flow_of(&page))])
        .await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(location.starts_with(sso_url), "{location}");
    let url = Url::parse(location).unwrap();
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let deflated = STANDARD.decode(&query["SAMLRequest"]).unwrap();
    let mut request = String::new();
    flate2::read::DeflateDecoder::new(deflated.as_slice())
        .read_to_string(&mut request)
        .unwrap();
    let attr = |name: &str| {
        let start = request.find(&format!(r#" {name}=""#)).unwrap() + name.len() + 3;
        let end = request[start..].find('"').unwrap() + start;
        request[start..end].to_owned()
    };
    let acs = attr("AssertionConsumerServiceURL");
    let connection = acs
        .trim_end_matches("/saml/acs")
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    let binding_cookie = &set_cookies(&response)[FED_COOKIE];
    assert!(binding_cookie.contains("SameSite=None"), "{binding_cookie}");
    let entity_id = format!("{}/sso/{connection}/saml/metadata", TestApp::PUBLIC_URL);
    assert!(request.contains(&format!("<saml:Issuer>{entity_id}</saml:Issuer>")));
    SamlStarted {
        connection,
        request_id: attr("ID"),
        relay_state: query["RelayState"].clone(),
        binding: client.cookie(FED_COOKIE).unwrap().to_owned(),
        acs,
        entity_id,
    }
}

/// A response for `started` naming `issuer` (valid unless changed; the
/// IdP that signs it is the caller's choice).
fn response_for(app: &TestApp, issuer: &str, started: &SamlStarted, email: &str) -> SamlResponse {
    SamlResponse::valid(
        issuer,
        &SpConfig {
            entity_id: &started.entity_id,
            acs_url: &started.acs,
        },
        &started.request_id,
        email,
        app.now(),
    )
}

/// The IdP's cross-site POST to `P/sso/{connection}/saml/acs`: the
/// `SameSite=None` binding cookie only (no session cookie, no CSRF token),
/// the IdP's `Origin`.
async fn post_acs(
    client: &mut TestClient,
    connection: &str,
    binding: Option<&str>,
    saml_response: &str,
    relay_state: &str,
) -> TestResponse {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", saml_response)
        .append_pair("RelayState", relay_state)
        .finish();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/sso/{connection}/saml/acs"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, "https://idp.acme.example")
        // Something in the Cookie header keeps the jar's Lax session
        // cookie out of this request.
        .header(
            COOKIE,
            match binding {
                Some(token) => format!("{FED_COOKIE}={token}"),
                None => "other=1".to_owned(),
            },
        )
        .body(Body::from(form))
        .unwrap();
    client.request(request).await
}

/// The whole sign-in for `email` at `idp`: the finish step's response.
async fn saml_sign_in(
    app: &TestApp,
    client: &mut TestClient,
    idp: &TestIdp,
    email: &str,
) -> TestResponse {
    let started = begin_saml(client, email, &idp.sso_url).await;
    let response = idp.response(&response_for(app, &idp.entity_id, &started, email));
    let posted = post_acs(
        client,
        &started.connection,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "{}", posted.text());
    let finish = posted.location().unwrap().to_owned();
    client.get(&finish).await
}

async fn reasons(app: &TestApp) -> Vec<String> {
    let rows: Vec<Value> =
        sqlx::query_scalar("select data from audit_events where kind = 'sso_failed' order by id")
            .fetch_all(app.store().pool())
            .await
            .unwrap();
    rows.iter()
        .map(|data| data["reason"].as_str().unwrap().to_owned())
        .collect()
}

// ---- Admin API and SP metadata --------------------------------------------------

#[tokio::test]
async fn a_saml_connection_is_created_from_metadata_and_serves_its_sp_metadata() {
    let (_mock, app) = sso_app().await;
    let created = saml_connection(&app, ACME, acme_idp(), json!({ "enabled": false })).await;
    let id = created["id"].as_str().unwrap();
    assert_eq!(created["protocol"], "saml");
    assert_eq!(created["redirectUri"], Value::Null);
    assert_eq!(created["issuer"], Value::Null);
    let saml = &created["saml"];
    let entity_id = format!("{}/sso/{id}/saml/metadata", TestApp::PUBLIC_URL);
    let acs = format!("{}/sso/{id}/saml/acs", TestApp::PUBLIC_URL);
    assert_eq!(saml["entityId"], entity_id.as_str());
    assert_eq!(saml["metadataUrl"], entity_id.as_str());
    assert_eq!(saml["acsUrl"], acs.as_str());
    assert_eq!(saml["idpEntityId"], ACME_ENTITY);
    assert_eq!(saml["idpSsoUrl"], ACME_SSO);
    assert_eq!(saml["idpMetadataUrl"], Value::Null);
    let certificate = &saml["idpCertificates"][0];
    assert_eq!(certificate["sha256"].as_str().unwrap().len(), 32 * 3 - 1);
    assert!(certificate["notAfter"].is_string());

    // The SP metadata: public, for a disabled connection too.
    let mut anonymous = app.client();
    let metadata = anonymous.get(&format!("/sso/{id}/saml/metadata")).await;
    assert_eq!(metadata.status, StatusCode::OK);
    assert!(
        metadata
            .header("content-type")
            .unwrap()
            .starts_with("application/samlmetadata+xml")
    );
    assert!(metadata.header("set-cookie").is_none());
    let text = metadata.text();
    assert!(
        text.contains(&format!(r#"entityID="{entity_id}""#)),
        "{text}"
    );
    assert!(text.contains(&format!(r#"Location="{acs}""#)), "{text}");
    assert!(text.contains(r#"WantAssertionsSigned="true""#));

    // Only SAML connections have SP metadata; the staff issuer has none.
    let oidc = admin_call(
        &app,
        Method::POST,
        &connections_path(ACME),
        Some(&json!({
            "displayName": "OIDC",
            "issuer": "https://idp.example.com",
            "clientId": "weldid",
        })),
    )
    .await;
    let oidc_id = oidc.json()["data"]["id"].as_str().unwrap().to_owned();
    let none = anonymous
        .get(&format!("/sso/{oidc_id}/saml/metadata"))
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);
    let staff = anonymous
        .get(&format!("/staff/sso/{id}/saml/metadata"))
        .await;
    assert_eq!(staff.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn saml_metadata_comes_from_a_url_and_a_new_fetch_picks_up_a_new_key() {
    let (_mock, app) = sso_app().await;
    // The IdP's metadata URL, on this machine (the test client allows
    // loopback; the production one doesn't, rule 11).
    let served = std::sync::Arc::new(std::sync::Mutex::new(acme_idp().metadata()));
    let document = served.clone();
    let router = axum::Router::new().route(
        "/metadata.xml",
        axum::routing::get(move || {
            let document = document.clone();
            async move { document.lock().unwrap().clone() }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let metadata_url = format!("http://{address}/metadata.xml");

    let response = admin_call(
        &app,
        Method::POST,
        &connections_path(ACME),
        Some(&json!({
            "protocol": "saml",
            "displayName": "Acme SAML",
            "metadataUrl": metadata_url,
        })),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    let created = response.json()["data"].clone();
    let id = created["id"].as_str().unwrap();
    assert_eq!(created["saml"]["idpMetadataUrl"], metadata_url.as_str());
    let first = created["saml"]["idpCertificates"][0]["sha256"].clone();

    // The IdP rolls its key; fetching the same URL again picks it up.
    *served.lock().unwrap() = globex_idp().metadata().replace(GLOBEX_ENTITY, ACME_ENTITY);
    let patched = patch_connection(&app, ACME, id, &json!({ "metadataUrl": metadata_url })).await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.text());
    let rolled = patched.json()["data"]["saml"]["idpCertificates"][0]["sha256"].clone();
    assert_ne!(first, rolled);

    // An upload replaces the URL.
    let patched = patch_connection(
        &app,
        ACME,
        id,
        &json!({ "metadataXml": acme_idp().metadata() }),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(
        patched.json()["data"]["saml"]["idpMetadataUrl"],
        Value::Null
    );

    // A URL that doesn't answer.
    let unreachable = patch_connection(
        &app,
        ACME,
        id,
        &json!({ "metadataUrl": "http://127.0.0.1:9/metadata.xml" }),
    )
    .await;
    assert_eq!(unreachable.status, StatusCode::BAD_REQUEST);
    assert_eq!(unreachable.json()["error"]["code"], "metadata_unreachable");
}

#[tokio::test]
async fn saml_connections_take_only_usable_metadata_and_no_oidc_fields() {
    let (_mock, app) = sso_app().await;
    let metadata = acme_idp().metadata();
    let base = json!({ "protocol": "saml", "displayName": "Acme SAML", "metadataXml": metadata });
    let with = |field: &str, value: Value| {
        let mut body = base.clone();
        body[field] = value;
        body
    };
    let no_redirect = metadata.replace("bindings:HTTP-Redirect", "bindings:HTTP-POST");
    let no_key = {
        let start = metadata.find("<md:KeyDescriptor").unwrap();
        let end = metadata.find("</md:KeyDescriptor>").unwrap() + "</md:KeyDescriptor>".len();
        format!("{}{}", &metadata[..start], &metadata[end..])
    };
    for (body, code) in [
        (with("metadataXml", json!("<not xml")), "invalid_metadata"),
        (with("metadataXml", json!(no_redirect)), "invalid_metadata"),
        (with("metadataXml", json!(no_key)), "invalid_metadata"),
        (
            with(
                "metadataXml",
                json!(format!("<!DOCTYPE x [<!ENTITY e \"e\">]>{metadata}")),
            ),
            "invalid_metadata",
        ),
        (with("metadataXml", Value::Null), "invalid_request"),
        (
            with("metadataUrl", json!("https://idp.acme.example/m.xml")),
            "invalid_request",
        ),
        (
            with("issuer", json!("https://idp.acme.example")),
            "invalid_request",
        ),
        (with("clientId", json!("weldid")), "invalid_request"),
        (with("protocol", json!("ldap")), "unsupported_protocol"),
    ] {
        let response = admin_call(&app, Method::POST, &connections_path(ACME), Some(&body)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(response.json()["error"]["code"], code, "{body}");
    }
    // A SAML connection takes no OpenID Connect change, and the other way
    // round.
    let saml = saml_connection(&app, ACME, acme_idp(), json!({})).await;
    let refused = patch_connection(
        &app,
        ACME,
        saml["id"].as_str().unwrap(),
        &json!({ "clientId": "x" }),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let oidc = admin_call(
        &app,
        Method::POST,
        &connections_path(ACME),
        Some(&json!({
            "displayName": "OIDC",
            "issuer": "https://idp.example.com",
            "clientId": "weldid",
        })),
    )
    .await
    .json()["data"]
        .clone();
    let refused = patch_connection(
        &app,
        ACME,
        oidc["id"].as_str().unwrap(),
        &json!({ "metadataXml": metadata }),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    // Another workspace never sees it (rule 13).
    let other = admin_call(
        &app,
        Method::GET,
        &format!(
            "{}/{}",
            connections_path(GLOBEX),
            saml["id"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
}

// ---- Sign-in -------------------------------------------------------------------

#[tokio::test]
async fn a_saml_sign_in_creates_the_account_links_it_and_tells_weldsuite() {
    let (_mock, app) = sso_app().await;
    let connection = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    let mut client = app.client();

    // The SSO page may send its form on to the IdP.
    let page = email_step(&mut client, "ada@acme.com").await;
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("form-action 'self' https://idp.acme.example"),
        "{csp}"
    );

    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    assert_eq!(started.connection, id);
    let response = acme_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let posted = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "{}", posted.text());
    let finish = posted.location().unwrap().to_owned();
    assert!(
        finish.starts_with(&format!("/sso/{id}/saml/finish?s=fst_")),
        "{finish}"
    );
    assert!(set_cookies(&posted)[FED_COOKIE].contains("Max-Age=0"));
    // The POST created nothing yet.
    assert!(
        app.store()
            .find_user_by_email(P, "ada@acme.com")
            .await
            .unwrap()
            .is_none()
    );

    let done = client.get(&finish).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_email(P, "ada@acme.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked[0].provider_id, id);
    assert_eq!(linked[0].provider_issuer, ACME_ENTITY);
    assert_eq!(linked[0].subject, "persistent-ada.acme.com");
    let events = events_of(&app, "sso.signed_in").await;
    assert_eq!(events[0]["data"]["tenantRef"], ACME);
    assert_eq!(events[0]["data"]["created"], true);

    // The finish step works once.
    let again = client.get(&finish).await;
    assert!(is_sso_refused(&again), "{}", again.text());

    // A later sign-in finds the person by the IdP's id of them.
    let mut later = app.client();
    let done = saml_sign_in(&app, &mut later, acme_idp(), "ada@acme.com").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(
        app.store()
            .list_linked_identities(P, &user.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn rule_06_saml_addresses_need_the_connections_trust_and_its_verified_domain() {
    let (_mock, app) = sso_app().await;
    // SAML has no email_verified: without trustEmails nobody signs in.
    let connection = saml_connect(
        &app,
        ACME,
        acme_idp(),
        "acme.com",
        json!({ "trustEmails": false }),
    )
    .await;
    let mut client = app.client();
    let refused = saml_sign_in(&app, &mut client, acme_idp(), "ada@acme.com").await;
    assert!(is_sso_refused(&refused), "{}", refused.text());
    assert_eq!(reasons(&app).await, ["email_not_verified"]);

    // Trusted, but the IdP asserts an address outside the verified domains.
    let id = connection["id"].as_str().unwrap();
    patch_connection(&app, ACME, id, &json!({ "trustEmails": true })).await;
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let mut response = response_for(&app, ACME_ENTITY, &started, "ada@acme.com");
    response.assertion().attributes =
        vec![("email".to_owned(), vec!["eve@evil.example".to_owned()])];
    let posted = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &acme_idp().response(&response),
        &started.relay_state,
    )
    .await;
    let done = client.get(posted.location().unwrap()).await;
    assert!(is_sso_refused(&done), "{}", done.text());
    assert_eq!(reasons(&app).await.last().unwrap(), "email_domain");
    assert!(
        app.store()
            .find_user_by_email(P, "eve@evil.example")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn rule_06_a_saml_response_is_finished_only_in_the_browser_that_started_it() {
    let (_mock, app) = sso_app().await;
    let connection = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();

    // Without the binding cookie (another browser posted it).
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let response = acme_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let refused = post_acs(&mut client, id, None, &response, &started.relay_state).await;
    assert!(is_sso_refused(&refused), "{}", refused.text());
    // The state was used up by that attempt.
    let late = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&late), "{}", late.text());

    // Finished in another session: refused, and the account isn't made.
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let response = acme_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let posted = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    let finish = posted.location().unwrap().to_owned();
    let mut attacker = app.client();
    attacker.get("/login").await;
    let stolen = attacker.get(&finish).await;
    assert!(is_sso_refused(&stolen), "{}", stolen.text());
    assert!(
        app.store()
            .find_user_by_email(P, "ada@acme.com")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reasons(&app).await,
        ["other_browser", "replayed_or_expired", "finish"]
    );
}

/// IdP confusion (Zitadel GHSA-x4c7-fpcx-w9q6): a response is checked
/// against the connection its sign-in started with, and nothing else.
#[tokio::test]
async fn rule_07_a_saml_response_is_checked_only_against_the_connection_its_state_names() {
    let (_mock, app) = sso_app().await;
    let acme = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let globex = saml_connect(&app, GLOBEX, globex_idp(), "globex.com", json!({})).await;
    let acme_id = acme["id"].as_str().unwrap();
    let globex_id = globex["id"].as_str().unwrap();

    // Acme's sign-in, its response posted to Globex's ACS.
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let response = acme_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let refused = post_acs(
        &mut client,
        globex_id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());

    // Globex's IdP key, naming Acme's IdP, answering Acme's sign-in.
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let forged = globex_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let refused = post_acs(
        &mut client,
        acme_id,
        Some(&started.binding),
        &forged,
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());

    // Acme's IdP, but a response it made for Globex's connection (its
    // audience and ACS), with Acme's state.
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let mut for_globex = started.clone();
    for_globex.entity_id = format!("{}/sso/{globex_id}/saml/metadata", TestApp::PUBLIC_URL);
    for_globex.acs = format!("{}/sso/{globex_id}/saml/acs", TestApp::PUBLIC_URL);
    let response = acme_idp().response(&response_for(
        &app,
        ACME_ENTITY,
        &for_globex,
        "ada@acme.com",
    ));
    let refused = post_acs(
        &mut client,
        acme_id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());

    assert_eq!(
        reasons(&app).await,
        ["connection", "saml_signature", "saml_not_for_us"]
    );
    assert!(
        app.store()
            .find_user_by_email(P, "ada@acme.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn rule_07_a_saml_assertion_is_used_once() {
    let (_mock, app) = sso_app().await;
    let connection = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let response = response_for(&app, ACME_ENTITY, &started, "ada@acme.com");
    // The assertion's ID was seen at this connection before.
    assert!(
        app.store()
            .use_saml_assertion(
                app.store().pool(),
                P,
                &SsoConnectionId::parse(id).unwrap(),
                &response.assertions[0].id,
                app.now(),
                app.now() + time::Duration::minutes(10),
            )
            .await
            .unwrap()
    );
    let refused = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &acme_idp().response(&response),
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());
    assert_eq!(reasons(&app).await, ["saml_replay"]);
}

#[tokio::test]
async fn a_disabled_saml_connection_is_refused_at_the_acs() {
    let (_mock, app) = sso_app().await;
    let connection = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    patch_connection(&app, ACME, id, &json!({ "enabled": false })).await;
    let response = acme_idp().response(&response_for(&app, ACME_ENTITY, &started, "ada@acme.com"));
    let refused = post_acs(
        &mut client,
        id,
        Some(&started.binding),
        &response,
        &started.relay_state,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());
    assert_eq!(reasons(&app).await, ["connection"]);
}

/// Zitadel's `/saml-post` XSS (GHSA-pr34-2v5x-6qjq): the ACS's answer is
/// the fixed error page, whatever it was sent.
#[tokio::test]
async fn the_acs_never_echoes_what_it_was_sent() {
    let (_mock, app) = sso_app().await;
    let connection = saml_connect(&app, ACME, acme_idp(), "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    let mut client = app.client();
    let started = begin_saml(&mut client, "ada@acme.com", ACME_SSO).await;
    let script = "<script>alert(1)</script>";
    for (saml_response, relay_state) in [
        (STANDARD.encode(script), started.relay_state.as_str()),
        (STANDARD.encode(script), script),
        (script.to_owned(), "x\"><img src=x onerror=alert(1)>"),
    ] {
        let response = post_acs(
            &mut client,
            id,
            Some(&started.binding),
            &saml_response,
            relay_state,
        )
        .await;
        assert!(is_sso_refused(&response), "{}", response.text());
        let text = response.text();
        assert!(
            !text.contains("<script>alert") && !text.contains("onerror"),
            "{text}"
        );
    }
}
