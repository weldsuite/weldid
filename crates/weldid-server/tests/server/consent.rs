//! Consent (phase 4): a client that isn't first-party gets a code only for
//! scopes the person allowed it, on a page bound to its auth request; the
//! grant is remembered, asked again for more, revocable on "Connected
//! apps", and a revoked grant ends the client's refresh tokens. Rules 3, 9
//! and 12.

use http::StatusCode;
use serde_json::json;
use time::Duration;
use weldid_core::ids::GrantId;
use weldid_server::testing::{TestApp, pkce_pair};

use crate::consent_support::{
    MOBILE, MOBILE_REDIRECT, P, PARTNER, PARTNER_NAME, PARTNER_REDIRECT, app, code_with_consent,
    consent_page, decide, register, tokens,
};
use crate::oidc_support::{
    AuthorizeRequest, assert_oauth_error, authorize, code_for, refresh_public,
};

/// A registered client names its own redirect URIs, on any hosts. Consent
/// given on a page that showed one host doesn't let the client take a code
/// to another without asking: consent phishing with a well-known app's
/// name and redirect, then `prompt=none` to the client's own host.
#[tokio::test]
async fn consent_covers_the_redirect_host_it_showed() {
    const SHOWN: &str = "https://assistant.example/api/mcp/auth_callback";
    const OTHER: &str = "https://elsewhere.example/callback";
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let registered = register(
        &mut browser,
        P,
        &json!({
            "client_name": "Assistant",
            "redirect_uris": [SHOWN, OTHER],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
            "scope": "openid email offline_access",
        }),
    )
    .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.text()
    );
    let client_id = registered.json()["client_id"].as_str().unwrap().to_owned();
    code_with_consent(&mut browser, &client_id, SHOWN, "openid email").await;

    // The same scopes, to the other host, without a page: refused, and on
    // WeldID's error page, since that host was never consented to.
    let (_, challenge) = pkce_pair();
    let silent = AuthorizeRequest::new(P, &client_id, OTHER)
        .scope("openid email")
        .challenge(&challenge)
        .with("prompt", "none");
    let response = authorize(&mut browser, &silent).await;
    assert!(response.location().is_none(), "{:?}", response.location());
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    // Without prompt=none, the person is asked, and sees the other host.
    let (_, challenge) = pkce_pair();
    let asked = AuthorizeRequest::new(P, &client_id, OTHER)
        .scope("openid email")
        .challenge(&challenge);
    let page = {
        let response = authorize(&mut browser, &asked).await;
        consent_page(&mut browser, &response).await
    };
    assert!(page.text().contains("elsewhere.example"), "{}", page.text());

    // The host the person did see still needs no page.
    let (_, challenge) = pkce_pair();
    let again = AuthorizeRequest::new(P, &client_id, SHOWN)
        .scope("openid email")
        .challenge(&challenge);
    code_for(&mut browser, &again, &P.url(TestApp::PUBLIC_URL)).await;
}

/// An app's own URI scheme can be claimed by any app on the phone (RFC 8252
/// section 8.6): even a first-party client's code goes there only after
/// the person did something in this very request. A browser signed in
/// before gets the page naming the app's scheme; `prompt=none` gets
/// `consent_required`.
#[tokio::test]
async fn an_apps_own_scheme_gets_no_silent_code() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    app.advance(Duration::minutes(1));

    let (_, challenge) = pkce_pair();
    let silent = AuthorizeRequest::new(P, MOBILE, MOBILE_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("prompt", "none");
    let response = authorize(&mut browser, &silent).await;
    assert!(
        response.location_param("code").is_none(),
        "{:?}",
        response.location()
    );
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("consent_required")
    );

    let (_, challenge) = pkce_pair();
    let asked = AuthorizeRequest::new(P, MOBILE, MOBILE_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    let page = {
        let response = authorize(&mut browser, &asked).await;
        consent_page(&mut browser, &response).await
    };
    assert!(page.text().contains(MOBILE_REDIRECT), "{}", page.text());
    assert!(page.text().contains("on this device"), "{}", page.text());
    let allowed = decide(&mut browser, &page, "allow").await;
    assert!(
        allowed.location_param("code").is_some(),
        "{:?}",
        allowed.location()
    );

    // Signing in during the request is the interaction: no page.
    let mut fresh = app.client();
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, MOBILE, MOBILE_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    let start = authorize(&mut fresh, &request).await;
    let login = start.location().unwrap().to_owned();
    assert!(login.starts_with("/login?ar="), "{login}");
    let ar = fresh.get(&login).await.form_field("ar").unwrap();
    let methods = fresh
        .post_form("/login", &[("email", "ada@example.com"), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    let done = fresh
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    assert!(
        done.location()
            .is_some_and(|location| location.starts_with(MOBILE_REDIRECT)),
        "{:?} {}",
        done.location(),
        done.text()
    );
    assert!(done.location_param("code").is_some());
}

/// A registered client's redirect URIs are anyone's (RFC 9700 section
/// 4.11.2): its errors stay on WeldID's error page until the signed-in
/// person consented to it for that host. Otherwise `/oauth/authorize`
/// sends anyone's visitors anywhere, from WeldID's own origin.
#[tokio::test]
async fn self_described_clients_get_errors_on_a_page_until_consented() {
    const REDIRECT: &str = "https://example.com/cb";
    let app = app().await;
    let mut browser = app.client();
    let registered = register(
        &mut browser,
        P,
        &json!({
            "client_name": "Anyone",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
            "scope": "openid email offline_access",
        }),
    )
    .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.text()
    );
    let client_id = registered.json()["client_id"].as_str().unwrap().to_owned();
    let (_, challenge) = pkce_pair();
    let malformed = AuthorizeRequest::new(P, &client_id, REDIRECT).scope("openid");
    let silent = AuthorizeRequest::new(P, &client_id, REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("prompt", "none");

    // Signed out, then signed in without consent: a page, never a redirect.
    for response in [
        authorize(&mut browser, &malformed).await,
        authorize(&mut browser, &silent).await,
    ] {
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert!(response.location().is_none(), "{:?}", response.location());
    }
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut browser, P, &ada).await;
    for response in [
        authorize(&mut browser, &malformed).await,
        authorize(&mut browser, &silent).await,
    ] {
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert!(response.location().is_none(), "{:?}", response.location());
    }

    // Once the person allowed it for that host, errors go back to it.
    code_with_consent(&mut browser, &client_id, REDIRECT, "openid").await;
    let response = authorize(&mut browser, &malformed).await;
    assert!(
        response
            .location()
            .is_some_and(|location| location.starts_with(REDIRECT)),
        "{:?}",
        response.location()
    );
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("invalid_request")
    );
}

#[tokio::test]
async fn consent_is_asked_once_then_remembered() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;

    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid email offline_access")
        .challenge(&challenge);
    let response = authorize(&mut browser, &request).await;
    assert!(
        response.location_param("code").is_none(),
        "no code before consent"
    );
    let page = consent_page(&mut browser, &response).await;
    let text = page.text();
    assert!(text.contains(PARTNER_NAME));
    assert!(
        text.contains("reports.acme.example"),
        "the redirect host is shown"
    );
    assert!(
        !text.contains("isn&#x27;t made by") && !text.contains("isn't made by"),
        "an operator's client isn't called self-described"
    );
    // A GET shows the page and changes nothing.
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, PARTNER)
            .await
            .unwrap()
            .is_none()
    );

    let response = decide(&mut browser, &page, "allow").await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    let code = response.location_param("code").unwrap();
    let body = tokens(&mut browser, PARTNER, PARTNER_REDIRECT, &code, &verifier).await;
    assert!(body["refresh_token"].is_string());
    let grant = app
        .store()
        .find_client_grant(P, &ada.id, PARTNER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.scope, "email offline_access openid");
    assert_eq!(grant.redirect_host, "reports.acme.example");

    // The same scopes (or fewer) again: no page.
    let issuer_url = P.url(TestApp::PUBLIC_URL);
    for scope in ["openid email offline_access", "openid"] {
        let (_, challenge) = pkce_pair();
        let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
            .scope(scope)
            .challenge(&challenge);
        code_for(&mut browser, &request, &issuer_url).await;
    }
    // Another person is asked for their own consent.
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut other = app.client();
    app.sign_in_as(&mut other, P, &bob).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    {
        let response = authorize(&mut other, &request).await;
        consent_page(&mut other, &response).await
    };
}

#[tokio::test]
async fn wider_scopes_ask_again() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    code_with_consent(&mut browser, PARTNER, PARTNER_REDIRECT, "openid email").await;

    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid email profile")
        .challenge(&challenge);
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    assert!(
        page.text().contains("asks for more access"),
        "{}",
        page.text()
    );
    decide(&mut browser, &page, "allow").await;
    let grant = app
        .store()
        .find_client_grant(P, &ada.id, PARTNER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.scope, "email openid profile");
}

#[tokio::test]
async fn prompt_consent_always_asks() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    code_with_consent(&mut browser, PARTNER, PARTNER_REDIRECT, "openid").await;

    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("prompt", "consent");
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    // Allowing answers with the code, not with the page again.
    let response = decide(&mut browser, &page, "allow").await;
    assert!(
        response.location_param("code").is_some(),
        "{:?}",
        response.location()
    );
}

#[tokio::test]
async fn prompt_none_without_a_grant_is_consent_required() {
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
        .with("prompt", "none");
    let response = authorize(&mut browser, &request).await;
    assert!(response.location().unwrap().starts_with(PARTNER_REDIRECT));
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("consent_required")
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));

    // Once allowed, prompt=none gets its code.
    code_with_consent(&mut browser, PARTNER, PARTNER_REDIRECT, "openid").await;
    let response = authorize(&mut browser, &request).await;
    assert!(
        response.location_param("code").is_some(),
        "{:?}",
        response.location()
    );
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
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid email")
        .challenge(&challenge);
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    let response = decide(&mut browser, &page, "deny").await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert!(response.location().unwrap().starts_with(PARTNER_REDIRECT));
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert!(response.location_param("code").is_none());
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, PARTNER)
            .await
            .unwrap()
            .is_none()
    );
    // The auth request is done: allowing it afterwards is refused.
    let again = decide(&mut browser, &page, "allow").await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.location().is_none());
}

#[tokio::test]
async fn a_consent_page_cannot_approve_another_auth_request() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let narrow = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    let wide = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid email profile offline_access")
        .challenge(&challenge);
    let first = {
        let response = authorize(&mut browser, &narrow).await;
        consent_page(&mut browser, &response).await
    };
    let second = {
        let response = authorize(&mut browser, &wide).await;
        consent_page(&mut browser, &response).await
    };
    let first_token = first.form_field("consent").unwrap();
    let second_ar = second.form_field("ar").unwrap();
    assert_ne!(first.form_field("ar").unwrap(), second_ar);

    // The narrow page's token on the wide request: refused, nothing allowed.
    let response = browser
        .post_form(
            "/consent",
            &[
                ("ar", &second_ar),
                ("consent", &first_token),
                ("decision", "allow"),
            ],
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.location().is_none());
    // A made-up token too.
    let response = browser
        .post_form(
            "/consent",
            &[("ar", &second_ar), ("consent", "x"), ("decision", "allow")],
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, PARTNER)
            .await
            .unwrap()
            .is_none()
    );

    // Another browser of the same person can't use this page's token
    // (another session, another CSRF token).
    let mut other = app.client();
    app.sign_in_as(&mut other, P, &ada).await;
    other.get("/account").await;
    let response = other
        .post_form(
            "/consent",
            &[
                ("ar", &second_ar),
                ("consent", &second.form_field("consent").unwrap()),
                ("decision", "allow"),
            ],
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    // The wide page's own token works.
    let response = decide(&mut browser, &second, "allow").await;
    assert!(response.location_param("code").is_some());
}

#[tokio::test]
async fn the_consent_page_needs_a_sign_in_good_enough_for_the_request() {
    let app = app().await;
    let mut browser = app.client();
    // Not signed in: the authorization request goes to sign-in first, and
    // the consent page sends the browser there too.
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    let response = authorize(&mut browser, &request).await;
    let location = response.location().unwrap().to_owned();
    assert!(location.starts_with("/login?ar="), "{location}");
    let ar = location.trim_start_matches("/login?ar=");
    let page = browser.get(&format!("/consent?ar={ar}")).await;
    assert_eq!(page.status, StatusCode::SEE_OTHER);
    assert!(page.location().unwrap().starts_with("/login?ar="));
}

#[tokio::test]
async fn a_revoked_grant_stops_refresh_and_asks_again() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = code_with_consent(
        &mut browser,
        PARTNER,
        PARTNER_REDIRECT,
        "openid offline_access",
    )
    .await;
    let body = tokens(&mut browser, PARTNER, PARTNER_REDIRECT, &code, &verifier).await;
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();
    let refreshed = refresh_public(&mut browser, P, PARTNER, &refresh, None).await;
    assert_eq!(refreshed.status, StatusCode::OK);
    let refresh = refreshed.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Connected apps lists it; disconnecting it is audited.
    let page = browser.get("/account/apps").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains(PARTNER_NAME));
    assert!(page.text().contains("reports.acme.example"));
    let grant = page.form_field("grant").unwrap();
    let response = browser
        .post_form("/account/apps/revoke", &[("grant", &grant)])
        .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(response.location(), Some("/account/apps?done=disconnected"));
    let page = browser.get(response.location().unwrap()).await;
    assert!(!page.text().contains(PARTNER_NAME));
    assert!(page.text().contains("The app is disconnected."));
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 50)
        .await
        .unwrap();
    assert!(audit.iter().any(|event| event.kind == "app_disconnected"));
    assert!(audit.iter().any(|event| event.kind == "consent_given"));

    // Its refresh token is dead, and the next sign-in asks again.
    let response = refresh_public(&mut browser, P, PARTNER, &refresh, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, PARTNER, PARTNER_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
}

#[tokio::test]
async fn a_grant_deleted_behind_the_tokens_back_still_stops_refresh() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = code_with_consent(
        &mut browser,
        PARTNER,
        PARTNER_REDIRECT,
        "openid offline_access",
    )
    .await;
    let body = tokens(&mut browser, PARTNER, PARTNER_REDIRECT, &code, &verifier).await;
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();
    // The grant goes without its tokens being revoked (as a race would
    // leave it): the refresh checks the grant itself.
    sqlx::query("delete from client_grants")
        .execute(app.store().pool())
        .await
        .unwrap();
    let response = refresh_public(&mut browser, P, PARTNER, &refresh, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
}

#[tokio::test]
async fn connected_apps_are_the_users_own() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut ada_browser = app.client();
    app.sign_in_as(&mut ada_browser, P, &ada).await;
    code_with_consent(&mut ada_browser, PARTNER, PARTNER_REDIRECT, "openid").await;
    let ada_grant = app
        .store()
        .find_client_grant(P, &ada.id, PARTNER)
        .await
        .unwrap()
        .unwrap();

    let mut bob_browser = app.client();
    app.sign_in_as(&mut bob_browser, P, &bob).await;
    let page = bob_browser.get("/account/apps").await;
    assert!(!page.text().contains(PARTNER_NAME), "Bob sees only his own");
    // Bob posting Ada's grant id changes nothing.
    for grant in [
        ada_grant.id.as_str(),
        GrantId::generate().as_str(),
        "nonsense",
    ] {
        let response = bob_browser
            .post_form("/account/apps/revoke", &[("grant", grant)])
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{grant}");
    }
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, PARTNER)
            .await
            .unwrap()
            .is_some()
    );
    // A GET never revokes.
    ada_browser
        .get(&format!(
            "/account/apps/revoke?grant={}",
            ada_grant.id.as_str()
        ))
        .await;
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, PARTNER)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn first_party_clients_never_ask() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email")
        .challenge(&challenge)
        .with("prompt", "consent");
    code_for(&mut browser, &request, &P.url(TestApp::PUBLIC_URL)).await;
    assert_eq!(
        app.store()
            .list_client_grants(P, &ada.id)
            .await
            .unwrap()
            .len(),
        0
    );
}
