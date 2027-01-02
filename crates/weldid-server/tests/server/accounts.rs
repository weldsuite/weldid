//! Several accounts in one browser (rule 5): a sign-in that asks to choose
//! an account keeps the one in use, any other sign-in as someone else still
//! ends it; the chooser uses only sessions whose token the browser sent;
//! factors, refresh tokens and sign-outs stay per account.

use http::StatusCode;
use serde_json::Value;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};
use weldid_store::sessions::Session;
use weldid_store::users::User;

use crate::oidc_support::{
    AuthorizeRequest, P, S, SPA_CLIENT, SPA_REDIRECT, app, authorize, payload as jwt_claims,
    redeem_public, refresh_public,
};
use crate::signin_support::{COOKIE, NEW_PASSWORD, code_for, flow_of};

const ACCOUNTS: &str = "__Host-weldid_accounts";

/// The SPA's authorization request.
fn spa_request(challenge: &str) -> AuthorizeRequest<'static> {
    AuthorizeRequest::new(P, SPA_CLIENT, SPA_REDIRECT).challenge(challenge)
}

/// Redeems the code of the callback URL `back`.
async fn exchange(app: &TestApp, back: &str, verifier: &str) -> Value {
    let url = url::Url::parse(back).unwrap();
    let code = url.query_pairs().find(|(name, _)| name == "code");
    let code = code.expect("a code").1.into_owned();
    let response = redeem_public(
        &mut app.client(),
        P,
        SPA_CLIENT,
        SPA_REDIRECT,
        &code,
        verifier,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

async fn refresh(app: &TestApp, tokens: &Value) -> TestResponse {
    let token = tokens["refresh_token"].as_str().unwrap();
    refresh_public(&mut app.client(), P, SPA_CLIENT, token, None).await
}

struct Two {
    app: TestApp,
    browser: TestClient,
    ada: User,
    ada_session: Session,
    bob: User,
}

/// Ada is signed in; Bob has an account.
async fn two() -> Two {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    let ada_session = app.sign_in_as(&mut browser, P, &ada).await;
    Two {
        app,
        browser,
        ada,
        ada_session,
        bob,
    }
}

/// Where `prompt` leads the browser, a minute after its last sign-in.
async fn ask(two: &mut Two, prompt: &str) -> String {
    two.app.advance(time::Duration::minutes(1));
    let (_, challenge) = pkce_pair();
    let request = spa_request(&challenge).with("prompt", prompt);
    let response = authorize(&mut two.browser, &request).await;
    response.location().unwrap().to_owned()
}

/// Signs in with a password in the middle of the auth request `ar`, from
/// `P/login?ar=`; returns where that leads.
async fn password_for(browser: &mut TestClient, login: &str, email: &str) -> String {
    let page = browser.get(login).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let ar = page.form_field("ar").unwrap_or_default();
    let methods = browser
        .post_form("/login", &[("email", email), ("ar", &ar)])
        .await;
    let done = browser
        .post_form(
            "/login/password",
            &[
                ("flow", &flow_of(&methods)),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    done.location().unwrap().to_owned()
}

/// Adds Bob next to Ada through "use another account".
async fn add_bob(two: &mut Two) -> Value {
    let (verifier, challenge) = pkce_pair();
    let chooser = authorize(
        &mut two.browser,
        &spa_request(&challenge).with("prompt", "select_account"),
    )
    .await;
    let chooser = chooser.location().unwrap().to_owned();
    assert!(chooser.starts_with("/accounts?ar=ar_"), "{chooser}");
    let login = chooser.replace("/accounts", "/login");
    let back = password_for(&mut two.browser, &login, "bob@example.com").await;
    assert!(back.starts_with(SPA_REDIRECT), "{back}");
    exchange(&two.app, &back, &verifier).await
}

async fn is_active(app: &TestApp, session: &Session) -> bool {
    app.store()
        .find_active_session(P, &session.id, app.now())
        .await
        .unwrap()
        .is_some()
}

async fn current_user(app: &TestApp, browser: &TestClient) -> Option<String> {
    let token = browser.cookie(COOKIE)?;
    app.store()
        .find_active_session_by_token_hash(P, &weldid_core::crypto::hash_token(token), app.now())
        .await
        .unwrap()?
        .user_id
        .map(|id| id.as_str().to_owned())
}

/// Signs Ada in to the SPA and returns her tokens.
async fn tokens_of_current(two: &mut Two) -> Value {
    let (verifier, challenge) = pkce_pair();
    let back = authorize(&mut two.browser, &spa_request(&challenge)).await;
    let back = back.location().unwrap().to_owned();
    exchange(&two.app, &back, &verifier).await
}

#[tokio::test]
async fn adding_an_account_keeps_the_first_and_its_refresh_token() {
    let mut two = two().await;
    let ada_tokens = tokens_of_current(&mut two).await;
    let bob_tokens = add_bob(&mut two).await;
    assert_eq!(
        jwt_claims(bob_tokens["access_token"].as_str().unwrap())["sub"],
        two.bob.id.as_str()
    );
    assert!(is_active(&two.app, &two.ada_session).await);
    assert_eq!(
        current_user(&two.app, &two.browser).await.as_deref(),
        Some(two.bob.id.as_str())
    );
    for (tokens, user) in [(&ada_tokens, &two.ada), (&bob_tokens, &two.bob)] {
        let refreshed = refresh(&two.app, tokens).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
        let body: Value = serde_json::from_str(&refreshed.text()).unwrap();
        assert_eq!(
            jwt_claims(body["access_token"].as_str().unwrap())["sub"],
            user.id.as_str()
        );
    }
}

#[tokio::test]
async fn signing_in_as_someone_else_without_choosing_ends_the_first() {
    let mut two = two().await;
    let login = ask(&mut two, "login").await;
    password_for(&mut two.browser, &login, "bob@example.com").await;
    assert!(!is_active(&two.app, &two.ada_session).await);
    assert_eq!(two.browser.cookie(ACCOUNTS), None);
}

#[tokio::test]
async fn login_with_select_account_asks_to_sign_in_and_keeps_the_first() {
    let mut two = two().await;
    let login = ask(&mut two, "login select_account").await;
    assert!(login.starts_with("/login?ar="), "{login}");
    password_for(&mut two.browser, &login, "bob@example.com").await;
    assert!(is_active(&two.app, &two.ada_session).await);
}

#[tokio::test]
async fn choosing_an_account_needs_no_password_and_proves_nothing_new() {
    let mut two = two().await;
    add_bob(&mut two).await;
    let (verifier, challenge) = pkce_pair();
    let chooser = authorize(
        &mut two.browser,
        &spa_request(&challenge).with("prompt", "select_account"),
    )
    .await;
    let path = chooser.location().unwrap().to_owned();
    let page = two.browser.get(&path).await;
    assert!(page.text().contains("ada@example.com"));
    assert!(page.text().contains("bob@example.com"));
    let ar = page.form_field("ar").unwrap();
    let back = two
        .browser
        .post_form(
            "/accounts",
            &[("account", two.ada_session.id.as_str()), ("ar", &ar)],
        )
        .await;
    let back = back.location().unwrap().to_owned();
    assert!(back.starts_with(SPA_REDIRECT), "{back}");
    let tokens = exchange(&two.app, &back, &verifier).await;
    let claims = jwt_claims(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], two.ada.id.as_str());
    assert_eq!(claims["sid"], two.ada_session.id.as_str());
    assert_eq!(claims["acr"], "1");

    // A request that needs a second factor isn't met by choosing.
    let (_, challenge) = pkce_pair();
    let chooser = authorize(
        &mut two.browser,
        &spa_request(&challenge)
            .with("prompt", "select_account")
            .with("acr_values", "mfa"),
    )
    .await;
    let page = two.browser.get(chooser.location().unwrap()).await;
    let ar = page.form_field("ar").unwrap();
    let next = two
        .browser
        .post_form(
            "/accounts",
            &[("account", two.ada_session.id.as_str()), ("ar", &ar)],
        )
        .await;
    assert!(
        next.location().unwrap().starts_with("/mfa"),
        "{:?}",
        next.location()
    );
}

#[tokio::test]
async fn a_session_the_browser_does_not_hold_cannot_be_chosen() {
    let mut two = two().await;
    add_bob(&mut two).await;
    // Another browser knows Ada's session id, and even puts it in the cookie.
    let eve = two
        .app
        .create_user(P, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut thief = two.app.client();
    two.app.sign_in_as(&mut thief, P, &eve).await;
    thief.set_cookie(ACCOUNTS, two.ada_session.id.as_str());
    let page = thief.get("/accounts").await;
    assert!(!page.text().contains("ada@example.com"));
    for action in ["", "sign_out"] {
        let refused = thief
            .post_form(
                "/accounts",
                &[("account", two.ada_session.id.as_str()), ("action", action)],
            )
            .await;
        assert_eq!(refused.location(), Some("/accounts"));
    }
    assert_eq!(
        current_user(&two.app, &thief).await.as_deref(),
        Some(eve.id.as_str())
    );
    assert!(is_active(&two.app, &two.ada_session).await);
    // Nor without the CSRF token.
    let forged = two
        .browser
        .post_form(
            "/accounts",
            &[("account", two.ada_session.id.as_str()), ("csrf", "x")],
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_request_that_names_an_account_uses_it() {
    let mut two = two().await;
    add_bob(&mut two).await;
    let (verifier, challenge) = pkce_pair();
    let back = authorize(
        &mut two.browser,
        &spa_request(&challenge).with("login_hint", "Ada@Example.com"),
    )
    .await;
    let back = back.location().unwrap().to_owned();
    let tokens = exchange(&two.app, &back, &verifier).await;
    assert_eq!(
        jwt_claims(tokens["access_token"].as_str().unwrap())["sub"],
        two.ada.id.as_str()
    );
    let account = two
        .browser
        .get(&format!("/accounts?user={}", two.bob.id.as_str()))
        .await;
    assert_eq!(account.location(), Some("/account"));
    assert!(
        two.browser
            .get("/account")
            .await
            .text()
            .contains("bob@example.com")
    );
}

#[tokio::test]
async fn signing_in_again_renews_the_accounts_own_session() {
    let mut two = two().await;
    add_bob(&mut two).await;
    let login = ask(&mut two, "login select_account").await;
    password_for(&mut two.browser, &login, "ada@example.com").await;
    let token = two.browser.cookie(COOKIE).unwrap();
    let now_used = two
        .app
        .store()
        .find_active_session_by_token_hash(
            P,
            &weldid_core::crypto::hash_token(token),
            two.app.now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(now_used.id, two.ada_session.id);
    let kinds: Vec<_> = now_used.factors.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, vec![FactorKind::Password]);
    let page = two.browser.get("/accounts").await.text();
    assert_eq!(page.matches("class=\"account-choice\"").count(), 2);
}

#[tokio::test]
async fn signing_out_of_one_account_leaves_the_others() {
    let mut two = two().await;
    let ada_tokens = tokens_of_current(&mut two).await;
    let bob_tokens = add_bob(&mut two).await;
    // Ada isn't the one in use: her ID token still signs her out at once.
    let out = two
        .browser
        .get(&format!(
            "/oauth/logout?id_token_hint={}",
            ada_tokens["id_token"].as_str().unwrap()
        ))
        .await;
    assert_eq!(out.location(), Some("/login"));
    assert!(!is_active(&two.app, &two.ada_session).await);
    assert_eq!(
        current_user(&two.app, &two.browser).await.as_deref(),
        Some(two.bob.id.as_str())
    );
    assert_eq!(two.browser.cookie(ACCOUNTS), None);
    let dead = refresh(&two.app, &ada_tokens).await;
    assert_eq!(dead.status, StatusCode::BAD_REQUEST);
    let alive = refresh(&two.app, &bob_tokens).await;
    assert_eq!(alive.status, StatusCode::OK);
}

#[tokio::test]
async fn after_signing_out_of_the_one_in_use_the_browser_asks_which() {
    let mut two = two().await;
    add_bob(&mut two).await;
    two.browser.get("/account").await;
    let out = two.browser.post_form("/logout", &[]).await;
    assert_eq!(out.location(), Some("/accounts"));
    assert!(is_active(&two.app, &two.ada_session).await);
    // No silent sign-in as the other one.
    let (_, challenge) = pkce_pair();
    let next = authorize(&mut two.browser, &spa_request(&challenge)).await;
    assert!(next.location().unwrap().starts_with("/accounts?ar="));
    let page = two.browser.get(next.location().unwrap()).await;
    let ar = page.form_field("ar").unwrap();
    let list = two
        .browser
        .post_form(
            "/accounts",
            &[
                ("account", two.ada_session.id.as_str()),
                ("action", "sign_out"),
                ("ar", &ar),
            ],
        )
        .await;
    assert!(!is_active(&two.app, &two.ada_session).await);
    // Nobody left: on to sign in, with the request still there.
    let login = two.browser.get(list.location().unwrap()).await;
    assert_eq!(login.location(), Some(format!("/login?ar={ar}").as_str()));
}

#[tokio::test]
async fn a_silent_sign_in_finds_the_named_account_after_signing_out_of_the_other() {
    for page in ["/logout", "/accounts"] {
        let mut two = two().await;
        let ada_tokens = tokens_of_current(&mut two).await;
        add_bob(&mut two).await;
        // Bob, the one in use, signs out.
        let bob_session = two
            .app
            .store()
            .find_active_session_by_token_hash(
                P,
                &weldid_core::crypto::hash_token(two.browser.cookie(COOKIE).unwrap()),
                two.app.now(),
            )
            .await
            .unwrap()
            .unwrap();
        two.browser.get("/accounts").await;
        let fields = [("account", bob_session.id.as_str()), ("action", "sign_out")];
        let fields = if page == "/logout" { &[][..] } else { &fields };
        two.browser.post_form(page, fields).await;
        assert!(!is_active(&two.app, &bob_session).await);

        // Unnamed, nobody is picked.
        let refused = ask(&mut two, "none").await;
        assert!(refused.contains("error=login_required"), "{refused}");
        let (verifier, challenge) = pkce_pair();
        let request = spa_request(&challenge)
            .with("prompt", "none")
            .with("id_token_hint", ada_tokens["id_token"].as_str().unwrap());
        let back = authorize(&mut two.browser, &request).await;
        let back = back.location().unwrap().to_owned();
        let tokens = exchange(&two.app, &back, &verifier).await;
        assert_eq!(
            jwt_claims(tokens["access_token"].as_str().unwrap())["sub"],
            two.ada.id.as_str()
        );
        assert_eq!(
            current_user(&two.app, &two.browser).await.as_deref(),
            Some(two.ada.id.as_str())
        );
        assert_eq!(two.browser.cookie(ACCOUNTS), None);
    }
}

#[tokio::test]
async fn signing_out_of_all_accounts() {
    let mut two = two().await;
    let bob_tokens = add_bob(&mut two).await;
    let out = two
        .browser
        .get(&format!(
            "/oauth/logout?all_accounts=1&id_token_hint={}",
            bob_tokens["id_token"].as_str().unwrap()
        ))
        .await;
    assert_eq!(out.location(), Some("/login"));
    assert!(!is_active(&two.app, &two.ada_session).await);
    assert_eq!(two.browser.cookie(ACCOUNTS), None);
    assert_eq!(two.browser.cookie(COOKIE), None);
}

#[tokio::test]
async fn logout_hint_names_the_account_and_is_confirmed() {
    let mut two = two().await;
    add_bob(&mut two).await;
    let page = two
        .browser
        .get(&format!(
            "/oauth/logout?client_id={SPA_CLIENT}&logout_hint={}",
            two.ada.id.as_str()
        ))
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("ada@example.com"));
    assert!(is_active(&two.app, &two.ada_session).await);
    let hint = page.form_field("logout_hint").unwrap();
    two.browser
        .post_form(
            "/oauth/logout",
            &[
                ("confirm", "1"),
                ("client_id", SPA_CLIENT),
                ("logout_hint", &hint),
            ],
        )
        .await;
    assert!(!is_active(&two.app, &two.ada_session).await);
    assert_eq!(
        current_user(&two.app, &two.browser).await.as_deref(),
        Some(two.bob.id.as_str())
    );
}

#[tokio::test]
async fn resetting_the_password_while_adding_an_account_keeps_the_first() {
    let mut two = two().await;
    let login = ask(&mut two, "select_account")
        .await
        .replace("/accounts", "/login");
    let ar = two.browser.get(&login).await.form_field("ar").unwrap();
    let page = two
        .browser
        .post_form("/forgot", &[("email", "bob@example.com"), ("ar", &ar)])
        .await;
    let code = code_for(&two.app, "bob@example.com").await;
    let done = two
        .browser
        .post_form(
            "/reset",
            &[
                ("flow", &flow_of(&page)),
                ("code", &code),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    let back = done.location().unwrap();
    assert!(back.starts_with(SPA_REDIRECT), "{back}");
    assert!(is_active(&two.app, &two.ada_session).await);
    let page = two.browser.get("/accounts").await.text();
    assert_eq!(page.matches("class=\"account-choice\"").count(), 2);
}

#[tokio::test]
async fn at_most_five_accounts() {
    let mut two = two().await;
    add_bob(&mut two).await;
    for name in ["c", "d", "e", "f"] {
        let email = format!("{name}@example.com");
        two.app.create_user(P, &email, TestApp::PASSWORD).await;
        let login = ask(&mut two, "login select_account").await;
        password_for(&mut two.browser, &login, &email).await;
    }
    let page = two.browser.get("/accounts").await.text();
    assert_eq!(page.matches("class=\"account-choice\"").count(), 5);
    assert!(
        !is_active(&two.app, &two.ada_session).await,
        "the first one is signed out"
    );
}

#[tokio::test]
async fn staff_has_one_account_per_browser() {
    let app = app().await;
    let ada = app
        .create_user(S, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, S, &ada).await;
    browser.set_cookie(ACCOUNTS, &"a".repeat(43));
    let page = browser.get("/staff/accounts").await;
    assert_ne!(page.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(S.accounts_cookie(), None);
}
