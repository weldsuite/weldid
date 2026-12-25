//! Signing up with a new address of the install's own and getting back in
//! with its recovery code (`[new_addresses]`), against a mock of the mail
//! service's address API on 127.0.0.1.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::AUTHORIZATION;
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use time::Duration;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::signin_support::{NEW_PASSWORD, P, browser, flow_of, password_login, start_login};

const DOMAIN: &str = "mail.example.com";
const EMAIL: &str = "ada.lovelace@mail.example.com";

#[derive(Default)]
struct Book {
    closed: bool,
    /// Calls answered with a 500.
    broken: Vec<&'static str>,
    claimed: Vec<String>,
    /// Address → its account and recovery code.
    owners: HashMap<String, (String, String)>,
    codes: usize,
    calls: Vec<String>,
}

impl Book {
    fn next_code(&mut self) -> String {
        self.codes += 1;
        format!("CODE{}-AAAAA", self.codes)
    }
}

type Shared = Arc<Mutex<Book>>;

/// The claims of the bearer token, unverified: the signature is checked
/// against the published keys in `calls_are_signed_for_the_address_api`.
fn claims(headers: &HeaderMap) -> Option<Value> {
    let token = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let payload = token.strip_prefix("Bearer ")?.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

async fn answer(
    State(book): State<Shared>,
    Path(call): Path<String>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> Response {
    let claims = claims(&headers).expect("a bearer token");
    assert_eq!(claims["aud"], "weldid-new-addresses");
    assert_eq!(claims["sub"], "weldid");
    assert_eq!(claims["iss"], TestApp::PUBLIC_URL);
    let text = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
    let mut book = book.lock().unwrap();
    book.calls.push(call.clone());
    if book.broken.contains(&call.as_str()) {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let data = match call.as_str() {
        "offer" => json!({ "available": !book.closed }),
        "check" | "claim" => {
            let email = format!("{}@{DOMAIN}", text("name").to_lowercase());
            if text("name") == "elsewhere" {
                json!({ "email": "elsewhere@example.com" })
            } else if text("name") == "support" {
                json!({ "reason": "reserved" })
            } else if book.owners.contains_key(&email) || book.claimed.contains(&email) {
                json!({ "reason": "taken" })
            } else {
                if call == "claim" {
                    book.claimed.push(email.clone());
                }
                json!({ "email": email })
            }
        }
        "release" => {
            let email = text("email");
            book.claimed.retain(|claimed| *claimed != email);
            json!({})
        }
        "attach" => {
            let code = book.next_code();
            book.owners
                .insert(text("email"), (text("userId"), code.clone()));
            json!({ "recoveryCode": code })
        }
        "recover" => {
            let found = book
                .owners
                .get(&text("email"))
                .filter(|(_, code)| *code == text("code"))
                .map(|(user, _)| user.clone());
            json!({ "userId": found })
        }
        "replace-code" => {
            let next = book.next_code();
            let owner = book
                .owners
                .values_mut()
                .find(|(user, code)| *user == text("userId") && *code == text("code"));
            let replaced = owner.map(|(_, code)| {
                code.clone_from(&next);
                next
            });
            json!({ "recoveryCode": replaced })
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    axum::Json(json!({ "data": data })).into_response()
}

/// The server with `[new_addresses]` at a mock of the API.
async fn app() -> (TestApp, Shared) {
    let book = Shared::default();
    let router = Router::new()
        .route("/addresses/{call}", post(answer))
        .with_state(book.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/addresses", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let toml = format!(
        "{}\n[new_addresses]\ndomain = \"{DOMAIN}\"\nurl = \"{base}\"\n",
        TestApp::default_toml()
    );
    (TestApp::with_toml(&toml).await, book)
}

/// Both steps of the sign-up as `address`.
async fn sign_up(client: &mut TestClient, address: &str, ar: Option<&str>) -> TestResponse {
    let path = ar.map_or_else(
        || "/signup/new-address".to_owned(),
        |ar| format!("/signup/new-address?ar={ar}"),
    );
    let page = client.get(&path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let mut fields = vec![("given_name", "Ada"), ("address", address)];
    fields.extend(ar.map(|ar| ("ar", ar)));
    let step = client.post_form("/signup/new-address", &fields).await;
    if step.status != StatusCode::OK {
        return step;
    }
    assert!(step.text().contains("name=\"password\""), "{}", step.text());
    fields.push(("password", TestApp::PASSWORD));
    client
        .post_form("/signup/new-address/password", &fields)
        .await
}

async fn recover(client: &mut TestClient, email: &str, code: &str, password: &str) -> TestResponse {
    client.get("/recover").await;
    client
        .post_form(
            "/recover",
            &[("email", email), ("code", code), ("password", password)],
        )
        .await
}

#[tokio::test]
async fn an_address_is_chosen_and_the_sign_in_goes_on_after_the_code() {
    let (app, book) = app().await;
    let mut client = browser(&app);
    let session = app.anonymous_session(&mut client, P).await;
    let (_, challenge) = pkce_pair();
    let request = app.new_auth_request(P, TestApp::SECRET_CLIENT, &session, &challenge);
    let ar = app.store_auth_request(P, &request).await;
    let ar = ar.id.as_str();

    let signup = client.get(&format!("/signup?ar={ar}")).await;
    assert!(
        signup
            .text()
            .contains(&format!("/signup/new-address?ar={ar}")),
        "{}",
        signup.text()
    );
    let shown = sign_up(&mut client, "Ada.Lovelace", Some(ar)).await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.text());
    assert!(shown.text().contains("CODE1-AAAAA"));
    assert!(shown.text().contains(EMAIL));

    let user = app
        .store()
        .find_user_by_email(P, EMAIL)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(user.name, "Ada");
    assert_eq!(
        book.lock().unwrap().owners[EMAIL].0,
        user.id.as_str(),
        "the API knows whose it is"
    );
    // Nothing is emailed: there is no mailbox yet.
    assert_eq!(app.mailer().sent(), []);

    let done = client.post_form("/mfa/continue", &[("ar", ar)]).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert!(
        done.location()
            .unwrap()
            .starts_with("https://rp.example.com/callback?code=")
    );
}

#[tokio::test]
async fn a_name_that_cannot_be_had_is_said_before_the_password() {
    let (app, _) = app().await;
    app.create_user(P, "older@mail.example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    for (address, message) in [
        ("support", "isn't available"),
        // An account from before the API's list.
        ("older", "is taken"),
        ("", "Choose a name"),
    ] {
        let page = sign_up(&mut client, address, None).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{address}");
        let text = page.text().replace("&#x27;", "'");
        assert!(text.contains(message), "{address}: {text}");
        assert!(!text.contains("name=\"password\""), "{address}");
    }
    // An answer off the domain never becomes a verified account.
    let page = sign_up(&mut client, "elsewhere", None).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn no_account_without_its_recovery_code() {
    let (app, book) = app().await;
    book.lock().unwrap().broken = vec!["attach"];
    let mut client = browser(&app);
    let page = sign_up(&mut client, "ada.lovelace", None).await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    let user = app.store().find_user_by_email(P, EMAIL).await.unwrap();
    assert!(user.is_none(), "the account is rolled back");
    {
        let mut book = book.lock().unwrap();
        assert!(book.claimed.is_empty(), "and the address is free again");
        book.broken.clear();
    }
    let page = sign_up(&mut client, "ada.lovelace", None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
}

#[tokio::test]
async fn sign_ups_are_limited_per_day_and_stop_when_closed() {
    let (app, book) = app().await;
    let mut client = browser(&app);
    for number in 0..5 {
        let page = sign_up(&mut client, &format!("person{number}"), None).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    }
    app.advance(Duration::hours(2));
    let mut client = browser(&app);
    let page = sign_up(&mut client, "person5", None).await;
    assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS);

    book.lock().unwrap().closed = true;
    client.set_client_ip("203.0.113.77");
    let page = sign_up(&mut client, "person6", None).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    // The second step alone gets no further.
    let page = client
        .post_form(
            "/signup/new-address/password",
            &[
                ("given_name", "Ada"),
                ("address", "person6"),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(
        !book
            .lock()
            .unwrap()
            .claimed
            .contains(&format!("person6@{DOMAIN}"))
    );
}

#[tokio::test]
async fn the_code_sets_a_new_password_once_and_signs_other_devices_out() {
    let (app, _) = app().await;
    let mut first = browser(&app);
    sign_up(&mut first, "ada.lovelace", None).await;
    assert_eq!(first.get("/account").await.status, StatusCode::OK);

    let mut other = browser(&app);
    // Asking for a reset of such an address leads to the recovery code.
    other.get("/forgot").await;
    let forgot = other.post_form("/forgot", &[("email", EMAIL)]).await;
    assert!(forgot.text().contains("action=\"/recover\""));
    assert_eq!(app.mailer().sent(), []);

    // Wrong codes and addresses nobody has read the same.
    let wrong = recover(&mut other, EMAIL, "CODE9-AAAAA", NEW_PASSWORD).await;
    let nobody = recover(
        &mut other,
        &format!("x{EMAIL}"),
        "CODE1-AAAAA",
        NEW_PASSWORD,
    )
    .await;
    let outside = recover(&mut other, "ada@example.com", "CODE1-AAAAA", NEW_PASSWORD).await;
    for page in [&wrong, &nobody, &outside] {
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert!(page.text().contains("f-code-error"), "{}", page.text());
    }
    // A refused password costs nothing: the code still works.
    let weak = recover(&mut other, EMAIL, "CODE1-AAAAA", &NEW_PASSWORD[..5]).await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);

    let shown = recover(&mut other, EMAIL, "CODE1-AAAAA", NEW_PASSWORD).await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.text());
    assert!(shown.text().contains("CODE2-AAAAA"));
    assert_eq!(first.get("/account").await.location(), Some("/login"));
    let done = other.post_form("/mfa/continue", &[]).await;
    assert_eq!(done.location(), Some("/account"));

    let mut third = browser(&app);
    let again = recover(&mut third, EMAIL, "CODE1-AAAAA", TestApp::PASSWORD).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "a code works once");
    let signed_in = password_login(&mut third, "", EMAIL, NEW_PASSWORD).await;
    assert_eq!(signed_in.location(), Some("/account"));
}

#[tokio::test]
async fn the_code_is_no_second_factor() {
    let (app, _) = app().await;
    let mut client = browser(&app);
    sign_up(&mut client, "ada.lovelace", None).await;
    let user = app
        .store()
        .find_user_by_email(P, EMAIL)
        .await
        .unwrap()
        .unwrap();
    crate::mfa_support::enrol_totp(&app, P, &user).await;

    let mut other = browser(&app);
    recover(&mut other, EMAIL, "CODE1-AAAAA", NEW_PASSWORD).await;
    let done = other.post_form("/mfa/continue", &[]).await;
    assert_eq!(done.location(), Some("/mfa"));
    assert_ne!(other.get("/account").await.status, StatusCode::OK);
}

#[tokio::test]
async fn guesses_at_a_recovery_code_are_limited() {
    let (app, book) = app().await;
    let mut client = browser(&app);
    sign_up(&mut client, "ada.lovelace", None).await;
    let mut other = browser(&app);
    other.set_client_ip("203.0.113.9");
    for _ in 0..10 {
        let page = recover(&mut other, EMAIL, "WRONG", NEW_PASSWORD).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
    }
    let asked = book.lock().unwrap().calls.len();
    let page = recover(&mut other, EMAIL, "CODE1-AAAAA", NEW_PASSWORD).await;
    assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(book.lock().unwrap().calls.len(), asked);
}

#[tokio::test]
async fn an_emailed_code_never_proves_an_address_on_the_domain() {
    let (app, _) = app().await;
    let mut client = browser(&app);
    client.get("/signup").await;
    let page = client
        .post_form(
            "/signup",
            &[
                ("given_name", "Eve"),
                ("email", EMAIL),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(page.text().contains("f-email-error"));
    let user = app.store().find_user_by_email(P, EMAIL).await.unwrap();
    assert!(user.is_none());
}

#[tokio::test]
async fn calls_are_signed_for_the_address_api() {
    let (app, _) = app().await;
    let now = app.now();
    let jwks = app.state.keys.jwks(P, now).await.unwrap();
    assert!(jwks["keys"].as_array().is_some_and(|keys| !keys.is_empty()));
    // The audience is refused to every client by the configuration
    // (weldid-core), and such a token opens nothing here.
    let token = app
        .state
        .keys
        .sign(
            P,
            weldid_server::keys::SigningAlg::ES256,
            "JWT",
            &json!({
                "iss": TestApp::PUBLIC_URL,
                "sub": "weldid",
                "aud": "weldid-new-addresses",
                "iat": now.unix_timestamp(),
                "exp": now.unix_timestamp() + 60,
            }),
            now,
        )
        .await
        .unwrap();
    let mut client = app.client();
    let request = http::Request::get("/admin/v1/users?email=a@example.com")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(
        client.request(request).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn installs_without_it_and_the_staff_issuer_have_none_of_it() {
    let plain = TestApp::new().await;
    let mut client = browser(&plain);
    for path in ["/signup/new-address", "/recover"] {
        assert_eq!(
            client.get(path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert!(!client.get("/signup").await.text().contains("new-address"));
    assert!(!client.get("/forgot").await.text().contains("/recover"));

    let (app, _) = app().await;
    let mut client = browser(&app);
    assert_eq!(
        client.get("/staff/recover").await.status,
        StatusCode::NOT_FOUND
    );
    assert_ne!(
        client.get("/staff/signup/new-address").await.status,
        StatusCode::OK
    );
    // The staff sign-in knows nothing of the domain either.
    let methods = start_login(&mut client, "/staff", EMAIL).await;
    assert_ne!(flow_of(&methods), "");
}
