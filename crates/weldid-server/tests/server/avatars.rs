//! Letter avatars: `GET /avatars/v1/{file}`, and the `picture` of a user
//! without one of their own (userinfo here; the ID token in `tokens`, the
//! admin API in `admin_api`).

use axum::body::Body;
use http::{Request, StatusCode};
use weldid_core::avatar::Avatar;
use weldid_server::testing::{TestApp, TestClient, TestResponse};
use weldid_store::users::{ProfileUpdate, User};

use crate::signin_support::{P, S};

async fn userinfo(client: &mut TestClient, prefix: &str, token: &str) -> TestResponse {
    client
        .request(
            Request::get(format!("{prefix}/oauth/userinfo"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
}

/// The `picture` userinfo gives `user` (scope `openid profile`).
async fn picture_of(app: &TestApp, user: &User) -> Option<String> {
    let (prefix, client_id) = if user.issuer == S {
        ("/staff", TestApp::STAFF_CLIENT)
    } else {
        ("", TestApp::PUBLIC_CLIENT)
    };
    let token = app
        .mint_access_token(user.issuer, client_id, user.id.as_str(), "openid profile")
        .await;
    let response = userinfo(&mut app.client(), prefix, &token).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()["picture"].as_str().map(str::to_owned)
}

async fn update(app: &TestApp, user: &User, update: ProfileUpdate) {
    app.store()
        .update_user_profile(
            app.store().pool(),
            user.issuer,
            &user.id,
            &update,
            app.now(),
        )
        .await
        .unwrap();
}

/// The route draws what the file name says, for anyone: an SVG, cached for
/// a year, that another origin may put in an `<img>`, without a cookie,
/// and under the same CSP and `nosniff` as every response.
#[tokio::test]
async fn avatar_route_serves_the_letter_on_its_colour() {
    let app = TestApp::new().await;
    let response = app.client().get("/avatars/v1/5-416.svg").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("content-type"),
        Some("image/svg+xml; charset=utf-8")
    );
    assert_eq!(
        response.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(
        response.header("cross-origin-resource-policy"),
        Some("cross-origin")
    );
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert!(
        response
            .header("content-security-policy")
            .is_some_and(|csp| csp.starts_with("default-src 'none';"))
    );
    assert!(response.header("set-cookie").is_none());
    let svg = response.text();
    assert_eq!(svg, Avatar::from_file_name("5-416.svg").unwrap().svg());
    assert!(svg.contains("fill=\"#1565C0\"") && svg.contains(">&#x416;</text>"));
}

/// Only the one file name of each picture: anything else is a 404 that is
/// not cached. One set for the origin, none under the staff prefix.
#[tokio::test]
async fn only_canonical_avatar_names_are_served() {
    let app = TestApp::new().await;
    let mut client = app.client();
    for path in [
        "/avatars/v1/",
        "/avatars/v1/5-416",
        "/avatars/v1/5-416.png",
        "/avatars/v1/12-41.svg",
        "/avatars/v1/05-41.svg",
        "/avatars/v1/3-61.svg",
        "/avatars/v1/3-3c.svg",
        "/avatars/v1/3-41.svg/x",
        "/avatars/v2/3-41.svg",
        "/staff/avatars/v1/3-41.svg",
    ] {
        let response = client.get(path).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(response.header("cache-control"), Some("no-store"), "{path}");
    }
}

/// A user without a picture of their own gets their letter avatar: the
/// first letter of their given name on the colour of their id. It follows
/// a rename (a new URL, the same colour); a picture of their own replaces
/// it, and clearing that brings it back.
#[tokio::test]
async fn a_user_without_a_picture_gets_their_letter_avatar() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let avatar = Avatar::of(ada.id.as_str(), Some("Test"), "Test User", &ada.email).unwrap();
    assert_eq!(avatar.letter(), 'T');
    let url = avatar.url(TestApp::PUBLIC_URL);
    assert_eq!(picture_of(&app, &ada).await.as_deref(), Some(url.as_str()));
    // The URL is on the public origin and serves the picture.
    let path = url.strip_prefix(TestApp::PUBLIC_URL).unwrap();
    let served = app.client().get(path).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.text(), avatar.svg());

    // A rename: the new letter on the same colour.
    update(
        &app,
        &ada,
        ProfileUpdate {
            name: Some("Ada Lovelace".to_owned()),
            given_name: Some(Some("ada".to_owned())),
            family_name: Some(Some("Lovelace".to_owned())),
            ..ProfileUpdate::default()
        },
    )
    .await;
    let renamed = Avatar::of(ada.id.as_str(), Some("ada"), "Ada Lovelace", &ada.email).unwrap();
    assert_eq!(renamed.letter(), 'A');
    assert_eq!(renamed.color(), avatar.color());
    assert_eq!(
        picture_of(&app, &ada).await,
        Some(renamed.url(TestApp::PUBLIC_URL))
    );

    // A picture of her own wins; clearing it brings the letter back.
    update(
        &app,
        &ada,
        ProfileUpdate {
            picture_url: Some(Some("https://cdn.example.com/ada.png".to_owned())),
            ..ProfileUpdate::default()
        },
    )
    .await;
    assert_eq!(
        picture_of(&app, &ada).await.as_deref(),
        Some("https://cdn.example.com/ada.png")
    );
    update(
        &app,
        &ada,
        ProfileUpdate {
            picture_url: Some(None),
            ..ProfileUpdate::default()
        },
    )
    .await;
    assert_eq!(
        picture_of(&app, &ada).await,
        Some(renamed.url(TestApp::PUBLIC_URL))
    );
}

/// Without a given name, the letter comes from the name, then from the
/// address. Staff users get one too, from the same origin-wide route.
#[tokio::test]
async fn letter_falls_back_to_the_name_then_the_address() {
    let app = TestApp::new().await;
    let ops = app
        .create_user(S, "zed@example.com", TestApp::PASSWORD)
        .await;
    update(
        &app,
        &ops,
        ProfileUpdate {
            name: Some("Morgan".to_owned()),
            given_name: Some(None),
            family_name: Some(None),
            ..ProfileUpdate::default()
        },
    )
    .await;
    let picture = picture_of(&app, &ops).await.unwrap();
    let file = picture
        .strip_prefix(&format!("{}/avatars/v1/", TestApp::PUBLIC_URL))
        .unwrap();
    assert_eq!(Avatar::from_file_name(file).unwrap().letter(), 'M');

    update(
        &app,
        &ops,
        ProfileUpdate {
            name: Some(String::new()),
            ..ProfileUpdate::default()
        },
    )
    .await;
    let picture = picture_of(&app, &ops).await.unwrap();
    let file = picture
        .strip_prefix(&format!("{}/avatars/v1/", TestApp::PUBLIC_URL))
        .unwrap();
    assert_eq!(Avatar::from_file_name(file).unwrap().letter(), 'Z');
}
