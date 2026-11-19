//! The admin API (`/admin/v1`): bearer authentication (audience, client
//! credentials only, the platform issuer's keys, scope per route), users,
//! sessions and the event feed (rules 12, 13, 14).

use http::{Method, StatusCode};
use serde_json::json;
use weldid_core::avatar::Avatar;
use weldid_server::testing::TestApp;

use crate::signin_support::{ALL_SCOPES, P, S, admin, admin_token, browser};

#[tokio::test]
async fn admin_auth_is_refused_without_the_right_token() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let path = "/admin/v1/users?email=ada@example.com";

    // No token.
    let none = admin(&mut client, Method::GET, path, None, None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(none.json()["error"]["code"], "missing_token");
    assert!(none.header("www-authenticate").is_some());
    // Garbage.
    let garbage = admin(&mut client, Method::GET, path, Some("not.a.jwt"), None).await;
    assert_eq!(garbage.status, StatusCode::UNAUTHORIZED);
    assert_eq!(garbage.json()["error"]["code"], "invalid_token");
    // Another audience (a client whose tokens are for weldsuite-api).
    let wrong_aud = app
        .mint_access_token(
            P,
            TestApp::PUBLIC_CLIENT,
            TestApp::PUBLIC_CLIENT,
            ALL_SCOPES,
        )
        .await;
    let refused = admin(&mut client, Method::GET, path, Some(&wrong_aud), None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    // A staff token: other keys, other issuer.
    let staff = app
        .mint_access_token(S, TestApp::STAFF_CLIENT, TestApp::STAFF_CLIENT, ALL_SCOPES)
        .await;
    let refused = admin(&mut client, Method::GET, path, Some(&staff), None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    // A user's token, even of the admin client.
    let user = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let user_token = app
        .mint_access_token(P, TestApp::JWT_CLIENT, user.id.as_str(), ALL_SCOPES)
        .await;
    let refused = admin(&mut client, Method::GET, path, Some(&user_token), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    // Expired.
    let token = admin_token(&app, ALL_SCOPES).await;
    app.advance(time::Duration::minutes(11));
    let expired = admin(&mut client, Method::GET, path, Some(&token), None).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    // Unknown paths need a token too, then 404.
    let unknown = admin(&mut client, Method::GET, "/admin/v1/nothing", None, None).await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    let token = admin_token(&app, ALL_SCOPES).await;
    let unknown = admin(
        &mut client,
        Method::GET,
        "/admin/v1/nothing",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json()["error"]["code"], "not_found");
    // The admin API is not on the staff prefix.
    let staff_path = admin(
        &mut client,
        Method::GET,
        "/staff/admin/v1/users?email=a@b.co",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(staff_path.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_scope_checked_per_route() {
    let app = TestApp::new().await;
    let user = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let id = user.id.as_str();
    let routes: Vec<(Method, String, Option<serde_json::Value>, &str)> = vec![
        (
            Method::GET,
            format!("/admin/v1/users/{id}"),
            None,
            "weldid:users.read",
        ),
        (
            Method::GET,
            "/admin/v1/users?email=ada@example.com".to_owned(),
            None,
            "weldid:users.read",
        ),
        (
            Method::POST,
            "/admin/v1/users".to_owned(),
            Some(json!({ "email": "new@example.com" })),
            "weldid:users.write",
        ),
        (
            Method::PATCH,
            format!("/admin/v1/users/{id}"),
            Some(json!({ "givenName": "Ada" })),
            "weldid:users.write",
        ),
        (
            Method::GET,
            format!("/admin/v1/users/{id}/sessions"),
            None,
            "weldid:sessions",
        ),
        (
            Method::GET,
            "/admin/v1/events".to_owned(),
            None,
            "weldid:events.read",
        ),
    ];
    for (method, path, body, scope) in &routes {
        for other in ALL_SCOPES.split(' ').filter(|other| other != scope) {
            let token = admin_token(&app, other).await;
            let response = admin(
                &mut client,
                method.clone(),
                path,
                Some(&token),
                body.as_ref(),
            )
            .await;
            assert_eq!(
                response.status,
                StatusCode::FORBIDDEN,
                "{method} {path} with {other}"
            );
            assert_eq!(response.json()["error"]["code"], "insufficient_scope");
        }
        let token = admin_token(&app, scope).await;
        let response = admin(
            &mut client,
            method.clone(),
            path,
            Some(&token),
            body.as_ref(),
        )
        .await;
        assert!(
            response.status.is_success(),
            "{method} {path}: {}",
            response.text()
        );
    }
}

#[tokio::test]
async fn users_can_be_read_created_updated_and_deleted() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let token = admin_token(&app, ALL_SCOPES).await;
    let token = Some(token.as_str());

    let created = admin(
        &mut client,
        Method::POST,
        "/admin/v1/users",
        token,
        Some(&json!({
            "email": "Grace@Example.com",
            "givenName": "Grace",
            "familyName": "Hopper",
            "locale": "nl",
            "metadata": { "workspace": "ws_1" },
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let user = created.json()["data"].clone();
    let id = user["id"].as_str().unwrap().to_owned();
    // No picture of her own: her letter avatar.
    let avatar = Avatar::of(&id, Some("Grace"), "Grace Hopper", "Grace@Example.com").unwrap();
    for (field, value) in [
        ("email", json!("Grace@Example.com")),
        ("emailVerified", json!(false)),
        ("name", json!("Grace Hopper")),
        ("givenName", json!("Grace")),
        ("familyName", json!("Hopper")),
        ("picture", json!(avatar.url(TestApp::PUBLIC_URL))),
        ("locale", json!("nl")),
        ("status", json!("active")),
        ("metadata", json!({ "workspace": "ws_1" })),
        ("deletedAt", json!(null)),
    ] {
        assert_eq!(user[field], value, "{field}");
    }
    assert!(user["createdAt"].is_string() && user["updatedAt"].is_string());
    let stored = app
        .store()
        .find_user_by_email(P, "grace@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(stored.password_hash.is_none(), "no password via the API");

    // Same address again: 409. A password field: 400.
    let again = admin(
        &mut client,
        Method::POST,
        "/admin/v1/users",
        token,
        Some(&json!({ "email": "grace@example.com" })),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    let with_password = admin(
        &mut client,
        Method::POST,
        "/admin/v1/users",
        token,
        Some(&json!({ "email": "x@example.com", "password": "hunter2hunter2" })),
    )
    .await;
    assert_eq!(with_password.status, StatusCode::BAD_REQUEST);

    // Read by id and by email (normalised).
    let read = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/users/{id}"),
        token,
        None,
    )
    .await;
    assert_eq!(read.json()["data"]["id"], id.as_str());
    let found = admin(
        &mut client,
        Method::GET,
        "/admin/v1/users?email=GRACE%40example.com",
        token,
        None,
    )
    .await;
    assert_eq!(found.json()["data"][0]["id"], id.as_str());
    assert_eq!(found.json()["pagination"]["hasMore"], false);
    let none = admin(
        &mut client,
        Method::GET,
        "/admin/v1/users?email=nobody%40example.com",
        token,
        None,
    )
    .await;
    assert_eq!(none.json()["data"], json!([]));
    let missing = admin(
        &mut client,
        Method::GET,
        "/admin/v1/users/usr_00000000000000000000000000",
        token,
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // PATCH: metadata replaced whole, null clears, name follows the parts.
    let patched = admin(
        &mut client,
        Method::PATCH,
        &format!("/admin/v1/users/{id}"),
        token,
        Some(&json!({ "familyName": null, "metadata": { "plan": "pro" }, "picture": "https://cdn.example.com/g.png" })),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.text());
    let user = &patched.json()["data"];
    assert_eq!(user["familyName"], json!(null));
    assert_eq!(user["name"], "Grace");
    assert_eq!(user["metadata"], json!({ "plan": "pro" }));
    assert_eq!(user["picture"], "https://cdn.example.com/g.png");
    for bad in [
        json!({ "metadata": [1, 2] }),
        json!({ "locale": "fr" }),
        json!({ "picture": "javascript:alert(1)" }),
        json!({ "email": "other@example.com" }),
    ] {
        let refused = admin(
            &mut client,
            Method::PATCH,
            &format!("/admin/v1/users/{id}"),
            token,
            Some(&bad),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{bad}");
    }

    // DELETE: anonymised, sessions revoked, gone from the API.
    let mut browser_of_grace = browser(&app);
    let grace_session = app.sign_in_as(&mut browser_of_grace, P, &stored).await;
    let deleted = admin(
        &mut client,
        Method::DELETE,
        &format!("/admin/v1/users/{id}"),
        token,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/users/{id}"),
        token,
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(
        app.store()
            .find_active_session(P, &grace_session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    // The feed tells the story.
    let events = admin(&mut client, Method::GET, "/admin/v1/events", token, None).await;
    let kinds: Vec<_> = events.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, vec!["user.created", "user.updated", "user.deleted"]);
}

#[tokio::test]
async fn admin_patch_cannot_set_email_verified() {
    let app = TestApp::new().await;
    let user = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let token = admin_token(&app, ALL_SCOPES).await;
    for body in [
        json!({ "emailVerified": true }),
        json!({ "email_verified": true }),
        json!({ "givenName": "Ann", "emailVerified": true }),
        json!({ "status": "active" }),
        json!({ "passwordHash": "x" }),
    ] {
        let refused = admin(
            &mut client,
            Method::PATCH,
            &format!("/admin/v1/users/{}", user.id),
            Some(&token),
            Some(&body),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{body}");
    }
    let stored = app
        .store()
        .find_user_by_id(P, &user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.email_verified_at.is_none());
    assert_eq!(stored.given_name.as_deref(), Some("Test"));
}

#[tokio::test]
async fn sessions_can_be_listed_read_and_revoked() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut ada_browser = browser(&app);
    let session = app.sign_in_as(&mut ada_browser, P, &ada).await;
    let mut client = browser(&app);
    let token = admin_token(&app, "weldid:sessions weldid:events.read").await;
    let token = Some(token.as_str());

    let list = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/users/{}/sessions", ada.id),
        token,
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);
    let items = list.json()["data"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], session.id.as_str());
    assert_eq!(items[0]["userId"], ada.id.as_str());
    assert_eq!(items[0]["active"], true);
    assert!(items[0].get("csrfToken").is_none() && items[0].get("tokenHash").is_none());

    let one = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/sessions/{}", session.id),
        token,
        None,
    )
    .await;
    assert_eq!(one.json()["data"]["active"], true);
    let revoked = admin(
        &mut client,
        Method::DELETE,
        &format!("/admin/v1/sessions/{}", session.id),
        token,
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(ada_browser.get("/account").await.location(), Some("/login"));
    // Still readable, no longer active; revoking again is fine.
    let one = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/sessions/{}", session.id),
        token,
        None,
    )
    .await;
    assert_eq!(one.json()["data"]["active"], false);
    assert!(one.json()["data"]["revokedAt"].is_string());
    let again = admin(
        &mut client,
        Method::DELETE,
        &format!("/admin/v1/sessions/{}", session.id),
        token,
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let events = admin(&mut client, Method::GET, "/admin/v1/events", token, None).await;
    let revocations = events.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "session.revoked")
        .count();
    assert_eq!(revocations, 1);

    // Anonymous sessions and unknown ids are not found.
    let anonymous = app.anonymous_session(&mut browser(&app), P).await;
    for id in [
        anonymous.id.as_str(),
        "ses_00000000000000000000000000",
        "garbage",
    ] {
        let missing = admin(
            &mut client,
            Method::GET,
            &format!("/admin/v1/sessions/{id}"),
            token,
            None,
        )
        .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{id}");
    }
    // A staff user's session is not a platform session.
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let staff_session = app.sign_in_as(&mut browser(&app), S, &eve).await;
    let other_issuer = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/sessions/{}", staff_session.id),
        token,
        None,
    )
    .await;
    assert_eq!(other_issuer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_are_paged_with_a_cursor() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let token = admin_token(&app, ALL_SCOPES).await;
    let token = Some(token.as_str());
    for n in 0..7 {
        let created = admin(
            &mut client,
            Method::POST,
            "/admin/v1/users",
            token,
            Some(&json!({ "email": format!("user{n}@example.com") })),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED);
    }
    let mut seen = Vec::new();
    let mut after = "0".to_owned();
    let mut pages = 0;
    loop {
        let page = admin(
            &mut client,
            Method::GET,
            &format!("/admin/v1/events?after={after}&limit=3"),
            token,
            None,
        )
        .await;
        assert_eq!(page.status, StatusCode::OK);
        let body = page.json();
        let data = body["data"].as_array().unwrap();
        pages += 1;
        for event in data {
            assert!(event["id"].is_i64());
            assert!(event["at"].is_string());
            assert_eq!(event["kind"], "user.created");
            assert!(event["userId"].is_string());
            assert!(event["data"]["email"].is_string());
            seen.push(event["id"].as_i64().unwrap());
        }
        if body["pagination"]["hasMore"] == false {
            break;
        }
        after = body["pagination"]["cursor"].as_str().unwrap().to_owned();
        assert_eq!(
            after,
            data.last().unwrap()["id"].as_i64().unwrap().to_string()
        );
    }
    assert_eq!(pages, 3);
    assert_eq!(seen.len(), 7);
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]));
    // An empty page has no cursor.
    let last = seen.last().unwrap();
    let empty = admin(
        &mut client,
        Method::GET,
        &format!("/admin/v1/events?after={last}"),
        token,
        None,
    )
    .await;
    assert_eq!(empty.json()["data"], json!([]));
    assert_eq!(empty.json()["pagination"]["cursor"], json!(null));
    assert_eq!(empty.json()["pagination"]["hasMore"], false);
    // Limits.
    for query in ["limit=0", "limit=501", "after=-1", "after=x"] {
        let refused = admin(
            &mut client,
            Method::GET,
            &format!("/admin/v1/events?{query}"),
            token,
            None,
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{query}");
    }
    let max = admin(
        &mut client,
        Method::GET,
        "/admin/v1/events?limit=500",
        token,
        None,
    )
    .await;
    assert_eq!(max.status, StatusCode::OK);
}
