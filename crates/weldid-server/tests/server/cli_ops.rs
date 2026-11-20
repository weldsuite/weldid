//! What the `weldid` commands do (`weldid_server::admin::cli`): every
//! configuration problem at once (`check-config`), and the `admin` user
//! and staff commands on the store, with their audit and outbox events.
//! Argument parsing is tested in the binary (`bins/weldid`).

use http::StatusCode;
use weldid_server::admin::cli::{
    self, CliError, NewAccount, UserRef, config_problems, is_valid_role,
};
use weldid_server::testing::TestApp;
use weldid_store::users::UserStatus;

use crate::signin_support::{P, S, browser};

const URL: &str = TestApp::PUBLIC_URL;

fn env(name: &str) -> Option<String> {
    TestApp::test_env().get(name).cloned()
}

#[tokio::test]
async fn check_config_prints_every_problem() {
    // The test configuration is fine.
    assert!(config_problems(&TestApp::default_toml(), &env).is_ok());

    // Several problems: all of them, one per entry.
    let broken = TestApp::default_toml()
        .replace(
            "public_url = \"http://localhost:8080\"",
            "public_url = \"http://auth.example.com/\"",
        )
        .replace(
            "ops_listen = \"127.0.0.1:9090\"",
            "ops_listen = \"127.0.0.1:8080\"",
        )
        .replace("trusted_proxy_hops = 1", "trusted_proxy_hops = 40");
    let problems = config_problems(&broken, &env).unwrap_err();
    assert!(problems.len() >= 3, "{problems:?}");
    assert!(
        problems.iter().any(|p| p.contains("public_url")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("ops_listen")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("trusted_proxy_hops")),
        "{problems:?}"
    );

    // Missing secrets are named, never shown.
    let problems = config_problems(&TestApp::default_toml(), &|_| None).unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("WELDID_MASTER_KEY")),
        "{problems:?}"
    );
    let with_secret = config_problems(&TestApp::default_toml(), &|name| {
        if name == "WELDID_MASTER_KEY" {
            Some("dG9vIHNob3J0".to_owned())
        } else {
            env(name)
        }
    })
    .unwrap_err();
    assert!(with_secret.iter().all(|p| !p.contains("dG9vIHNob3J0")));

    // Not TOML at all.
    let problems = config_problems("public_url = ", &env).unwrap_err();
    assert_eq!(problems.len(), 1);

    // A logo that isn't there.
    let toml = TestApp::default_toml().replace(
        "[mail]",
        "[branding]\nlogo_path = \"/no/such/logo.svg\"\n\n[mail]",
    );
    let problems = config_problems(&toml, &env).unwrap_err();
    assert!(
        problems.iter().any(|p| p.contains("logo_path")),
        "{problems:?}"
    );
}

#[tokio::test]
async fn admin_user_commands() {
    let app = TestApp::new().await;
    let store = app.store();
    let now = app.now();
    let account = NewAccount {
        email: "Grace@Example.com".to_owned(),
        name: "Grace  Brewster Hopper".to_owned(),
        roles: Vec::new(),
    };
    let grace = cli::create_user(store, P, URL, &account, now)
        .await
        .unwrap();
    assert_eq!(grace.email_normalized, "grace@example.com");
    assert_eq!(grace.given_name.as_deref(), Some("Grace"));
    assert_eq!(grace.family_name.as_deref(), Some("Brewster Hopper"));
    assert!(grace.password_hash.is_none() && grace.email_verified_at.is_none());
    assert!(matches!(
        cli::create_user(store, P, URL, &account, now).await,
        Err(CliError::EmailTaken)
    ));
    assert!(matches!(
        cli::create_user(
            store,
            P,
            URL,
            &NewAccount {
                email: "nope".to_owned(),
                ..account.clone()
            },
            now
        )
        .await,
        Err(CliError::Invalid(_))
    ));

    // Disable: sessions revoked; enable again.
    let mut client = browser(&app);
    let user = store.find_user_by_id(P, &grace.id).await.unwrap().unwrap();
    app.sign_in_with(
        &mut client,
        P,
        &user,
        weldid_core::factor::FactorKind::EmailCode,
    )
    .await;
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    let by_email = UserRef::Email("grace@EXAMPLE.com".to_owned());
    let disabled = cli::set_active(store, P, URL, &by_email, false, now)
        .await
        .unwrap();
    assert_eq!(disabled.status, UserStatus::Disabled);
    assert_eq!(client.get("/account").await.location(), Some("/login"));
    let enabled = cli::set_active(store, P, URL, &UserRef::Id(grace.id.to_string()), true, now)
        .await
        .unwrap();
    assert_eq!(enabled.status, UserStatus::Active);

    // Revoke sessions.
    let mut a = browser(&app);
    let mut b = browser(&app);
    app.sign_in_with(&mut a, P, &user, weldid_core::factor::FactorKind::EmailCode)
        .await;
    app.sign_in_with(&mut b, P, &user, weldid_core::factor::FactorKind::EmailCode)
        .await;
    let revoked = cli::revoke_sessions(store, P, &by_email, now)
        .await
        .unwrap();
    assert_eq!(revoked.len(), 2);
    assert_eq!(a.get("/account").await.location(), Some("/login"));

    // Not found, and the wrong issuer.
    assert!(matches!(
        cli::set_active(
            store,
            P,
            URL,
            &UserRef::Email("nobody@example.com".to_owned()),
            false,
            now
        )
        .await,
        Err(CliError::NotFound)
    ));
    assert!(matches!(
        cli::revoke_sessions(store, S, &by_email, now).await,
        Err(CliError::NotFound)
    ));
    assert!(matches!(
        cli::set_active(store, P, URL, &UserRef::Id("usr_x".to_owned()), true, now).await,
        Err(CliError::Invalid(_))
    ));

    // Everything is in the outbox, in order.
    let kinds: Vec<_> = store
        .list_outbox_events_after(P, 0, 50)
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(
        kinds,
        vec![
            "user.created",
            "user.updated",
            "session.revoked",
            "user.updated",
            "session.revoked",
            "session.revoked",
        ]
    );
}

#[tokio::test]
async fn admin_staff_add_creates_a_staff_user_who_sets_a_password_by_reset() {
    let app = TestApp::new().await;
    let eve = cli::create_user(
        app.store(),
        S,
        URL,
        &NewAccount {
            email: "eve@example.com".to_owned(),
            name: "Eve".to_owned(),
            roles: vec!["support".to_owned(), "billing".to_owned()],
        },
        app.now(),
    )
    .await
    .unwrap();
    assert_eq!(eve.issuer, S);
    assert_eq!(
        eve.metadata["roles"],
        serde_json::json!(["support", "billing"])
    );
    assert!(
        app.store()
            .find_user_by_email(P, "eve@example.com")
            .await
            .unwrap()
            .is_none(),
        "not a platform user"
    );
    // /staff/forgot sends her a reset code.
    let mut client = browser(&app);
    client.get("/staff/forgot").await;
    let reset = client
        .post_form("/staff/forgot", &[("email", "eve@example.com")])
        .await;
    assert_eq!(reset.status, StatusCode::OK);
    let code = crate::signin_support::code_for(&app, "eve@example.com").await;
    assert_eq!(code.len(), 6);

    // Roles are checked.
    assert!(is_valid_role("support") && is_valid_role("ops:read"));
    for bad in ["", "Support", "-x", "a b", &"x".repeat(65)] {
        assert!(!is_valid_role(bad), "{bad}");
    }
    assert!(matches!(
        cli::create_user(
            app.store(),
            S,
            URL,
            &NewAccount {
                email: "bad@example.com".to_owned(),
                name: "Bad".to_owned(),
                roles: vec!["Root User".to_owned()],
            },
            app.now(),
        )
        .await,
        Err(CliError::Invalid(_))
    ));
}

fn imported(id: &str, email: &str) -> cli::ImportedAccount {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "email": email,
        "givenName": "Ada",
        "familyName": "Lovelace",
        "locale": "nl-NL",
        "picture": "https://cdn.example.com/ada.png",
    }))
    .unwrap()
}

#[tokio::test]
async fn admin_user_import_keeps_the_earlier_provider_s_id() {
    use cli::ImportOutcome;
    let app = TestApp::new().await;
    let store = app.store();
    let now = app.now();
    let ada = imported("399437944839995706", "Ada@Example.com");

    // A dry run checks and writes nothing.
    assert!(matches!(
        cli::import_user(store, P, URL, &ada, true, now).await,
        Ok(ImportOutcome::Imported)
    ));
    assert!(
        store
            .find_user_by_email(P, "ada@example.com")
            .await
            .unwrap()
            .is_none()
    );

    // Imported under its own id, without a password, address unverified.
    assert!(matches!(
        cli::import_user(store, P, URL, &ada, false, now).await,
        Ok(ImportOutcome::Imported)
    ));
    let user = store
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.id.as_str(), "399437944839995706");
    assert_eq!(user.name, "Ada Lovelace");
    assert_eq!(
        user.locale.map(weldid_core::locale::Locale::as_str),
        Some("nl")
    );
    assert_eq!(
        user.picture_url.as_deref(),
        Some("https://cdn.example.com/ada.png")
    );
    assert!(user.password_hash.is_none() && user.email_verified_at.is_none());

    // Again: nothing changes.
    assert!(matches!(
        cli::import_user(store, P, URL, &ada, false, now).await,
        Ok(ImportOutcome::AlreadyThere)
    ));
    // The same id with another address, another id with the same address,
    // an id of neither kind: refused.
    assert!(matches!(
        cli::import_user(
            store,
            P,
            URL,
            &imported("399437944839995706", "eve@example.com"),
            false,
            now
        )
        .await,
        Err(CliError::IdTaken)
    ));
    assert!(matches!(
        cli::import_user(
            store,
            P,
            URL,
            &imported("399437944839995707", "ADA@example.com"),
            false,
            now
        )
        .await,
        Err(CliError::EmailTaken)
    ));
    for bad in ["12345", "usr_x", "39943794483999570x", ""] {
        assert!(
            matches!(
                cli::import_user(store, P, URL, &imported(bad, "x@example.com"), false, now).await,
                Err(CliError::Invalid(_))
            ),
            "{bad}"
        );
    }
    // A picture that isn't an https URL is left out.
    let mut plain = imported("399437944839995708", "plain@example.com");
    plain.picture = Some("http://cdn.example.com/p.png".to_owned());
    cli::import_user(store, P, URL, &plain, false, now)
        .await
        .unwrap();
    let plain = store
        .find_user_by_email(P, "plain@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(plain.picture_url.is_none());

    // Unknown fields are refused, not ignored.
    assert!(
        serde_json::from_value::<cli::ImportedAccount>(serde_json::json!({
            "id": "123456", "email": "x@example.com", "password": "secret",
        }))
        .is_err()
    );

    // The other commands find it by that id.
    let found = cli::find_user(store, P, &UserRef::Id("399437944839995706".to_owned()))
        .await
        .unwrap();
    assert_eq!(found.id, user.id);

    // Its tokens name the same subject, which userinfo takes back.
    let token = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, user.id.as_str(), "openid email")
        .await;
    let response = app
        .client()
        .request(
            http::Request::get("/oauth/userinfo")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.json()["sub"], "399437944839995706");

    // The person signs in (an email code proves the address): the session
    // is theirs, under the imported id.
    let mut client = browser(&app);
    app.sign_in_with(
        &mut client,
        P,
        &user,
        weldid_core::factor::FactorKind::EmailCode,
    )
    .await;
    assert_eq!(client.get("/account").await.status, StatusCode::OK);

    // user.created in the outbox, under the imported id.
    let events = store.list_outbox_events_after(P, 0, 50).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].kind, "user.created");
    assert_eq!(
        events[0]
            .user_id
            .as_ref()
            .map(weldid_core::ids::UserId::as_str),
        Some("399437944839995706")
    );
}

/// Clerk's ids (`user_` and base62) are imported as they are, so the
/// subject a Clerk-era application knows stays the same. The person then
/// signs in with an emailed code, which proves the address.
#[tokio::test]
async fn admin_user_import_takes_clerk_ids() {
    use crate::signin_support::{code_for, flow_of, start_login};
    let app = TestApp::new().await;
    let store = app.store();
    let clerk_id = "user_2NNEqL2nrIRdJ194ndJqAHwEfxC";
    let grace = imported(clerk_id, "grace@example.com");
    assert!(matches!(
        cli::import_user(store, P, URL, &grace, false, app.now()).await,
        Ok(cli::ImportOutcome::Imported)
    ));
    for bad in [
        "user_2abc",
        "user_2NNEqL2nrIRdJ194ndJqAHw-fxC",
        "org_2NNEqL2nrIRdJ194ndJqAHwEfxC",
    ] {
        assert!(
            matches!(
                cli::import_user(
                    store,
                    P,
                    URL,
                    &imported(bad, "x@example.com"),
                    false,
                    app.now()
                )
                .await,
                Err(CliError::Invalid(_))
            ),
            "{bad}"
        );
    }

    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "grace@example.com").await;
    let flow = flow_of(&methods);
    client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code = code_for(&app, "grace@example.com").await;
    let done = client
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let user = store
        .find_user_by_email(P, "grace@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.id.as_str(), clerk_id);
    assert!(user.email_verified_at.is_some());

    let token = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, clerk_id, "openid email")
        .await;
    let response = app
        .client()
        .request(
            http::Request::get("/oauth/userinfo")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.json()["sub"], clerk_id);
}
