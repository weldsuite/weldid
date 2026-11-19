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
