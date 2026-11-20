//! `weldid admin user import` with what an earlier provider (Clerk) knew
//! about signing in: a proven address, a bcrypt password digest, an
//! authenticator key and linked Google, Microsoft and Apple accounts. Each
//! works at the first sign-in through WeldID's own pages, and the import
//! refuses what it can't take safely (rules 6 and 14).

use http::StatusCode;
use serde_json::json;
use weldid_core::totp::TotpSecret;
use weldid_server::admin::cli::{self, CliError, ImportOutcome, ImportTarget, WellKnownOrigins};
use weldid_server::testing::TestApp;
use weldid_store::users::UserStatus;

use crate::federation_support::{
    FED_COOKIE, MS_TENANT, Person, apple_post, sign_in_with, social_app, start_sign_in,
};
use crate::mfa_support::code_now;
use crate::signin_support::{P, browser, code_for, flow_of, password_login, start_login};

const URL: &str = TestApp::PUBLIC_URL;
const CLERK_ID: &str = "user_2NNEqL2nrIRdJ194ndJqAHwEfxC";
const CLERK_PASSWORD: &str = "Clerk-era password 1";

/// Imports `account` into `app` as the command does, with the app's master
/// key and the real providers' origins.
pub async fn import(
    app: &TestApp,
    account: &cli::ImportedAccount,
    dry_run: bool,
) -> Result<ImportOutcome, CliError> {
    import_with(app, &WellKnownOrigins::default(), account, dry_run).await
}

/// [`import`] with the providers at `origins` (a mock's).
pub async fn import_with(
    app: &TestApp,
    origins: &WellKnownOrigins,
    account: &cli::ImportedAccount,
    dry_run: bool,
) -> Result<ImportOutcome, CliError> {
    let target = ImportTarget {
        store: app.store(),
        issuer: P,
        public_url: URL,
        sealer: &app.state.sealer,
        origins,
    };
    cli::import_user(&target, account, dry_run, app.now()).await
}

/// A bcrypt digest as Clerk exports it (`$2b$`; cost 4 keeps tests fast).
fn bcrypt_digest(password: &str) -> String {
    bcrypt::hash_with_salt(password.as_bytes(), 4, [3u8; 16])
        .unwrap()
        .format_for_version(bcrypt::Version::TwoB)
}

fn account(value: serde_json::Value) -> cli::ImportedAccount {
    serde_json::from_value(value).unwrap()
}

/// Ada as Clerk knew her: a proven address and a password.
fn ada() -> serde_json::Value {
    json!({
        "id": CLERK_ID,
        "email": "ada@example.com",
        "givenName": "Ada",
        "familyName": "Lovelace",
        "emailVerified": true,
        "passwordHash": bcrypt_digest(CLERK_PASSWORD),
    })
}

/// `base` with the fields of `extra` set (a `null` too).
fn with(mut base: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    let (Some(base_map), serde_json::Value::Object(extra)) = (base.as_object_mut(), extra) else {
        panic!("objects");
    };
    base_map.extend(extra);
    base
}

#[tokio::test]
async fn an_imported_password_signs_in_and_is_replaced_with_argon2id() {
    let app = TestApp::new().await;
    assert!(matches!(
        import(&app, &account(ada()), false).await,
        Ok(ImportOutcome::Imported)
    ));
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.id.as_str(), CLERK_ID);
    assert!(
        user.email_verified_at.is_some(),
        "proven there, proven here"
    );
    assert!(
        user.password_hash
            .as_deref()
            .is_some_and(|h| h.starts_with("$2b$04$"))
    );

    // A wrong password is refused like any other.
    let mut eve = browser(&app);
    let wrong = password_login(&mut eve, "", "ada@example.com", "Clerk-era password 2").await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.text());

    // The password from before signs in, and is replaced with Argon2id.
    let mut client = browser(&app);
    let done = password_login(&mut client, "", "ada@example.com", CLERK_PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let after = app
        .store()
        .find_user_by_id(P, &user.id)
        .await
        .unwrap()
        .unwrap();
    let rehashed = after.password_hash.clone().unwrap();
    assert!(rehashed.starts_with("$argon2id$"), "{rehashed}");
    assert!(!app.state.passwords.needs_rehash(&rehashed));

    // The same password still works, now against Argon2id.
    let mut again = browser(&app);
    again.set_client_ip("203.0.113.7");
    let done = password_login(&mut again, "", "ada@example.com", CLERK_PASSWORD).await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let last = app
        .store()
        .find_user_by_id(P, &user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last.password_hash.as_deref(), Some(rehashed.as_str()));
}

/// The address was proven at the earlier provider, so an emailed code
/// doesn't "claim" the account: the imported password stays (unlike a
/// never-proven sign-up's, rule 6).
#[tokio::test]
async fn a_code_sign_in_keeps_the_imported_password() {
    let app = TestApp::new().await;
    import(&app, &account(ada()), false).await.unwrap();
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code = code_for(&app, "ada@example.com").await;
    let done = client
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(
        user.password_hash
            .as_deref()
            .is_some_and(|h| h.starts_with("$2b$"))
    );
}

#[tokio::test]
async fn an_imported_authenticator_is_the_second_step() {
    let app = TestApp::new().await;
    let secret = TotpSecret::generate();
    let key = secret.to_base32().to_lowercase();
    import(
        &app,
        &account(with(ada(), json!({ "totpSecret": key }))),
        false,
    )
    .await
    .unwrap();

    let mut client = browser(&app);
    let first = password_login(&mut client, "", "ada@example.com", CLERK_PASSWORD).await;
    assert_eq!(first.location(), Some("/mfa"), "{}", first.text());
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    let page = client.get("/mfa").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
}

/// Links are by the provider's id of the person, never by email: the
/// imported subjects sign in to the imported account straight away, from
/// any address the provider now reports; another subject with the same
/// address doesn't.
#[tokio::test]
async fn imported_links_sign_in_by_the_providers_subject() {
    let (idp, app) = social_app().await;
    let origins = idp.origins();
    let links = json!({ "links": [
        { "provider": "google", "subject": "g-ada", "email": "ada@gmail.com" },
        { "provider": "microsoft", "subject": "m-ada", "tenant": MS_TENANT.to_uppercase() },
        { "provider": "apple", "subject": "001234.a-ada.0042" },
        { "provider": "google", "subject": "g-ada" },
    ]});
    import_with(&app, &origins, &account(with(ada(), links)), false)
        .await
        .unwrap();
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 3, "the same identity twice is one link");

    for (provider, subject) in [("google", "g-ada"), ("microsoft", "m-ada")] {
        let mut client = browser(&app);
        let person = Person::new(subject, "ada.lovelace@example.org", true);
        let done = sign_in_with(&app, &idp, &mut client, provider, &person).await;
        assert_eq!(
            done.status,
            StatusCode::SEE_OTHER,
            "{provider}: {}",
            done.text()
        );
        assert_eq!(done.location(), Some("/account"), "{provider}");
        assert_eq!(client.get("/account").await.status, StatusCode::OK);
    }
    // Apple posts its callback, then a same-site GET finishes it.
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "apple").await;
    let code = idp.approve(
        &started,
        &Person::new("001234.a-ada.0042", "ada@privaterelay.appleid.com", true),
        app.now().unix_timestamp(),
    );
    let binding = client.cookie(FED_COOKIE).unwrap().to_owned();
    let posted = apple_post(
        &mut client,
        Some(&binding),
        &[("state", &started.state), ("code", &code)],
    )
    .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "{}", posted.text());
    let finish = posted.location().unwrap().to_owned();
    let done = client.get(&finish).await;
    assert_eq!(done.location(), Some("/account"), "apple: {}", done.text());
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    assert!(
        app.store()
            .find_user_by_email(P, "ada.lovelace@example.org")
            .await
            .unwrap()
            .is_none(),
        "no second account"
    );

    // Someone else at Google with Ada's address is not Ada.
    let mut eve = browser(&app);
    let done = sign_in_with(
        &app,
        &idp,
        &mut eve,
        "google",
        &Person::new("g-eve", "ada@example.com", true),
    )
    .await;
    assert_ne!(done.location(), Some("/account"), "{}", done.text());
    assert_eq!(eve.get("/account").await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn an_identity_linked_to_someone_else_is_refused() {
    let (idp, app) = social_app().await;
    let origins = idp.origins();
    let google = json!({ "links": [{ "provider": "google", "subject": "g-ada" }] });
    import_with(&app, &origins, &account(with(ada(), google.clone())), false)
        .await
        .unwrap();
    let grace = with(
        json!({
            "id": "user_2NNEqL2nrIRdJ194ndJqAHwGrce",
            "email": "grace@example.com",
            "emailVerified": true,
        }),
        google,
    );
    for dry_run in [true, false] {
        assert!(matches!(
            import_with(&app, &origins, &account(grace.clone()), dry_run).await,
            Err(CliError::LinkTaken)
        ));
    }
    assert!(
        app.store()
            .find_user_by_email(P, "grace@example.com")
            .await
            .unwrap()
            .is_none(),
        "nothing written"
    );
}

#[tokio::test]
async fn a_banned_account_is_imported_disabled() {
    let app = TestApp::new().await;
    import(
        &app,
        &account(with(ada(), json!({ "disabled": true }))),
        false,
    )
    .await
    .unwrap();
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.status, UserStatus::Disabled);
    let mut client = browser(&app);
    let done = password_login(&mut client, "", "ada@example.com", CLERK_PASSWORD).await;
    assert_ne!(done.location(), Some("/account"), "{}", done.text());
    // The applications hear it as disabled.
    let events = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert_eq!(events[0].kind, "user.created");
    assert_eq!(events[0].data["status"], "disabled", "{}", events[0].data);
}

#[tokio::test]
async fn what_an_import_cant_take_safely_is_refused() {
    let app = TestApp::new().await;
    let unverified = with(ada(), json!({ "emailVerified": false }));
    let refused = [
        // A password, an authenticator or a link on an unproven address
        // would go to whoever proves it.
        unverified.clone(),
        with(
            unverified.clone(),
            json!({ "passwordHash": null, "totpSecret": TotpSecret::generate().to_base32().as_str() }),
        ),
        with(
            unverified,
            json!({ "passwordHash": null, "links": [{ "provider": "google", "subject": "1" }] }),
        ),
        // Hashes WeldID doesn't verify.
        with(
            ada(),
            json!({ "passwordHash": bcrypt_digest("x").replacen("$2b$", "$2x$", 1) }),
        ),
        with(
            ada(),
            json!({ "passwordHash": bcrypt_digest("x").replacen("$04$", "$15$", 1) }),
        ),
        with(
            ada(),
            json!({ "passwordHash": app.state.passwords.hash("x").unwrap() }),
        ),
        with(ada(), json!({ "passwordHash": "plain text" })),
        // Keys that aren't base32 of 128 bits or more.
        with(ada(), json!({ "totpSecret": "JBSWY3DPEHPK3PXP" })),
        with(ada(), json!({ "totpSecret": "not base32!" })),
        // Links WeldID couldn't match.
        with(
            ada(),
            json!({ "links": [{ "provider": "microsoft", "subject": "m" }] }),
        ),
        with(
            ada(),
            json!({ "links": [{ "provider": "microsoft", "subject": "m", "tenant": "common" }] }),
        ),
        with(
            ada(),
            json!({ "links": [{ "provider": "google", "subject": "g", "tenant": MS_TENANT }] }),
        ),
        with(
            ada(),
            json!({ "links": [{ "provider": "facebook", "subject": "f" }] }),
        ),
        with(
            ada(),
            json!({ "links": [{ "provider": "google", "subject": "" }] }),
        ),
        with(
            ada(),
            json!({ "links": [{ "provider": "google", "subject": "a b" }] }),
        ),
    ];
    for (n, value) in refused.into_iter().enumerate() {
        for dry_run in [true, false] {
            assert!(
                matches!(
                    import(&app, &account(value.clone()), dry_run).await,
                    Err(CliError::Invalid(_))
                ),
                "case {n}, dry run {dry_run}"
            );
        }
    }
    assert!(
        app.store()
            .find_user_by_email(P, "ada@example.com")
            .await
            .unwrap()
            .is_none()
    );
    // A link's fields are its own: an unknown one is refused, not ignored.
    assert!(
        serde_json::from_value::<cli::ImportedAccount>(with(
            ada(),
            json!({ "links": [{ "provider": "google", "subject": "1", "oid": "x" }] })
        ))
        .is_err()
    );

    // An unproven address with nothing to sign in with is fine, as before.
    let plain = json!({ "id": CLERK_ID, "email": "ada@example.com", "emailVerified": false });
    assert!(matches!(
        import(&app, &account(plain), false).await,
        Ok(ImportOutcome::Imported)
    ));
}

/// Neither the debug form of an account nor its audit event carries a
/// digest, a key or an address.
#[tokio::test]
async fn secrets_stay_out_of_logs_and_the_audit_trail() {
    let app = TestApp::new().await;
    let secret = TotpSecret::generate();
    let key = secret.to_base32().to_string();
    let value = with(
        ada(),
        json!({ "totpSecret": key, "links": [{ "provider": "google", "subject": "g-ada" }] }),
    );
    let imported = account(value);
    let digest = imported.password_hash.clone().unwrap();
    let shown = format!("{imported:?}");
    assert!(!shown.contains(&digest) && !shown.contains(&key), "{shown}");
    assert!(!shown.contains("ada@example.com"), "{shown}");

    import(&app, &imported, false).await.unwrap();
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let audit = app
        .store()
        .list_audit_events_for_user(P, &user.id, 10)
        .await
        .unwrap();
    let event = audit
        .iter()
        .find(|event| event.kind == "account_imported")
        .unwrap();
    assert_eq!(
        event.data,
        json!({
            "via": "cli",
            "emailVerified": true,
            "password": true,
            "totp": true,
            "links": ["google"],
            "disabled": false,
        })
    );
    // The key is stored sealed, not as it came.
    let sealed: Vec<u8> =
        sqlx::query_scalar("select secret_sealed from totp_credentials where user_id = $1")
            .bind(user.id.as_str())
            .fetch_one(app.store().pool())
            .await
            .unwrap();
    assert!(!sealed.windows(16).any(|w| w == &secret.as_bytes()[..16]));
}

/// The lines the main repository's Clerk converter
/// (`apps/tools/migrate-databases/src/lib/clerk-to-weldid.ts`) writes for
/// its test fixture, byte for byte: the converter and this command agree on
/// every field. Keep the two in step.
const CLERK_CONVERTER_LINES: &str = r#"{"id":"user_2NNEqL2nrIRdJ194ndJqAHwAda1","email":"ada@example.com","givenName":"Ada","familyName":"Lovelace, Countess","picture":"https://img.clerk.com/ada.png","emailVerified":true,"passwordHash":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy","totpSecret":"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP","links":[{"provider":"google","subject":"104857600000000000001","email":"ada@gmail.com"},{"provider":"apple","subject":"001234.ada.0042","email":"ada@privaterelay.appleid.com"}]}
{"id":"user_2NNEqL2nrIRdJ194ndJqAHwBob2","email":"bob@example.com","givenName":"Bob","emailVerified":false}
{"id":"user_2NNEqL2nrIRdJ194ndJqAHwDav4","email":"dave@example.com","givenName":"Dave \"D\"","familyName":"Smith","emailVerified":true,"disabled":true}
{"id":"user_2NNEqL2nrIRdJ194ndJqAHwFra6","email":"frank@example.com","givenName":"Frank","emailVerified":true,"links":[{"provider":"google","subject":"104857600000000000006","email":"frank@gmail.com"}]}
{"id":"user_2NNEqL2nrIRdJ194ndJqAHwEri5","email":"erin@example.com","givenName":"Erin","emailVerified":true,"passwordHash":"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy","totpSecret":"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}
"#;

#[tokio::test]
async fn the_clerk_converters_lines_import() {
    let app = TestApp::new().await;
    for line in CLERK_CONVERTER_LINES.lines() {
        let account: cli::ImportedAccount = serde_json::from_str(line).unwrap();
        assert!(
            matches!(
                import(&app, &account, false).await,
                Ok(ImportOutcome::Imported)
            ),
            "{}",
            account.id
        );
    }
    let store = app.store();
    let ada = store
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ada.id.as_str(), "user_2NNEqL2nrIRdJ194ndJqAHwAda1");
    assert_eq!(ada.name, "Ada Lovelace, Countess");
    assert!(
        ada.password_hash
            .as_deref()
            .is_some_and(|h| h.starts_with("$2a$10$"))
    );
    assert!(
        store
            .find_totp_credential(P, &ada.id)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .len(),
        2
    );
    let bob = store
        .find_user_by_email(P, "bob@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(bob.email_verified_at.is_none() && bob.password_hash.is_none());
    let dave = store
        .find_user_by_email(P, "dave@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dave.status, UserStatus::Disabled);
    // A second run changes nothing.
    for line in CLERK_CONVERTER_LINES.lines() {
        let account: cli::ImportedAccount = serde_json::from_str(line).unwrap();
        assert!(matches!(
            import(&app, &account, false).await,
            Ok(ImportOutcome::AlreadyThere)
        ));
    }
}
