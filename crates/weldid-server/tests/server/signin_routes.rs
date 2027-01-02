//! Rule 12 (GHSA-vg5j-vf6h-586m): every route of the public and ops
//! listeners is listed here with what it requires, and the test fails when
//! the router has a route the list doesn't (or the other way round). The
//! requirements are then checked against the running app; state-changing
//! browser requests need the CSRF token; encoded paths get no other
//! treatment.

use std::collections::BTreeSet;

use axum::body::Body;
use http::{Method, Request, StatusCode};
use weldid_server::testing::TestApp;

use crate::signin_support::{P, admin, browser, password_login};

/// What a route requires before its handler does anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    /// Nothing (public documents, static files, CORS preflights).
    Public,
    /// A browser session (created anonymous when missing); a POST needs its
    /// CSRF token and our `Origin`.
    Session,
    /// An OAuth request from a client (authorize, RP-initiated logout):
    /// validated against the client registration, on the browser session.
    OAuthRequest,
    /// A signed-in session that passes the assessment (account pages).
    SignedIn,
    /// Client authentication (token and revocation endpoints).
    ClientAuth,
    /// A user's bearer access token (userinfo).
    Bearer,
    /// An admin API access token: `client_credentials`, audience
    /// `weldid-admin`, a scope per route.
    BearerAdmin,
    /// The ops listener (health, readiness, metrics): no Host check, not
    /// exposed publicly.
    Ops,
    /// RFC 7591 client registration: JSON, no session, rate-limited per IP;
    /// only on the platform issuer where enabled, a JSON 404 everywhere else.
    Registration,
    /// The return from an outside identity provider (social sign-in, an
    /// SSO connection): no CSRF token (Apple posts its `form_post`
    /// cross-site, and so does a SAML IdP); a single-use state row and the binding cookie instead,
    /// and for a GET the session that started the sign-in. Without them:
    /// the error page, never a redirect (rule 6).
    FederationReturn,
}

use Needs::{
    Bearer, BearerAdmin, ClientAuth, FederationReturn, OAuthRequest, Ops, Public, Registration,
    Session, SignedIn,
};

/// Routes of one issuer, without its prefix.
const ISSUER_ROUTES: &[(&str, &str, Needs)] = &[
    ("GET", "/.well-known/openid-configuration", Public),
    ("OPTIONS", "/.well-known/openid-configuration", Public),
    ("GET", "/.well-known/oauth-authorization-server", Public),
    ("OPTIONS", "/.well-known/oauth-authorization-server", Public),
    ("GET", "/oauth/jwks", Public),
    ("OPTIONS", "/oauth/jwks", Public),
    ("GET", "/oauth/authorize", OAuthRequest),
    ("POST", "/oauth/authorize", OAuthRequest),
    ("POST", "/oauth/token", ClientAuth),
    ("OPTIONS", "/oauth/token", Public),
    ("GET", "/oauth/userinfo", Bearer),
    ("POST", "/oauth/userinfo", Bearer),
    ("OPTIONS", "/oauth/userinfo", Public),
    ("POST", "/oauth/revoke", ClientAuth),
    ("OPTIONS", "/oauth/revoke", Public),
    ("GET", "/oauth/logout", OAuthRequest),
    ("POST", "/oauth/logout", OAuthRequest),
    ("POST", "/register", Registration),
    ("GET", "/login", Session),
    ("POST", "/login", Session),
    ("POST", "/login/password", Session),
    ("POST", "/login/code/send", Session),
    ("POST", "/login/code", Session),
    ("GET", "/signup", Session),
    ("POST", "/signup", Session),
    ("GET", "/signup/new-address", Session),
    ("POST", "/signup/new-address", Session),
    ("POST", "/signup/new-address/password", Session),
    ("GET", "/verify", Session),
    ("POST", "/verify", Session),
    ("POST", "/verify/resend", Session),
    ("GET", "/mfa", Session),
    ("POST", "/mfa", Session),
    ("POST", "/mfa/recovery", Session),
    ("POST", "/mfa/passkey/options", Session),
    ("POST", "/mfa/passkey", Session),
    ("GET", "/mfa/enroll", Session),
    ("POST", "/mfa/enroll/totp", Session),
    ("POST", "/mfa/enroll/totp/confirm", Session),
    ("POST", "/mfa/enroll/passkey/options", Session),
    ("POST", "/mfa/enroll/passkey", Session),
    ("POST", "/mfa/continue", Session),
    ("POST", "/passkey/login/options", Session),
    ("POST", "/passkey/login", Session),
    ("GET", "/forgot", Session),
    ("POST", "/forgot", Session),
    ("GET", "/reset", Session),
    ("POST", "/reset", Session),
    ("POST", "/reset/resend", Session),
    ("GET", "/recover", Session),
    ("POST", "/recover", Session),
    ("GET", "/accounts", Session),
    ("POST", "/accounts", Session),
    ("GET", "/logout", Session),
    ("POST", "/logout", Session),
    ("GET", "/consent", Session),
    ("POST", "/consent", Session),
    ("GET", "/tenant", Session),
    ("POST", "/federation/{provider}/start", Session),
    ("GET", "/federation/{provider}/callback", FederationReturn),
    ("POST", "/federation/{provider}/callback", FederationReturn),
    ("GET", "/federation/{provider}/finish", FederationReturn),
    ("POST", "/federation/verify", Session),
    ("POST", "/federation/verify/resend", Session),
    ("GET", "/account", SignedIn),
    ("POST", "/account/profile", SignedIn),
    ("POST", "/account/email", SignedIn),
    ("POST", "/account/email/verify", SignedIn),
    ("POST", "/account/email/resend", SignedIn),
    ("GET", "/account/password", SignedIn),
    ("POST", "/account/password", SignedIn),
    ("GET", "/account/sessions", SignedIn),
    ("POST", "/account/sessions/revoke", SignedIn),
    ("POST", "/account/sessions/revoke-others", SignedIn),
    ("GET", "/account/security", SignedIn),
    ("GET", "/account/linked", SignedIn),
    ("POST", "/account/linked/unlink", SignedIn),
    ("GET", "/account/apps", SignedIn),
    ("POST", "/account/apps/revoke", SignedIn),
    ("GET", "/account/two-step", SignedIn),
    ("POST", "/account/two-step/totp", SignedIn),
    ("POST", "/account/two-step/totp/confirm", SignedIn),
    ("POST", "/account/two-step/totp/remove", SignedIn),
    ("POST", "/account/two-step/passkey/options", SignedIn),
    ("POST", "/account/two-step/passkey", SignedIn),
    ("POST", "/account/two-step/passkey/rename", SignedIn),
    ("POST", "/account/two-step/passkey/remove", SignedIn),
    ("POST", "/account/two-step/recovery-codes", SignedIn),
    ("GET", "/assets/{name}", Public),
];

/// Routes of the platform issuer only (enterprise SSO): the staff issuer
/// has none of them.
const PLATFORM_ROUTES: &[(&str, &str, Needs)] = &[
    ("POST", "/sso/start", Session),
    ("GET", "/sso/{connection}/callback", FederationReturn),
    // SAML: the IdP's cross-site POST, the same-site finish, and the SP
    // metadata an admin registers at the IdP.
    ("POST", "/sso/{connection}/saml/acs", FederationReturn),
    ("GET", "/sso/{connection}/saml/finish", FederationReturn),
    ("GET", "/sso/{connection}/saml/metadata", Public),
];

/// Routes outside the issuers (full paths).
const OTHER_ROUTES: &[(&str, &str, Needs)] = &[
    // RFC 9116: one security.txt for the origin, so for both issuers.
    ("GET", "/.well-known/security.txt", Public),
    // Letter avatars: one set for the origin; the file name says what is
    // drawn, so no account is read.
    ("GET", "/avatars/v1/{file}", Public),
    // RFC 8414 3.1: the staff issuer's metadata, with the issuer's path
    // after the well-known segment.
    (
        "GET",
        "/.well-known/oauth-authorization-server/staff",
        Public,
    ),
    (
        "OPTIONS",
        "/.well-known/oauth-authorization-server/staff",
        Public,
    ),
    ("GET", "/admin/v1/users", BearerAdmin),
    ("POST", "/admin/v1/users", BearerAdmin),
    ("GET", "/admin/v1/users/{id}", BearerAdmin),
    ("PATCH", "/admin/v1/users/{id}", BearerAdmin),
    ("DELETE", "/admin/v1/users/{id}", BearerAdmin),
    ("GET", "/admin/v1/users/{id}/sessions", BearerAdmin),
    ("GET", "/admin/v1/sessions/{id}", BearerAdmin),
    ("DELETE", "/admin/v1/sessions/{id}", BearerAdmin),
    ("GET", "/admin/v1/events", BearerAdmin),
    (
        "GET",
        "/admin/v1/tenants/{tenant}/sso/connections",
        BearerAdmin,
    ),
    (
        "POST",
        "/admin/v1/tenants/{tenant}/sso/connections",
        BearerAdmin,
    ),
    (
        "GET",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}",
        BearerAdmin,
    ),
    (
        "PATCH",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}",
        BearerAdmin,
    ),
    (
        "DELETE",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}",
        BearerAdmin,
    ),
    (
        "POST",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains",
        BearerAdmin,
    ),
    (
        "DELETE",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains/{domain}",
        BearerAdmin,
    ),
    (
        "POST",
        "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains/{domain}/verify",
        BearerAdmin,
    ),
    (
        "GET",
        "/admin/v1/tenant-selections/{challenge}",
        BearerAdmin,
    ),
    (
        "POST",
        "/admin/v1/tenant-selections/{challenge}",
        BearerAdmin,
    ),
    // Anything else under the prefix: a token, then 404.
    ("ANY", "/admin/v1", BearerAdmin),
    ("ANY", "/admin/v1/{*rest}", BearerAdmin),
];

/// The ops listener.
const OPS_ROUTES: &[(&str, &str, Needs)] = &[
    ("GET", "/healthz", Ops),
    ("GET", "/readyz", Ops),
    ("GET", "/metrics", Ops),
];

const METHODS: [&str; 9] = [
    "get", "head", "delete", "options", "patch", "post", "put", "trace", "connect",
];

/// The `(METHOD, path)` pairs a router serves, read from its `Debug`
/// output (axum has no other way to list routes). HEAD is left out where
/// GET is there (axum adds it to every GET); a route with every method is
/// `ANY`.
fn served(debug: &str) -> BTreeSet<(String, String)> {
    let start = debug
        .find("path_router: PathRouter { routes: {")
        .expect("router debug output changed");
    let routes_end = debug[start..]
        .find(", node: Node { paths: {")
        .expect("router debug output changed")
        + start;
    let routes = &debug[start..routes_end];
    // `RouteId(3): "/path", RouteId(7): "/x/{id}", …}` (paths hold braces,
    // never quotes).
    let mut path_of = std::collections::HashMap::new();
    let mut rest = &debug[routes_end + ", node: Node { paths: {".len()..];
    while let Some(entry) = rest.strip_prefix("RouteId(") {
        let (id, after) = entry.split_once("): \"").expect("a path entry");
        let (path, after) = after.split_once('"').expect("a quoted path");
        path_of.insert(id.to_owned(), path.to_owned());
        rest = after.strip_prefix(", ").unwrap_or("");
    }
    let mut out = BTreeSet::new();
    for entry in routes.split("RouteId(").skip(1) {
        let (id, rest) = entry.split_once(')').unwrap();
        let path = path_of
            .get(id)
            .unwrap_or_else(|| panic!("route {id} without a path"));
        let present: Vec<&str> = METHODS
            .iter()
            .copied()
            .filter(|method| {
                let marker = format!("{method}: ");
                rest.match_indices(&marker)
                    .find(|(at, _)| {
                        // `{ get: ` or `, head: `: a field, not part of a value.
                        rest[..*at].ends_with("{ ") || rest[..*at].ends_with(", ")
                    })
                    .is_some_and(|(at, _)| !rest[at + marker.len()..].starts_with("None"))
            })
            .collect();
        // `any(…)` is a method router with only a fallback handler.
        let catch_all = rest
            .split_once(", fallback: ")
            .is_some_and(|(_, fallback)| !fallback.starts_with("Default("));
        if present.len() == METHODS.len() || (present.is_empty() && catch_all) {
            out.insert(("ANY".to_owned(), path.clone()));
            continue;
        }
        for method in present {
            if method == "head" && rest.contains("get: ") && !rest.contains("get: None") {
                continue;
            }
            out.insert((method.to_uppercase(), path.clone()));
        }
    }
    out
}

/// Every route of the public listener: method, path (with `{…}`
/// placeholders) and requirement. Also read by the advisory tests.
pub(crate) fn listed() -> Vec<(String, String, Needs)> {
    let mut all = Vec::new();
    for prefix in ["", "/staff"] {
        for (method, path, needs) in ISSUER_ROUTES {
            all.push(((*method).to_owned(), format!("{prefix}{path}"), *needs));
        }
    }
    for (method, path, needs) in PLATFORM_ROUTES {
        all.push(((*method).to_owned(), (*path).to_owned(), *needs));
    }
    for (method, path, needs) in OTHER_ROUTES {
        all.push(((*method).to_owned(), (*path).to_owned(), *needs));
    }
    all
}

/// A path of the inventory with its placeholders filled in.
pub(crate) fn concrete(path: &str) -> String {
    path.replace("{name}", "nothing.css")
        .replace("{id}", "usr_00000000000000000000000000")
        .replace("{provider}", "google")
        .replace("{connection}", "ssc_00000000000000000000000000")
        .replace("{tenant}", "ws_test")
        .replace("{domain}", "ssd_00000000000000000000000000")
        .replace("{challenge}", "wtc_unknown")
        .replace("{*rest}", "anything")
}

#[tokio::test]
async fn route_inventory_matches_the_router() {
    let app = TestApp::new().await;
    let router = weldid_server::routes(&app.state);
    let actual = served(&format!("{router:?}"));
    let expected: BTreeSet<(String, String)> = listed()
        .into_iter()
        .map(|(method, path, _)| (method, path))
        .collect();
    let unlisted: Vec<_> = actual.difference(&expected).collect();
    let missing: Vec<_> = expected.difference(&actual).collect();
    assert!(
        unlisted.is_empty() && missing.is_empty(),
        "routes not in the inventory (add them with their requirement): {unlisted:?}; \
         listed routes the router doesn't serve: {missing:?}"
    );

    let ops = weldid_server::build_ops_app(app.state.clone());
    let actual = served(&format!("{ops:?}"));
    let expected: BTreeSet<(String, String)> = OPS_ROUTES
        .iter()
        .map(|(method, path, _)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(actual, expected, "ops listener routes");

    // The requirements hold on the running app.
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    for (method, path, needs) in listed() {
        let concrete = concrete(&path);
        let method = if method == "ANY" {
            "GET".to_owned()
        } else {
            method
        };
        let what = format!("{method} {concrete} ({needs:?})");
        match needs {
            SignedIn => {
                let mut anonymous = browser(&app);
                let login = if concrete.starts_with("/staff") {
                    "/staff/login"
                } else {
                    "/login"
                };
                anonymous.get(login).await;
                let response = if method == "GET" {
                    anonymous.get(&concrete).await
                } else {
                    anonymous.post_form(&concrete, &[]).await
                };
                assert_eq!(response.status, StatusCode::SEE_OTHER, "{what}");
                assert_eq!(response.location(), Some(login), "{what}");
            }
            BearerAdmin => {
                let mut client = browser(&app);
                let method = Method::from_bytes(method.as_bytes()).unwrap();
                let response = admin(&mut client, method, &concrete, None, None).await;
                assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{what}");
                assert!(response.json()["error"]["code"].is_string(), "{what}");
            }
            Session if method == "POST" => {
                let mut client = browser(&app);
                client
                    .get(if concrete.starts_with("/staff") {
                        "/staff/login"
                    } else {
                        "/login"
                    })
                    .await;
                let response = client.post_form_raw(&concrete, &[], &[]).await;
                assert_eq!(
                    response.status,
                    StatusCode::FORBIDDEN,
                    "{what}: no CSRF token"
                );
            }
            Session => {
                let mut client = browser(&app);
                let response = client.get(&concrete).await;
                assert!(
                    !response.status.is_server_error()
                        && response.status != StatusCode::UNAUTHORIZED,
                    "{what}: {}",
                    response.status
                );
                assert!(
                    response
                        .header("set-cookie")
                        .is_some_and(|cookie| cookie.starts_with("__Host-weldid_")),
                    "{what}: a browser session"
                );
            }
            ClientAuth => {
                let mut client = browser(&app);
                let response = client
                    .post_form_raw(
                        &concrete,
                        &[("grant_type", "client_credentials"), ("token", "x")],
                        &[],
                    )
                    .await;
                assert!(
                    response.status == StatusCode::UNAUTHORIZED
                        || response.status == StatusCode::BAD_REQUEST,
                    "{what}: {}",
                    response.status
                );
                assert!(response.json()["error"].is_string(), "{what}");
            }
            Bearer => {
                let mut client = browser(&app);
                let response = if method == "GET" {
                    client.get(&concrete).await
                } else {
                    client.post_form_raw(&concrete, &[], &[]).await
                };
                assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{what}");
            }
            Public if method == "GET" => {
                let mut client = browser(&app);
                let response = client.get(&concrete).await;
                assert!(
                    response.header("set-cookie").is_none(),
                    "{what}: a public route starts no session"
                );
            }
            FederationReturn => {
                let mut client = browser(&app);
                let response = if method == "GET" {
                    client.get(&concrete).await
                } else {
                    client
                        .post_form_raw(&concrete, &[], &[("origin", "https://appleid.apple.com")])
                        .await
                };
                assert_eq!(response.status, StatusCode::BAD_REQUEST, "{what}");
                assert!(response.location().is_none(), "{what}: never a redirect");
            }
            Registration => {
                // Off in the test config, and never on the staff issuer.
                let mut client = browser(&app);
                let response = client
                    .post(&concrete, "application/json", "{}".to_owned(), &[])
                    .await;
                assert_eq!(response.status, StatusCode::NOT_FOUND, "{what}");
                assert!(response.json()["error"].is_string(), "{what}");
                assert!(response.header("set-cookie").is_none(), "{what}");
            }
            Public | OAuthRequest | Ops => {}
        }
    }
    let _ = ada;
}

#[tokio::test]
async fn state_changing_requests_need_csrf() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    client.get("/account").await;
    let csrf = client.csrf().unwrap().to_owned();
    for (method, path, needs) in ISSUER_ROUTES {
        if *method != "POST" || !matches!(needs, Session | SignedIn) {
            continue;
        }
        let path = &path.replace("{provider}", "google");
        let missing = client.post_form_raw(path, &[], &[]).await;
        assert_eq!(missing.status, StatusCode::FORBIDDEN, "{path}: no token");
        let wrong = client.post_form_raw(path, &[("csrf", "x")], &[]).await;
        assert_eq!(wrong.status, StatusCode::FORBIDDEN, "{path}: wrong token");
        let foreign = client
            .post_form_raw(
                path,
                &[("csrf", &csrf)],
                &[("origin", "https://evil.example")],
            )
            .await;
        assert_eq!(
            foreign.status,
            StatusCode::FORBIDDEN,
            "{path}: foreign origin"
        );
    }
    // Still signed in, nothing changed.
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
}

#[tokio::test]
async fn encoded_paths_get_the_same_requirement() {
    let app = TestApp::new().await;
    let mut client = app.client();
    for path in [
        "/%61ccount",
        "/acc%6Funt/sessions",
        "/ACCOUNT",
        "//account",
        "/account/",
        "/account/./sessions",
        "/staff/../account",
        "/staff/%61ccount",
        "/staff%2Faccount",
        "/account%2Fsessions",
    ] {
        let response = client
            .request(Request::get(path).body(Body::empty()).unwrap())
            .await;
        assert!(
            response.status == StatusCode::NOT_FOUND
                || (response.status == StatusCode::SEE_OTHER
                    && response.location().is_some_and(|l| l.ends_with("/login"))),
            "{path}: {}",
            response.status
        );
    }
    for path in [
        "/admin/v1/%75sers",
        "/admin/v1/users%3Femail=a",
        "/admin/v1//users",
        "/admin/v1/users/../events",
        "/admin/v1/users/%2e%2e/events",
        "/ADMIN/v1/users",
        "/admin%2Fv1/users",
    ] {
        let response = admin(&mut client, Method::GET, path, None, None).await;
        assert!(
            response.status == StatusCode::UNAUTHORIZED || response.status == StatusCode::NOT_FOUND,
            "{path}: {}",
            response.status
        );
        assert_ne!(response.status, StatusCode::OK, "{path}");
    }
}
