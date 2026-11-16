# WeldID architecture

WeldID is the OpenID Connect provider of one WeldSuite install (EU, or a
self-hosted install). It authenticates people and issues tokens. It does **not**
know workspaces, memberships or roles: WeldSuite keeps those ("membership
mode"). Plan and decision: `weldsuite-documentation/plans/weldid-auth-server.md`,
ADR SEC-019.

This document is the contract between the crates. Change it in the same commit
as the code that changes the contract.

## Crates

| Crate | Owns | Depends on |
|---|---|---|
| `weldid-core` | Ids, issuers, email normalisation, config model, crypto helpers (random, hashing, sealing), passwords (Argon2id), one-time codes, factors and the sign-in **assessment** (the one place that decides whether a session is good enough), errors, clock | — |
| `weldid-store` | Postgres schema (`migrations/`), typed repositories, the test database harness | core |
| `weldid-mail` | `Mailer` trait, SMTP and in-memory mailers, the auth email catalog and its rendering (en, nl) | core |
| `weldid-ui` | Page templates, the stylesheet, small TS modules, i18n catalogs (en, nl), `render(page, ctx)` | core |
| `weldid-server` | HTTP: OIDC endpoints, sign-in flows, account pages, admin API, middleware, signing keys, token minting, rate limiting, `AppState` | all of the above |
| `weldid` (bin) | CLI: `serve`, `migrate`, `keys rotate`, `admin …`, `check-config` | server |

Rules for every crate: `#![forbid(unsafe_code)]` (workspace lint), no
`unwrap`/`expect` outside tests, no SQL built with `format!` (bound parameters
only), no `println!` (use `tracing`), no secret in a log line or an error
message.

## Issuers

One server, two issuers with separate users, sessions, keys and clients:

| Issuer id | URL | Cookie | Policy defaults |
|---|---|---|---|
| `platform` | `{public_url}` | `__Host-weldid_session` | self-registration on, MFA optional |
| `staff` | `{public_url}/staff` | `__Host-weldid_staff_session` | self-registration off, MFA required |

Every route below exists once per issuer, under the issuer's path prefix
`P` (`""` or `"/staff"`), except `/admin/v1/*` and the ops listener. Every
database row carries `issuer`, and every query filters on it.

## Configuration

`weldid.toml` (Helm renders it into a ConfigMap) plus secrets from the
environment. Parsed and validated in `weldid-core::config`; the server refuses
to start on an invalid config (`weldid check-config` prints why).

```toml
public_url = "https://auth.example.com"     # no trailing slash; the ONLY source of absolute URLs
listen = "0.0.0.0:8080"                     # public listener (Host-checked)
ops_listen = "0.0.0.0:9090"                 # /healthz /readyz /metrics, no Host check
trusted_proxy_hops = 1                      # how many X-Forwarded-For hops to trust, for the client IP only

[branding]
product_name = "WeldSuite"
accent = "#4f46e5"                          # optional
logo_path = ""                              # optional, served from the image, never uploaded

[mail]
from = "WeldSuite <no-reply@example.com>"

[passkeys]
rp_id = "example.com"                       # set once; see THREAT-MODEL.md

[sessions]
idle_days = 7
absolute_days = 30

[tokens]
access_token_minutes = 10
refresh_idle_days = 30
refresh_absolute_days = 90

[issuers.platform]
self_registration = true
mfa = "optional"                            # optional | required
password_min_length = 10

[issuers.staff]
self_registration = false
mfa = "required"
password_min_length = 12

[[clients]]
issuer = "platform"
id = "weldsuite-web"
kind = "public"                             # public | confidential
redirect_uris = ["https://app.example.com/auth/sso-callback"]
post_logout_redirect_uris = ["https://app.example.com/"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]                # `aud` of the access tokens it gets
first_party = true                          # no consent screen
# require_pkce = true                       # confidential clients only; public clients always need PKCE
# id_token_alg = "RS256"                     # RS256 (default, OIDC Core 15.1) or ES256

[[clients]]
issuer = "platform"
id = "weldsuite-backend"
kind = "confidential"
auth_method = "private_key_jwt"             # private_key_jwt | client_secret_basic
jwks = { keys = [] }                        # public keys for private_key_jwt (inline JSON)
grant_types = ["client_credentials"]
scopes = ["weldid:users.read", "weldid:users.write", "weldid:sessions", "weldid:events.read"]
audience = ["weldid-admin"]
```

Secrets (environment): `WELDID_DATABASE_URL`, `WELDID_MASTER_KEY` (32 bytes,
base64), `WELDID_SMTP_URL`, `WELDID_VALKEY_URL` (optional; without it rate
limits are per replica), and `WELDID_CLIENT_SECRET_<CLIENT_ID>` for
`client_secret_basic` clients (stored as an Argon2id hash in memory at start;
never logged).

## Ids

Random, never reused, `prefix_` + 26 Crockford base32 characters (128 bits):
`usr_`, `ses_`, `ar_`, `flw_`, `cod_`, `rt_`, `rtf_` (refresh family), `key_`.
Ids are not secrets. Anything that grants access (session cookie, codes,
authorization codes, refresh tokens) is a separate 256-bit random token, and
only its SHA-256 is stored.

## Data model

See `crates/weldid-store/migrations/`. Tables: `users`, `sessions`,
`auth_requests`, `flows`, `codes`, `authorization_codes`, `refresh_tokens`,
`signing_keys`, `client_assertions` (jti replay cache), `audit_events`
(append-only: a trigger refuses UPDATE; DELETE only by the retention job),
`outbox_events` (the admin event feed).

## Sessions and the assessment

- A browser gets a session row on its first visit to an authorize or sign-in
  page (`user_id` null, 1-hour expiry until it signs in). The cookie holds a
  256-bit token; the row stores its SHA-256 and a separate `csrf_token`.
- Proving a factor appends `{kind, at}` to `sessions.factors`. Proving the
  first factor for a user **rotates** the session token and the CSRF token. A
  session that belonged to another user is revoked, and a new one is created;
  factors never carry over between users.
- `weldid-core::assessment::assess(user, factors, policy, requirement, now)`
  is the **only** function that decides whether a session may get tokens,
  open account pages or perform a sensitive action. It is called at token
  issuance, at refresh, and on every account request, never cached. It
  returns `Satisfied { amr, acr, auth_time }`, `Refused` (inactive user),
  `NeedFirstFactor`, `NeedEmailVerification`, `NeedSecondFactor { allowed }`,
  `NeedEnrollment` (MFA required, nothing enrolled) or `NeedReauth`.
- `Requirement` comes from the request: `max_age`, `prompt=login` (a factor
  proven after the auth request was created), `acr_values` (`mfa`), and
  "recent" (a factor within 10 minutes) for sensitive account actions.
- amr: password → `pwd`, email code → `email`, TOTP → `otp`, passkey →
  `hwk` + `user`, recovery code → `rcv`, federated → `fed`; `mfa` is added when
  a second-factor kind (TOTP, recovery code) is proven together with a first
  factor, or a passkey with user verification is used. Password plus email
  code is not MFA. acr is `mfa` when `mfa` is in amr, else `1`.

## Flows

A flow is one multi-step browser task bound to one session: `sign_in`,
`sign_up`, `reset_password`, `verify_email`, `change_email`. Every POST names
its flow id; the server refuses a flow whose `session_id` isn't the caller's
session, or that is expired or consumed. Codes belong to a flow: 6 digits,
10 minutes, at most 5 attempts, single use, compared in constant time, and
stored as HMAC-SHA-256 under a key derived from the master key (a plain hash of
a 6-digit code is reversed from a database dump in milliseconds).

Enumeration rule: known and unknown emails get the same pages, the same
status codes and similar timing (unknown users still run a dummy Argon2id
verify; "send a code" to an unknown email sends nothing but answers the same).

## HTTP surface

Public listener. Requests whose `Host` isn't `public_url`'s host are answered
`421 Misdirected Request`. Absolute URLs always come from `public_url`, never
from `Host` or `X-Forwarded-*`.

### OIDC (per issuer, prefix `P`)

| Method | Path | Notes |
|---|---|---|
| GET | `P/.well-known/openid-configuration` | Discovery |
| GET | `P/.well-known/oauth-authorization-server` | RFC 8414, same document |
| GET | `P/oauth/jwks` | Keys whose `created_at <= now < expires_at` |
| GET | `P/oauth/authorize` | `response_type=code` only; PKCE S256 required for every public client and for confidential clients unless `require_pkce = false` (only the conformance suite's clients set that); exact `redirect_uri`; unknown client or bad redirect → error page, never a redirect; other errors → redirect with `error`. Stores an `auth_requests` row bound to the session, then: satisfied → code; `prompt=none` and not satisfied → `login_required`; else → `P/login?ar=` (`prompt=create` → `P/signup?ar=`) |
| POST | `P/oauth/token` | `authorization_code` (code bound to client, redirect URI, PKCE verifier; 60 s; reuse revokes what it issued), `refresh_token` (rotation; reuse of a rotated token revokes the family; user, client and session re-checked and the assessment re-run), `client_credentials` |
| GET, POST | `P/oauth/userinfo` | Bearer access token |
| POST | `P/oauth/revoke` | RFC 7009 |
| GET, POST | `P/oauth/logout` | RP-initiated logout. `post_logout_redirect_uri` exact match for the client from `id_token_hint` or `client_id`. Without a valid `id_token_hint` for the current session, a confirmation page (POST) |

Access token: JWT, `typ: at+jwt`, ES256, claims `iss sub aud exp iat jti
client_id sid auth_time amr acr scope`; no workspace claim. ID token (RS256 unless the client chose ES256): `iss
sub aud exp iat auth_time nonce sid amr acr azp` plus `email
email_verified name given_name family_name picture locale` per scope.
Refresh token: opaque `wrt_…`.

### Sign-in UI (per issuer, prefix `P`)

| Path | Page |
|---|---|
| `P/login` | Email first (`login_hint` prefilled), then methods: password, email code |
| `P/login/password`, `P/login/code/send`, `P/login/code` | POST steps |
| `P/signup` | Name, email, password → verify by code (only if `self_registration`) |
| `P/verify` | Email verification code |
| `P/forgot`, `P/reset` | Password reset by code; on success every other session and refresh token of the user is revoked |
| `P/logout` | Sign-out confirmation |
| `P/account` | Profile, email change, password, sessions (sign out others), security events |
| `P/assets/*` | Hashed static files (CSS, JS), long cache |

Every page: CSP `default-src 'none'; script-src 'nonce-…'; style-src 'self';
img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'
<redirect target of the active auth request>; frame-ancestors 'none';
base-uri 'none'`, plus `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Every POST checks
the CSRF token and, when present, that `Origin` is `public_url`'s origin.

### Admin API (platform issuer only)

Bearer access token from `client_credentials`, `aud` must contain
`weldid-admin`, scope per route.

| Method | Path | Scope |
|---|---|---|
| GET | `/admin/v1/users/{id}` | `weldid:users.read` |
| GET | `/admin/v1/users?email=` | `weldid:users.read` |
| POST | `/admin/v1/users` | `weldid:users.write` |
| PATCH | `/admin/v1/users/{id}` | `weldid:users.write` (name fields, locale, picture, metadata) |
| DELETE | `/admin/v1/users/{id}` | `weldid:users.write` (anonymise, revoke sessions and tokens) |
| GET | `/admin/v1/users/{id}/sessions` | `weldid:sessions` |
| DELETE | `/admin/v1/sessions/{id}` | `weldid:sessions` |
| GET | `/admin/v1/events?after={id}&limit={n}` | `weldid:events.read` (outbox, ascending id) |

Responses follow WeldSuite's shape: `{ "data": … }`, list `{ "data": [...],
"pagination": { "hasMore", "cursor" } }`, error `{ "error": { "code",
"message" } }`.

Outbox kinds: `user.created`, `user.updated`, `user.email_changed`,
`user.deleted`, `session.revoked`.

### Ops listener

`GET /healthz` (process up), `GET /readyz` (database reachable, keys loaded),
`GET /metrics` (Prometheus).

## Signing keys

Two keys per issuer: ES256 (access tokens) and RS256 (ID tokens by default, as OIDC Core 15.1 requires; a client may choose ES256 with `id_token_alg`). Generated by WeldID (RSA 3072), private key sealed with `WELDID_MASTER_KEY`
(AES-256-GCM, AAD `weldid:signing-key:{kid}`). Rotation every 90 days; the next
key is created (and published) 7 days before the current one retires; a
retired key stays in JWKS for one day after retirement. A background task
checks every hour; `weldid keys rotate` forces a rotation.

## Rate limits

`Limiter` trait (Valkey implementation, in-memory fallback). Rules: sign-in
attempts per account (10 per 15 min) and per IP (50 per 15 min), code sends
per email (5 per hour), code checks per flow (the code's own 5 attempts),
sign-ups per IP (10 per hour), token endpoint per client (600 per minute).
Lockouts are temporary; there is no permanent lock.

## Server internals (`weldid-server`)

```
src/
  lib.rs          build_app(AppState) -> Router (public listener), build_ops_app(AppState) -> Router, serve(Config)
  state.rs        AppState: Arc<Config>, Store, Arc<Ui>, Arc<dyn Mailer>, KeyManager, Arc<dyn Limiter>,
                  Arc<dyn Clock>, PasswordHasher, Sealer, ClientRegistry
  error.rs        AppError -> HTML error page (UI routes), OAuth JSON (token/revoke/userinfo), WeldSuite JSON (admin)
  middleware/     host.rs (421 on foreign Host), headers.rs (security headers, CSP nonce per request, form-action
                  extension), session.rs (BrowserSession extractor: load or create the issuer's session, set cookie;
                  SignedIn extractor runs the assessment), csrf.rs, client_ip.rs, locale.rs
  ratelimit.rs    Limiter trait, MemoryLimiter, ValkeyLimiter
  keys.rs         KeyManager: ensure/rotate signing keys, sign JWTs, JWKS document
  tokens.rs       Mint access, ID and refresh tokens; verify WeldID access tokens (userinfo, admin API)
  clients.rs      ClientRegistry (from config); client authentication: private_key_jwt (aud, exp, jti replay via
                  client_assertions), client_secret_basic (Argon2id hash compare)
  oidc/           discovery, jwks, authorize, token, userinfo, revoke, logout, redirect (exact-match helpers)
  signin/         login, signup, verify, reset, complete (finish a flow: assessment -> code redirect or next step)
  account/        overview, email, password, sessions, security
  admin/          bearer auth + scopes, users, sessions, events
  ops.rs, audit.rs, jobs.rs (key rotation, purge)
tests/            End-to-end through the Router (tower::ServiceExt) with TestDb, MemoryMailer and FixedClock:
                  full authorization-code flows, refresh, logout, admin API, and the rules in docs/rules.md
```

`signin::complete::finish(state, session, auth_request) -> Response` is the one
path from "a factor was just proven" to "redirect the browser": it re-reads the
user, runs the assessment, and either renders the next step or issues the
authorization code.

## Security rules

`docs/rules.md` maps every bug class from Zitadel's advisories to the rule that
prevents it here and the test that proves it. A change that touches auth code
keeps that table true.
