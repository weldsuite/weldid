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
| `weldid` (bin) | CLI (clap): `serve`, `migrate`, `check-config` (every problem, exit 1), `keys rotate [--issuer]`, `admin user create\|disable\|enable\|revoke-sessions`, `admin staff add --email --name [--roles a,b]` (no password: the person sets one at `/staff/forgot`); `--config` or `WELDID_CONFIG`; JSON logs on stderr (`--log-format text`), `RUST_LOG`; exit codes 0 done, 1 configuration, 2 arguments, 3 runtime failure, 4 no such user, 5 email taken | server |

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
refresh_reuse_grace_seconds = 10            # a rotated refresh token presented again this soon by its
                                            # client rotates again (two tabs); 0 = off, at most 60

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
name = "WeldSuite"                          # optional; the sign-in pages say "continue to {name}"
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

Switches (environment, not secrets): `WELDID_DEV_PREVIEW=1` serves
`/dev/preview` (every page in every state; never in production), and
`WELDID_ALLOW_RP_ID_CHANGE=1` lets the server start with a `passkeys.rp_id`
other than the one it recorded (see "Instance settings").

## Ids

Random, never reused, `prefix_` + 26 Crockford base32 characters (128 bits):
`usr_`, `ses_`, `ar_`, `flw_`, `cod_`, `rt_`, `rtf_` (refresh family), `key_`;
and, never stored as rows, `at_` (an access token's `jti`) and `err_` (the
reference an internal error shows and logs). Ids are not secrets. Anything
that grants access (session cookie, authorization codes, refresh tokens) is a
separate 256-bit random token, and only its SHA-256 is stored; one-time codes
are stored as HMAC-SHA-256 (see "Flows").

## Data model

See `crates/weldid-store/migrations/`. Tables: `users`, `sessions`,
`auth_requests`, `flows`, `codes`, `authorization_codes`, `refresh_tokens`,
`signing_keys`, `client_assertions` (jti replay cache), `audit_events`
(append-only: a trigger refuses UPDATE; DELETE only by the retention job),
`outbox_events` (the admin event feed), `instance_settings` (install-wide
values the server records; the one table without `issuer`).

Retention (the background jobs): expired auth requests, flows, codes and
assertion ids, and dead sessions and refresh tokens (`Store::purge_expired`,
every 10 minutes); audit events after 365 days and outbox events after 30
days (every 6 hours). A feed consumer that is down longer than 30 days
resyncs from the admin API.

## Instance settings

`passkeys.rp_id` is recorded at first start. Passkeys are bound to it, so a
server whose config names another RP ID refuses to start and says that the
change orphans every passkey; `WELDID_ALLOW_RP_ID_CHANGE=1` records the new
value instead (with a warning).

## Sessions and the assessment

- A browser gets a session row on its first visit to an authorize or sign-in
  page (`user_id` null, 1-hour expiry until it signs in; at most 600 new
  sessions per client IP per hour). The cookie holds a 256-bit token; the row
  stores its SHA-256 and a separate `csrf_token`. Cookie: `__Host-` name,
  `Path=/; Secure; HttpOnly; SameSite=Lax`; an anonymous session's cookie has
  no `Max-Age`, a signed-in one's lasts until the absolute expiry. Activity
  slides the idle expiry, written at most once a minute; a refresh at the
  token endpoint counts as activity of the session its family belongs to
  (refresh tokens never outlive their session).
- Binding a user (the first factor) replaces the session's factors with that
  one factor. When the session belonged to another user, it is revoked
  (`session.revoked` in the outbox) and replaced by a new session in the same
  transaction; the old session's pending auth requests move to the new one
  (the same browser). A flow that proved the factor is consumed before the
  binding, because the session id may change.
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
`421 Misdirected Request` (one `Host` header, equal to `public_url`'s
authority case-insensitively and otherwise exactly). Absolute URLs always come
from `public_url`, never from `Host` or `X-Forwarded-*`. `X-Forwarded-For` is
read `trusted_proxy_hops` deep for the client IP (rate limits, audit) only.
Bodies are limited to 64 KiB, requests to 30 seconds.

Language of a page: `?lang=` (the footer's links; remembered in the
`weldid_locale` cookie for a year) > `?ui_locales=` > the `weldid_locale`
cookie > `Accept-Language` > English. A sign-in page of an auth request uses
the request's stored `ui_locales` unless the person chose a language.

### OIDC (per issuer, prefix `P`)

| Method | Path | Notes |
|---|---|---|
| GET | `P/.well-known/openid-configuration` | Discovery |
| GET | `P/.well-known/oauth-authorization-server` | RFC 8414, same document; the staff issuer's is also at `/.well-known/oauth-authorization-server/staff` (RFC 8414 section 3) |
| GET | `P/oauth/jwks` | Keys whose `created_at <= now < expires_at` |
| GET, POST | `P/oauth/authorize` | Rate-limited per IP (300 per 5 minutes). Client known for this issuer with the code flow, and `redirect_uri` exact (loopback port aside) → else the error page, never a redirect. Then errors go back as a 303 with `error`, `error_description`, `state`, `iss`: `response_type=code` and `response_mode=query` only; `request`, `request_uri`, `registration` → `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`; a parameter sent twice → `invalid_request`; PKCE S256 required of every public client and of confidential clients unless `require_pkce = false` (only the conformance suite's clients set that); scopes = asked ∩ the client's (unknown ones dropped, none left → `invalid_scope`; without `openid` plain OAuth, no ID token); `prompt` `none`, `login` (`select_account` read as `login`), `create`, `consent`; `max_age`, `login_hint`, `ui_locales`, `acr_values` (`mfa`), `id_token_hint` (must be ours; its `sub` must be the session's user). A client that isn't `first_party` gets the "this app isn't available yet" page (`consent_required` with `prompt=none`) until the consent screen lands (phase 4). Stores an `auth_requests` row bound to the session (`prompt=none` never creates a session), then judges it with `requirement_for`: satisfied → code; `prompt=none` and not satisfied → `login_required` (`interaction_required` when only verification or a second factor is missing); else → the next step (`P/login?ar=`, `P/verify?ar=`, `P/mfa?ar=`; `prompt=create` → `P/signup?ar=`) |
| POST | `P/oauth/token` | `authorization_code` (consumed atomically; bound to client, redirect URI, PKCE verifier; 60 s; reuse revokes every refresh token the code started and is audited `code_reused`; user, session and assessment re-checked; a verifier for a code issued without a challenge is refused), `refresh_token` (bound to its client; scope may narrow, never widen, and the new refresh token keeps the full grant; rotation; reuse of a rotated token revokes the family, except within `tokens.refresh_reuse_grace_seconds` of its first rotation, when the same client gets another rotation, audited `refresh.reuse_within_grace`; user active, session active and the assessment re-run, else the family is revoked; a refresh counts as activity of the session; the new ID token keeps `auth_time`, `amr`, `acr`, no `nonce`), `client_credentials` (confidential clients; scopes asked ∩ the client's, all of them when none asked; no refresh or ID token). Anything else → `unsupported_grant_type`. `Cache-Control: no-store`, `Pragma: no-cache` |
| GET, POST | `P/oauth/userinfo` | Bearer access token (header, or `access_token` in a POST form); this issuer's, a user's (not `client_credentials`), scope `openid`, user still active. Claims per scope from the user as stored now |
| POST | `P/oauth/revoke` | RFC 7009, client authentication as at the token endpoint. A refresh token of the client → it and its family revoked. Unknown, foreign or access tokens → `200` as well (no oracle); access tokens can't be revoked and expire within `access_token_minutes` |
| GET, POST | `P/oauth/logout` | RP-initiated logout 1.0. `id_token_hint` verified with our keys even when expired (signature, `iss`, issued to a client of this issuer); client from the hint or `client_id` (they must agree); `post_logout_redirect_uri` exact match for that client, else the error page; `state` passed through. Hint's `sid` = this session, or no session → signed out at once (session and its refresh tokens revoked, cookie cleared, `sign_out` audited, `session.revoked` in the outbox) and a 303 to `post_logout_redirect_uri` (or `P/login`). Otherwise the sign-out confirmation (`LogoutConfirm` posting back here with `confirm`, the CSRF token and the request, validated again) |

Access token: JWT, `typ: at+jwt`, ES256, claims `iss sub aud exp iat jti
client_id sid auth_time amr acr scope`; no workspace claim. `aud` is the
client's `audience`, or the issuer URL when it has none (a string when there is
one value, an array otherwise); `sub` is the client id for
`client_credentials`. ID token (`typ: JWT`, RS256 unless the client chose
ES256, as long-lived as an access token): `iss sub aud exp iat auth_time nonce
sid amr acr azp at_hash` plus `email email_verified` (scope `email`) and `name
given_name family_name picture locale` (scope `profile`). Staff issuer only,
scope `roles` (Grafana, the admin console): a `roles` claim (array) in the
ID token, the access token and userinfo, read from the user's
`metadata.roles` at issuance; values that aren't `^[a-z0-9][a-z0-9_.:-]{0,63}$`
are dropped (an empty array when none are left). Refresh token:
opaque `wrt_…`; authorization code: opaque, 60 seconds. The authorization
response is a `303` to the exact registered `redirect_uri` with `code`,
`state` and `iss` (RFC 9207) appended to its query.

Discovery and JWKS are public: `Access-Control-Allow-Origin: *` and
`Cache-Control: public, max-age=300`. Discovery lists `client_secret_basic`,
`private_key_jwt` and `none` as client authentication (`client_secret_post`
is refused), assertion algorithms ES256, RS256 and EdDSA, `prompt` values
`none login create consent`, the `roles` scope and claim on the staff issuer,
and `false` for request objects, the claims parameter and front- and
back-channel logout.

CORS (never on HTML routes): the token, revocation and userinfo endpoints
answer browser apps (the platform SPA redeems codes and refreshes with
oidc-client-ts). An `Origin` is allowed when it equals the origin of a
redirect URI of one of the issuer's **public** clients (https, or http on a
loopback host; custom schemes have none); the origin is echoed, never `*`,
never with credentials, and every response carries `Vary: Origin`.
Preflights (`OPTIONS` with `Access-Control-Request-Method`) get `204` with
the allowed methods (`GET, POST`) and headers (`Authorization,
Content-Type`) for an allowed origin, and no CORS headers otherwise.
Discovery and JWKS answer preflights for any origin.

Client authentication (token and revocation endpoints), after the client's
rate limit: `client_secret_basic` (RFC 6749 2.3.1 form-decoding; an unknown
client costs the same Argon2id verify), `private_key_jwt` (RFC 7523: `iss` =
`sub` = client id; `aud` the token endpoint, the endpoint called or the issuer
URL; `exp` at most 5 minutes ahead; `iat`/`nbf` not in the future; a `jti`
never seen, recorded in `client_assertions`; a key of the client's JWKS with
ES256, RS256 or EdDSA, never `none` or HMAC), or none for a public client.
Redirect URIs match exactly; a public client's loopback redirect
(`http://127.0.0.1`, `http://[::1]`, `http://localhost`) may differ in the port
only (RFC 8252 7.3).

### Sign-in UI (per issuer, prefix `P`)

| Method | Path | Fields | Page / effect |
|---|---|---|---|
| GET | `P/login` | `?ar=` | Email step (the auth request's `login_hint` prefilled). Never finishes a sign-in |
| POST | `P/login` | `email`, `ar` | Starts a `sign_in` flow (the address is not looked up) → methods page |
| POST | `P/login/password` | `flow`, `password` | Rate-limited per account and IP; Argon2id verify (a dummy one without an active account with a password); "email or password is incorrect"; success binds the session (`pwd`), rehashes if needed, emails "new sign-in" for an IP + user agent not in the last 20 sign-ins, then `finish` |
| POST | `P/login/code/send` | `flow` | 5 per address per hour; a code to an active account, a decoy code otherwise; the same code page either way |
| POST | `P/login/code` | `flow`, `code` | Rate-limited like passwords; success verifies the address, binds the session (`email`), `finish` |
| GET, POST | `P/signup` | `given_name`, `family_name`, `email`, `password`, `ar` | Only with `self_registration` (page and handler). New address: unverified user + `sign_up` flow + code. Existing address: "someone tried to sign up" email to it and a flow with a decoy code. The same verify page either way; 10 per IP per hour |
| GET | `P/verify` | `?ar=` | For a signed-in unverified account (where `finish` sends it): a `verify_email` flow, code to its address (a reload reuses it) |
| POST | `P/verify`, `P/verify/resend` | `flow`, `code` | The code marks the address verified, then binds the session (`email`; a signed-in session adds the factor) and `finish` |
| GET, POST | `P/forgot` | `email`, `ar` | `reset_password` flow; code to an active account, a decoy otherwise; the reset page either way |
| GET | `P/reset` | `?flow=` | The reset page of a flow of this session |
| POST | `P/reset`, `P/reset/resend` | `flow`, `code`, `password` | The password is checked first (a refused one costs no attempt), then the code. Success: new password, every session and refresh token of the user revoked, `password_reset` audit, "password changed" email, a fresh session bound (`email`), `finish` |
| GET, POST | `P/mfa` | | Second factors arrive in phase 2: "two-step verification needed, not available yet" (403). Staff (MFA required) can't sign in until then |
| GET | `P/logout` | | Sign-out confirmation (GET signs nobody out) |
| POST | `P/logout` | | Revokes the session and its refresh tokens, clears the cookie, `session.revoked`, → `P/login` |
| GET | `P/account` | | Profile (signed in, assessed on every request) |
| POST | `P/account/profile` | `given_name`, `family_name` | `user.updated`, `profile_updated` |
| POST | `P/account/email` | `new_email` | Recent factor. `change_email` flow, code to the **new** address |
| POST | `P/account/email/verify`, `P/account/email/resend` | `flow`, `code` | The code changes the address (verified); taken meanwhile → generic error; "email changed" to the old address; `user.email_changed` |
| GET, POST | `P/account/password` | `current_password`, `new_password` | The current password, or a recent factor; policy; every other session revoked; "password changed" email |
| GET | `P/account/sessions` | | The user's active sessions with a device label |
| POST | `P/account/sessions/revoke`, `P/account/sessions/revoke-others` | `session_id` | Recent factor; only the user's own sessions; `session.revoked` |
| GET | `P/account/security` | | The user's audit events of the last 90 days, user-facing kinds only |
| GET | `P/assets/*` | | Hashed static files (CSS, JS), long cache |

Every form also posts `csrf`. "Recent factor": a factor proven in the last 10
minutes (`Requirement::sensitive_action`); a stale session is sent through
`P/login` and lands back on `P/account`. Emails go out in the background, so
no response waits for the mail relay only when an account exists. Sign-in,
sign-up, reset and code steps answer known and unknown addresses with the same
status and page; checking a decoy code answers exactly like a wrong one.

Every response of the public listener: CSP `default-src 'none'; script-src
'nonce-…'; style-src 'self'; img-src 'self' data:; font-src 'self';
connect-src 'self'; form-action 'self' <redirect target of the active auth
request>; frame-ancestors 'none'; base-uri 'none'` with a fresh nonce, plus
`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` (not no-referrer: under it browsers send `Origin: null` on same-origin POSTs, which the CSRF check refuses),
`X-Frame-Options: DENY`, HSTS on an https install, and `Cache-Control:
no-store` unless the route sets its own (hashed assets: a year, immutable;
discovery and JWKS: five minutes). The `form-action` target is the origin of
an https redirect URI or of a loopback one, or `scheme:` for a custom scheme.
Every POST checks the CSRF token (constant time) and, when present, that
`Origin` is `public_url`'s origin (`null` refused).

Errors: browser routes get the error page (in the request's language, with
a reference `err_…` for internal errors); the token and revocation endpoints
OAuth JSON `{error, error_description}` with `Cache-Control: no-store`;
userinfo the same with `WWW-Authenticate: Bearer …` (RFC 6750); the admin
API `{ "error": { "code", "message" } }`. No response carries the text of an
underlying error.

### Admin API (platform issuer only)

Bearer access token from `client_credentials` (a user's token is refused)
of the platform issuer, `aud` must contain `weldid-admin`, the client must
still be registered and allowed the route's scope; rate-limited per client
(the token endpoint's rule, 600 per minute). Unknown paths under the prefix
need a token too, then answer 404.

| Method | Path | Scope |
|---|---|---|
| GET | `/admin/v1/users/{id}` | `weldid:users.read` |
| GET | `/admin/v1/users?email=` | `weldid:users.read` (normalised as at sign-in; a list of zero or one) |
| POST | `/admin/v1/users` | `weldid:users.write` (`email`, `name`, `givenName`, `familyName`, `locale`, `picture`, `metadata`; unverified, no password; 201, 409 when taken) |
| PATCH | `/admin/v1/users/{id}` | `weldid:users.write` (`name`, `givenName`, `familyName`, `locale`, `picture`, `metadata` only; unknown fields are a 400; `null` clears; `metadata` is replaced as a whole object; without `name`, `name` follows the given and family names) |
| DELETE | `/admin/v1/users/{id}` | `weldid:users.write` (anonymise, revoke sessions and tokens; 204) |
| GET | `/admin/v1/users/{id}/sessions` | `weldid:sessions` (active sessions) |
| GET | `/admin/v1/sessions/{id}` | `weldid:sessions` (any state: `active` false once revoked or expired) |
| DELETE | `/admin/v1/sessions/{id}` | `weldid:sessions` (204, also when already revoked) |
| GET | `/admin/v1/events?after={id}&limit={n}` | `weldid:events.read` (outbox, ascending id; `after` default 0, `limit` 1–500, default 100) |

Bodies are JSON in camelCase. A user: `{id, email, emailVerified, name,
givenName, familyName, picture, locale, status, metadata, createdAt,
updatedAt, deletedAt}`; a session: `{id, userId, active, factors, authTime,
createdAt, lastSeenAt, idleExpiresAt, absoluteExpiresAt, revokedAt, ip,
userAgent}`; an event: `{id, at, kind, userId, data}` (`id` a number;
`pagination.cursor` the page's last id as a string, `null` for an empty
page). Every write appends its audit and outbox events in its transaction.

Responses follow WeldSuite's shape: `{ "data": … }`, list `{ "data": [...],
"pagination": { "hasMore", "cursor" } }`, error `{ "error": { "code",
"message" } }`.

Outbox kinds: `user.created`, `user.updated`, `user.email_changed`,
`user.deleted`, `session.revoked`.

### Ops listener

`GET /healthz` (process up), `GET /readyz` (database reachable, and a key
signing each algorithm for both issuers), `GET /metrics` (Prometheus:
`weldid_sign_ins_total`, `weldid_sign_in_failures_total`,
`weldid_tokens_issued_total`, `weldid_rate_limited_total`).

## Signing keys

Two keys per issuer: ES256 (access tokens) and RS256 (ID tokens by default, as OIDC Core 15.1 requires; a client may choose ES256 with `id_token_alg`). Generated by WeldID (aws-lc-rs; RSA 3072), private key stored as PKCS#8 sealed with `WELDID_MASTER_KEY`
(AES-256-GCM, AAD `weldid:signing-key:{kid}`). Rotation every 90 days; the next
key is created (and published) 7 days before the current one retires; a
retired key stays in JWKS for one day after retirement. A background task
checks every hour (and at start; signing heals a missed schedule), taking a
database lock per issuer so only one replica adds a key; `weldid keys rotate`
forces a rotation: the current keys stop signing at once and stay published a
day, scheduled successors are dropped, new keys sign from now. A key verifies
only while published, and only tokens whose `iat` falls in its signing window.
Keys are cached per replica and reloaded hourly, after this replica changed
them, and on an unknown `kid` (at most every 10 seconds). A key that doesn't
open with the master key stops the server from starting.

## Rate limits

`Limiter` trait (Valkey implementation, in-memory fallback). Rules: sign-in
attempts per account (10 per 15 min) and per IP (50 per 15 min), code sends
per email (5 per hour), code checks per flow (the code's own 5 attempts),
sign-ups per IP (10 per hour), token endpoint per client (600 per minute,
counted before the client authenticates), new anonymous sessions per IP (600
per hour), authorization requests per IP (300 per 5 minutes). Fixed windows;
keys are hashed (SHA-256) before they are kept.
When Valkey can't answer within 500 ms, credential rules (sign-in, code sends,
sign-ups) refuse and the others (token endpoint, anonymous sessions,
authorization requests) allow.
Lockouts are temporary; there is no permanent lock.

## Server internals (`weldid-server`)

```
src/
  lib.rs          build_app(AppState) -> Router (public listener) = with_middleware(routes(&state), state);
                  routes_with (extra routes per issuer, for tests), for_issuer; build_ops_app; serve(Config)
  state.rs        AppState (Clone): config, store, ui, mailer, keys (KeyManager), limiter, clock, passwords
                  (PasswordHasher), sealer, clients (ClientRegistry), codes (CodeHasher), mail_branding;
                  AppOptions (Argon2id cost, dev preview, RSA key source); helpers rate_limit, verify_password
                  and hash_password (blocking pool), send_auth_email, user_state
  error.rs        AppError -> HTML error page (IntoResponse + the error-page middleware), OAuthError (token,
                  revoke), BearerError (userinfo), AdminError (admin): fixed codes and messages, err_ references
  middleware/     host.rs (421 on foreign Host), headers.rs (security headers, CspNonce per request,
                  FormActionSources response extension), session.rs (BrowserSession, OptionalBrowserSession,
                  SignedIn, CurrentIssuer, bind_user, add_factor, assess_session, the response-cookie slot),
                  csrf.rs (CsrfForm<T>: Origin + token, then the form), client_ip.rs, locale.rs
  render.rs       RequestCtx extractor, PageCtx, render_page; the error-page middleware; P/assets/*; /dev/preview
  ratelimit.rs    Limiter trait, Rule (limit, window, fail mode), MemoryLimiter, ValkeyLimiter
  keys.rs         KeyManager: ensure_keys, rotate, sign, jwks, verify_jwt, ready
  tokens.rs       mint_access_token, mint_id_token, opaque tokens (refresh, authorization code),
                  verify_access_token (userinfo, admin API), verify_id_token_hint (authorize, logout),
                  staff_roles (the `roles` claim)
  clients.rs      ClientRegistry (from config), Client (redirect URI matching), ClientCredentials,
                  authenticate_client
  oidc/           discovery, jwks, complete (issue_authorization_code), authorize, token, userinfo, revoke,
                  logout, cors (allowed origins, preflights), params (query or form, duplicates refused)
  signin/         complete (finish, next_step, requirement_for); mod (flow steps, codes and decoy codes,
                  rate limits, background emails, sign_in = consume flow + bind_user + finish); login,
                  signup, verify, mfa, reset, logout
  account/        profile, email, password, sessions, security (behind SignedIn; require_recent for
                  sensitive actions), device (user agent → "Firefox on Windows")
  admin/          AdminAuth (bearer, audience, client token, scope per route), users, sessions, events;
                  cli (what the `weldid admin …` and `check-config` commands do)
  ops.rs, audit.rs (Audit builder), jobs.rs (key check, purge, retention), startup.rs (passkey RP ID guard)
  testing.rs      (feature `testing`) TestApp, TestClient, TestResponse, pkce_pair
tests/            End-to-end through the Router (tower::ServiceExt) with TestDb, MemoryMailer and FixedClock:
                  full authorization-code flows, refresh, logout, admin API, and the rules in docs/rules.md
```

The issuer of a route comes from the route itself (`for_issuer` layers an
`Extension<Issuer>` on each issuer's router), never from a path check.

`signin::complete::finish(state, issuer, session, auth_request) -> Response`
is the one path from "a factor was just proven" to "redirect the browser": it
re-reads the user, runs the assessment with what the auth request asks for
(`requirement_for`: `max_age`, `prompt=login`, `acr_values=mfa`), and either
redirects to the next step (`P/verify`, `P/mfa`, `P/login`, with `?ar=`), to
`P/account` (no auth request), or issues the authorization code through
`oidc::complete::issue_authorization_code`, the one place a code is made. That
function checks the auth request belongs to the session and issuer, the
client still exists with that redirect URI and the code flow, and the
satisfied user is the session's; then, in one transaction, completes the auth
request (once) and stores the code.

## Security rules

`docs/rules.md` maps every bug class from Zitadel's advisories to the rule that
prevents it here and the test that proves it. A change that touches auth code
keeps that table true.
