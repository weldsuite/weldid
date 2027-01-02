# WeldID architecture

WeldID is the OpenID Connect provider of one WeldSuite install (EU, or a
self-hosted install). It authenticates people and issues tokens. It does **not**
know workspaces, memberships or roles: WeldSuite keeps those ("membership
mode"). Plan and decision: `plans/weldid-auth-server.md` and ADR SEC-019 in
WeldSuite's internal documentation repository (`weldsuite-documentation`,
not public).

This document is the contract between the crates. Change it in the same commit
as the code that changes the contract.

## Crates

| Crate | Owns | Depends on |
|---|---|---|
| `weldid-core` | Ids, issuers, email normalisation, config model, crypto helpers (random, hashing, sealing), passwords (Argon2id), one-time codes, factors and the sign-in **assessment** (the one place that decides whether a session is good enough), the SSO domain rules (`sso`: claimed domains, the TXT proof), errors, clock | — |
| `weldid-store` | Postgres schema (`migrations/`), typed repositories, the test database harness | core |
| `weldid-mail` | `Mailer` trait, SMTP and in-memory mailers, the auth email catalog and its rendering (en, nl) | core |
| `weldid-ui` | Page templates, the stylesheet, small TS modules, i18n catalogs (en, nl), `render(page, ctx)` | core |
| `weldid-federation` | WeldID as an OpenID Connect client of outside identity providers (Google, Microsoft, Apple; a workspace's enterprise OIDC connection as `GenericOidc`): discovery, the authorization request (state, nonce, PKCE), the token request, ID token validation (rule 7), and the one outbound HTTP client (rule 11), which also fetches client ID metadata documents and the key sets they name (`SafeHttpClient::get_document`) and SAML metadata. And WeldID as a SAML 2.0 service provider (`saml`): the `AuthnRequest` (HTTP-Redirect), IdP metadata in and SP metadata out, and the strict profile of a response (rule 7), its own namespace-aware reader (quick-xml) plus XML signatures through `samael` on xmlsec1 (not on Windows). Keeps no state but caches; its crate documentation is the contract for what the server stores and checks | core |
| `weldid-server` | HTTP: OIDC endpoints, sign-in flows, enterprise SSO (routing, the DNS proof through hickory-resolver, the OpenID Connect callback, the SAML ACS and SP metadata), account pages, admin API, middleware, signing keys, token minting, rate limiting, `AppState` | all of the above |
| `weldid` (bin) | CLI (clap): `serve`, `migrate`, `check-config` (every problem, exit 1), `keys rotate [--issuer]`, `admin user create\|disable\|enable\|revoke-sessions`, `admin user import [--dry-run]` (accounts from an earlier provider as JSON lines on stdin, each keeping its id; with a proven address, also its bcrypt password digest, its authenticator key and its Google, Microsoft and Apple links, see "Ids"), `admin staff add --email --name [--roles a,b]` (no password: the person sets one at `/staff/forgot`); `--config` or `WELDID_CONFIG`; JSON logs on stderr (`--log-format text`), `RUST_LOG`; exit codes 0 done, 1 configuration, 2 arguments, 3 runtime failure, 4 no such user, 5 email taken (on import: an id taken, or any account refused) | server |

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
refresh_lost_reply_minutes = 10             # the same this long after its rotation, only while no token issued
                                            # for it was ever used (the reply got lost); 0 = off, at most 60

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
id = "weldsuite-mobile"
kind = "public"
redirect_uris = ["weldmail://sso-callback"]   # custom schemes or loopback http: a native app (RFC 8252)
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true
refresh_idle_days = 90                      # optional, native apps only, both or neither (at most 365):
refresh_absolute_days = 365                 # its own refresh lifetimes, which outlive the session's expiry
# sign_up_link = true                       # false: no "Create an account" link on the sign-in page in this
                                            # client's sign-ins; prompt=create and the sign-up page still work

[[clients]]
issuer = "platform"
id = "weldsuite-backend"
kind = "confidential"
auth_method = "private_key_jwt"             # private_key_jwt | client_secret_basic | client_secret_post
jwks = { keys = [] }                        # public keys for private_key_jwt (inline JSON)
grant_types = ["client_credentials"]
scopes = ["weldid:users.read", "weldid:users.write", "weldid:sessions", "weldid:events.read", "weldid:sso", "weldid:tenants"]
audience = ["weldid-admin"]

# Social sign-in (see "Federation"): one table per enabled provider and issuer.
# Listed = enabled; none by default (OPS-012: the operator decides whether an
# install offers these US providers).
[[social]]
issuer = "platform"
provider = "google"                         # google | microsoft | apple
client_id = "123.apps.googleusercontent.com"

[[social]]
issuer = "platform"
provider = "microsoft"
client_id = "6731de76-14a6-49ae-97bc-6eba6914391e"
tenant = "common"                           # common (default) | organizations | consumers | a tenant id

[[social]]
issuer = "platform"
provider = "apple"
client_id = "com.example.weldid"            # the Services ID
team_id = "ABCDE12345"
key_id = "KEY1234567"

# Clients WeldID learns at runtime (MCP clients; see "Registered clients").
# Platform issuer only: `[registration.staff]` is refused. Off by default.
[registration.platform]
dynamic = false                             # RFC 7591 at P/register
metadata_documents = false                  # https client ids = client ID metadata documents
scopes = ["openid", "profile", "email", "offline_access"]   # the most such a client gets; never weldid:* or roles
audience = ["weldsuite-api"]                # `aud` of their access tokens; never weldid-admin
unused_days = 30                            # a registration unused this long is deleted
resources = []                              # RFC 8707 resource indicators accepted (the MCP server's URL;
                                            # an entry ending in "/" covers everything under it)
tenant_selection_url = ""                   # the relying party's tenant selection page, e.g.
                                            # "https://app.example.com/auth/mcp-workspace" (https; http only
                                            # to localhost; no fragment): a request with a resource goes
                                            # there after consent (see "Tenant selection"); "" = no such step

# People without an email address choose one at sign-up (see "New addresses").
# Optional: without the section there is no such page. Platform issuer only.
[new_addresses]
domain = "mail.example.com"                 # the install's own mail domain, lower case
url = "https://app.example.com/api/weldid/new-addresses"   # the mail service's address API (https; http
                                            # only to localhost; no query)

# /.well-known/security.txt (RFC 9116). Optional: without it, WeldID's own
# private reporting page and SECURITY.md.
[security_txt]
contacts = ["mailto:security@example.com"]  # mailto: an address, or https URLs; at most 5
policy = "https://example.com/security"     # https
```

Secrets (environment): `WELDID_DATABASE_URL`, `WELDID_MASTER_KEY` (32 bytes,
base64), `WELDID_SMTP_URL`, `WELDID_VALKEY_URL` (optional; without it rate
limits are per replica), and `WELDID_CLIENT_SECRET_<CLIENT_ID>` for
`client_secret_basic` and `client_secret_post` clients (stored as an Argon2id
hash in memory at start; never logged). Per social provider:
`WELDID_SOCIAL_<ISSUER>_<PROVIDER>_SECRET`
(Google, Microsoft: WeldID's client secret there) or
`WELDID_SOCIAL_<ISSUER>_APPLE_KEY` (Apple: the `.p8` key, a PKCS#8 PEM, from
which WeldID signs Apple's client secret per token request); a listed provider
without its secret, or an Apple key that doesn't parse, fails the config.

Switches (environment, not secrets): `WELDID_DEV_PREVIEW=1` serves
`/dev/preview` (every page in every state; never in production), and
`WELDID_ALLOW_RP_ID_CHANGE=1` lets the server start with a `passkeys.rp_id`
other than the one it recorded (see "Instance settings").

## Ids

Random, never reused, `prefix_` + 26 Crockford base32 characters (128 bits):
`usr_`, `ses_`, `ar_`, `flw_`, `cod_`, `rt_`, `rtf_` (refresh family), `key_`,
`fst_` (a started outside sign-in), `fid_` (a linked outside identity),
`otp_` (an authenticator app), `pk_` (a passkey), `rc_` (one recovery code),
`cer_` (a passkey ceremony in progress), `dcr_` (a registered client: its
`client_id`), `grt_` (a person's grant to a client), `ssc_` (an enterprise
SSO connection), `ssd_` (one email domain of a connection); and, never stored as rows, `at_` (an access token's `jti`) and `err_` (the
reference an internal error shows and logs). One exception: a user imported
from an earlier provider (`weldid admin user import`) keeps that provider's
id, so the `sub` the applications already know stays the same; Zitadel's
(6 to 32 decimal digits) and Clerk's (`user_` and 20 to 40 base62
characters) are accepted (`ids::is_imported_user_id`). Such an import may also
bring what the earlier provider knew about signing in (`admin::cli::ImportedAccount`):
that it had proven the address; a bcrypt digest (`$2a$`, `$2b$`, `$2y$`,
cost 4 to 14), verified on the password as typed and replaced with Argon2id at
the first sign-in; an authenticator key (base32, 128 to 512 bits), stored
sealed and confirmed; and links to Google, Microsoft (with the tenant) and
Apple accounts by the provider's `sub`. A password, an authenticator or a
link comes only with a proven address (rule 6), and a link held by another
user refuses the account. Passkeys and recovery codes aren't imported.
Ids are not secrets. Anything
that grants access (session cookie, authorization codes, refresh tokens,
tenant challenges `wtc_…`) is a separate 256-bit random token, and only its
SHA-256 is stored; one-time codes are stored as HMAC-SHA-256 (see "Flows").

## Data model

See `crates/weldid-store/migrations/`. Tables: `users`, `sessions`,
`auth_requests`, `flows`, `codes`, `authorization_codes`, `refresh_tokens`,
`signing_keys`, `client_assertions` (jti replay cache), `audit_events`
(append-only: a trigger refuses UPDATE; DELETE only by the retention job),
`outbox_events` (the admin event feed), `instance_settings` (install-wide
values the server records; the one table without `issuer`),
`federated_identities` (an outside identity linked to a user: unique on
issuer, provider, the provider's `iss` and `sub`; the email the provider gave
last, shown and never matched on) and `federation_states` (one row per
started outside sign-in; see "Federation"). Second factors (see "Second
factors"): `totp_credentials` (an authenticator app: the secret sealed, a
setup bound to the session that started it until a code confirms it,
`last_used_step`; at most one confirmed per user), `webauthn_credentials`
(passkeys: credential id unique per issuer, the user handle, webauthn-rs's
`Passkey` as JSON, the name, counter and backup flags), `recovery_codes`
(keyed HMAC per code, `used_at`) and `passkey_ceremonies` (the sealed state
of a WebAuthn ceremony, bound to its session). Phase 4 (migration
`0005_registered_clients.sql`): `registered_clients` (RFC 7591 clients, a
`check` that refuses any issuer but `platform`; the metadata as registered,
`last_used_at`) and `client_grants` (what a person allowed a client that isn't
first-party: one row per issuer, user and client, the scopes allowed so far,
the name and redirect host shown, first allowed, last allowed, last used).
Phase 5 (migration `0006_sso_connections.sql`, platform only: a `check`
refuses any other issuer): `sso_connections` (a workspace's identity
provider: `tenant_ref` = WeldSuite's `workspaces.id`, opaque here; `protocol`
`oidc` or `saml`; for OpenID Connect the IdP's issuer, WeldID's client id there and
its secret sealed with the master key, AAD `weldid:sso-client-secret:{id}`;
for SAML (migration `0007_sso_saml.sql`) the IdP's entity id, single sign-on
URL and signing certificates (DER, 1 to 5) and where its metadata came from;
a `check` keeps each protocol's columns to its own rows;
extra scopes; `trust_emails`, `enabled`, `enforce_sso`; the display name) and
`sso_domains` (per connection: the domain, its proof token, `status` pending,
verified or suspended, the last check, `failing_since`, `next_check_at`; a
partial unique index keeps a domain verified for one connection at a time
across every workspace). A person who signs in through a connection has a
`federated_identities` row whose `provider_id` is the connection id. SAML's
replay cache is `saml_assertion_uses` (connection, assertion `ID`, until
when; the primary key is the check), purged by the jobs loop. Tenant
selection (migration `0009_tenant_selection.sql`, see "Tenant selection"):
`auth_requests` keeps the `resource` it was accepted for and the step's
state (the SHA-256 of the current challenge, unique, and its expiry; the
user it was made for; `tenant_decision` `allow` or `deny`, `tenant_ref` with
an `allow` only, when decided; `check`s keep a tenant to 1 to 64 of
`[A-Za-z0-9_-]` and the step off the staff issuer), and
`authorization_codes` and `refresh_tokens` carry the grant's `tenant_ref`.
A refresh token names the one it was issued for (`predecessor_id`, migration
`0010_refresh_lost_reply.sql`), and one that a retry after a lost reply
replaced has `superseded_at` next to its `revoked_at`.

Retention (the background jobs): expired auth requests, flows, codes and
assertion ids, and dead sessions and refresh tokens (`Store::purge_expired`,
every 10 minutes; an expired session that a live refresh token of a native app
with its own lifetimes still needs is not dead, and a superseded refresh token
stays until its family's absolute expiry, so that using it is always recognised
as reuse), and expired federation states with any identity they held
(`Store::purge_federation_states`, at the same time), and expired passkey
ceremonies and authenticator-app setups (`Store::purge_second_factor_leftovers`,
at the same time), and registered clients nobody used (nor registered) for
`registration.platform.unused_days`, with their grants, their refresh tokens
revoked (`Store::purge_unused_registered_clients`, at the same time, only while
registration is on); a deleted user's linked identities, second factors and
grants go with the deletion; a deleted SSO connection takes its domains and
the identities linked through it (the accounts stay); audit events after 365 days and outbox events after 30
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
  (refresh tokens never outlive their session, but see the next point).
- A native app may outlive the browser session's expiry. A `[[clients]]`
  entry with `refresh_idle_days` and `refresh_absolute_days` (both or
  neither, 1 to 365, idle at most absolute; only for a public client whose
  redirect URIs are all custom schemes or `http` to a loopback address,
  RFC 8252; never for a registered client) gets refresh tokens of those
  lifetimes instead of `[tokens]`'s, and at refresh its session only has to
  be not revoked, where every other client needs it active. Revoking the
  session (the account page, the admin API, a password reset, a sign-out)
  still ends the app's sign-in, and the assessment still runs at every
  refresh. A refresh on an expired session only moves its `last_seen_at`
  (`Store::mark_session_seen`): it never brings the session back, so the
  browser signs in again as before. While a live refresh token of such a
  client needs it, the purge keeps the expired session, and the account
  page and the admin API list it with the active ones
  (`Store::list_signed_in_sessions_for_user`), so the person can still
  sign the app out there.
- Binding a user (the first factor) replaces the session's factors with that
  one factor. When the session belonged to another user, it is revoked
  (`session.revoked` in the outbox), or set aside when the person is adding
  an account (see "Several accounts in one browser"), and replaced by a new session in the same
  transaction; the old session's pending auth requests move to the new one
  (the same browser). A flow that proved the factor is consumed before the
  binding, because the session id may change.
- Proving a factor appends `{kind, at}` to `sessions.factors`. Proving the
  first factor for a user **rotates** the session token and the CSRF token. A
  session that belonged to another user is revoked or set aside, never
  reused, and a new one is created;
  factors never carry over between users.
- `weldid-core::assessment::assess(user, factors, policy, requirement, now)`
  is the **only** function that decides whether a session may get tokens,
  open account pages or perform a sensitive action. It is called at token
  issuance, at refresh, and on every account request, never cached. It
  returns `Satisfied { amr, acr, auth_time }`, `Refused` (inactive user),
  `NeedFirstFactor`, `NeedEmailVerification`, `NeedSecondFactor { allowed }`,
  `NeedEnrollment` (MFA required, nothing enrolled) or `NeedReauth`.
  `user` is read fresh for every call (`AppState::user_state`), the second
  factors the user has set up included (`Store::enrolled_second_factors`: a
  confirmed app, passkeys, unused recovery codes), so a factor enrolled or
  removed a moment ago counts at once on every path: the sign-in steps
  (`finish`), authorize, the token endpoint, refresh and the account pages
  (`SignedIn`). Having a second factor makes MFA required for that user even
  where the issuer's policy is optional. `user_state` also says whether the
  user's address is on a domain whose SSO connection enforces SSO
  (`sso_required`, see "Enterprise SSO"): then only an SSO sign-in
  (`FactorKind::Sso`) counts as the first factor, so turning enforcement on
  stops existing password, code, passkey and social sessions at their next
  token, refresh or account request.
- `Requirement` comes from the request: `max_age` (a factor at most that
  old, or proven since the auth request was created: the person signed in
  for this very request, so the time that takes, or the consent page, never
  sends them back, and `max_age=0` can be met), `prompt=login` (a factor
  proven after the auth request was created), `acr_values` (`mfa` without
  `1`: the values are the ones the client accepts, OIDC Core 3.1.2.1), and
  "recent" (a factor within 10 minutes) for sensitive account actions.
- Step-up: when MFA is needed (the issuer requires it, `acr_values` asks
  for it, or the user has a second factor), the client's `max_age` and
  `prompt=login` are met only by a **second-factor** kind (TOTP, recovery
  code, passkey) inside the window. Typing the password again doesn't stand
  in for the second factor, so "`amr` has `mfa`, `auth_time` N minutes ago"
  means the second factor was proven N minutes ago or later. A session
  whose second factor is too old but whose first factor is recent enough
  (a password typed on the account page, an email code) gets
  `NeedSecondFactor` and goes to `P/mfa`, which asks for the code or
  passkey again; one where nothing is recent enough gets `NeedReauth` and
  signs in again at `P/login` (which replaces the session's factors), then
  `P/mfa`. A passkey used to sign in again is both at once. Without MFA, any
  factor meets them, as before. "Recent" (WeldID's own sensitive account
  actions) works the same way: where MFA is needed, only a second factor
  inside the 10 minutes renews it, so the account page's current password
  doesn't (a stolen session plus the password would otherwise add a passkey
  or change the address). Account actions and linking send a session whose
  second factor is too old to sign in again (`signin::complete::reauth_step`):
  `P/mfa` without an auth request finds the old second factor enough and
  would send the browser back. `auth_time` stays the latest proof.
- amr: password → `pwd`, email code → `email`, TOTP → `otp`, passkey →
  `hwk` + `user`, recovery code → `rcv`, federated and SSO → `fed`; `mfa` is added when
  a second-factor kind (TOTP, recovery code) is proven together with a first
  factor, or a passkey with user verification is used. Password plus email
  code is not MFA. acr is `mfa` when `mfa` is in amr, else `1`.

### Several accounts in one browser

Platform issuer only. A browser can be signed in to up to 5 accounts
(`MAX_ACCOUNTS`), for instance a personal and a work one. Each is an ordinary
session row with its own factors, CSRF token and refresh tokens; nothing in the
database links them.

- The session cookie names the session **in use**. A second cookie,
  `__Host-weldid_accounts` (the same attributes), holds the tokens of the
  others, oldest first, joined with `.`. Only the browser knows that they
  belong together, and a session counts only when the browser sends its
  token: its id (`ses_…`) is never enough. Unknown, expired, revoked and
  repeated tokens are ignored and dropped at the next change.
- **Adding** an account is opt-in: only while the session in use has a
  pending auth request whose `prompt` has `select_account` does signing in as
  someone else set that session aside (`keeps_account`). Any other sign-in as
  someone else revokes it, so on a shared computer the next person doesn't
  get the last one's account. One more than the maximum revokes the oldest.
  Signing in again to an account the browser already has renews that
  account's own session, so its clients stay signed in.
- **Choosing** one (`P/accounts`) swaps the tokens in the two cookies and
  moves the pending auth requests to the chosen session. It proves nothing:
  the chosen session keeps the factors it had, and the assessment judges it
  for the request as always. Flows and pending social links stay with the
  session that started them.
- **Which account a request is for**: `id_token_hint`'s `sub`, else
  `login_hint` as an address, when the browser is signed in to it (also with
  `prompt=none`); else the one in use. `prompt=select_account` shows the
  chooser when there is an account to choose, else the sign-in page;
  `login select_account` goes straight to the sign-in page and keeps the
  accounts there are. Signed out of the one in use, a request that names no
  account gets the chooser; another account never takes its place silently.
- **Signing out** ends one account and leaves the others (`P/logout`,
  `P/accounts`, `P/oauth/logout`); `all_accounts` ends them all.

The staff issuer has one account per browser: no such cookie, and
`select_account` means `login`.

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

## Second factors

Three kinds, in `weldid-core` (`totp`, `recovery`), `weldid-store`
(migration `0003_second_factors.sql`) and `weldid-server::factors` (shared by
the sign-in step, enrolment and the account page):

- **Authenticator app (TOTP, RFC 6238)**: HMAC-SHA-1, 6 digits, 30-second
  steps, one step of skew either way. The secret is 160 random bits, shown
  once as a QR code (an SVG path drawn by `qrcodegen`, no image, no inline
  style) and as the base32 key, and stored sealed with the master key (AAD
  `weldid:totp:{issuer}:{user}:{id}`). A setup starts with a POST, is bound to
  the session that started it, lives 15 minutes and is confirmed by a code
  from the app. A code is accepted only for a time step later than the last
  accepted one (`use_totp_step`, one UPDATE), so a code works once even when
  two requests race.
- **Passkeys (WebAuthn, `webauthn-rs` 0.6, no OpenSSL)**: RP ID
  `passkeys.rp_id` (the public host or a registrable parent of it; checked by
  `weldid check-config`, recorded at first start), the only accepted origin
  `public_url`, user verification required, discoverable credentials
  preferred. A passkey is a first factor ("Sign in with a passkey", and in the
  email field's autofill: `autocomplete="username webauthn"` with conditional
  mediation) and a second factor. Ceremony state lives on the server only:
  serialised, sealed with the master key (AAD names the issuer, ceremony,
  session and purpose), stored in `passkey_ceremonies` bound to the session,
  taken with `DELETE … RETURNING` (single use), 5 minutes, one per session and
  purpose. A signature counter that doesn't move forward is refused and
  audited (`passkey_counter_regressed`). Each ceremony has two requests: the
  page's script POSTs JSON to `…/options` with the session's CSRF token in
  `X-CSRF-Token` (`CsrfJson`: `Origin` checked, `application/json` only) and
  gets the options; it runs `navigator.credentials.create/get` and posts the
  answer as the `credential` field of an ordinary form, which the server
  answers with a page or a redirect. An options request the step doesn't allow
  gets `403` JSON; the script then posts the form as it is and the server
  says where to go.
- **Recovery codes**: 10 per set, `xxxxx-xxxxx` from 30 unambiguous
  characters (49 bits), stored as HMAC-SHA-256 under a key derived from the
  master key over user id and the normalised code. The first app or passkey
  of an account comes with a set, shown once (a list, a copy button, a
  `data:text/plain` download); a new set replaces the old one; removing the
  last app or passkey removes them. A code is used with one UPDATE, so it
  works once even when two requests race. Unused codes count as an enrolled
  second factor (they exist only beside an app or a passkey).

Every change of a user's factors runs in one transaction that first locks
the user's row (`lock_second_factors`), appends its audit event
(`second_factor_added`, `second_factor_removed`) and `user.updated` to the
outbox, and emails the user afterwards (`SecondFactorAdded`,
`SecondFactorRemoved`). Setting up or changing a factor needs
`assessment::may_enroll`: a factor proven in the last 10 minutes and, when
the user already has a second factor, that factor proven (the sensitive
action requirement); the one exception is forced enrolment
(`NeedEnrollment`), where a recent first factor lets the person set up their
first second factor. An identify-only session never qualifies. When the
issuer requires MFA, the last app or passkey can't be removed. Every second
factor check (TOTP, recovery code, passkey) counts against the sign-in limits
per account and per IP before it runs.

## Federation (social sign-in)

Google, Microsoft and Apple (`[[social]]`; enterprise OIDC is "Enterprise
SSO" below, as is SAML). The sign-in and sign-up pages have no provider
buttons; the Linked accounts page (`P/account/linked`) links one. `weldid-federation` speaks the protocol;
`weldid-server::signin::federation` follows the contract in that crate's
documentation step by step. Rules 6, 7 and 11.

**Start** (`POST P/federation/{provider}/start`, CSRF token; the provider must
be enabled on the route's issuer, else 404): a sign-in for an auth request
(`ar`), or linking (`purpose=link`: a signed-in user with a factor proven in
the last 10 minutes, else through `P/login` first). `Federation::begin` makes
`state`, `nonce` and a PKCE verifier (256 random bits each). The server stores
a `federation_states` row: `state_hash` (SHA-256; the state itself is never
stored), issuer, the browser's session, `binding_hash`, the provider, the
purpose (and the auth request, or the user being linked), the pending
authorization sealed with the master key (AAD
`weldid:federation-state:{id}`), and an expiry 10 minutes out. The browser
gets a 303 to the provider and the binding cookie `__Host-weldid_fed` (a fresh
256-bit token, only its SHA-256 stored; `HttpOnly; Secure; Path=/;
Max-Age=600`, `SameSite=Lax`, or `None` for Apple's cross-site `form_post`).
The Linked accounts page, the one page with provider buttons, adds the
providers' authorization endpoints to `form-action`.

**Callback** (`GET P/federation/{provider}/callback`; Apple:
`POST`), in this order, any failure being the error page (400), never a
redirect: (1) the row by `state_hash` and issuer; (2) consumed in one
conditional `UPDATE` (not consumed, not expired) before anything else, even
when the provider answered `error=` (a state works once); (3) the route's
provider is the row's and still enabled; (4) the binding cookie's SHA-256
equals `binding_hash` (constant time), and for a GET the session is the row's;
(5) the response mode is the one asked for, the pending authorization opens,
and `Federation::complete` redeems the code and validates the ID token. The
binding cookie is cleared on every callback response. The identity
(provider, the provider's `iss` and `sub`, email, `email_verified`, profile)
stays on the server: when it has to wait for a later request it is sealed on
the row (AAD `weldid:federation-identity:{id}`) with what it waits for
(`awaiting`), and that request uses it once (`used_at`), in the same session.
The pages after a callback never repeat its code or state (their language
links point at the sign-in page).

**Apple** posts its callback cross-site (`form_post`): no session cookie, no
CSRF token, Apple's `Origin`. That one route takes no `CsrfForm`; the state
row and the binding cookie (`SameSite=None`) do the job. It runs steps 1 to 5,
stores the identity (`awaiting = finish`) and answers 303 to
`GET P/federation/apple/finish?s={row id}`, a same-site request with the
session cookie, which uses the row only for the session that started it.
Apple's unsigned `user` field (the name, first sign-in only) prefills the
name, nothing more.

**Outcomes** of a sign-in, looked up by (issuer, provider, `iss`, `sub`),
**never by email**:

- Linked to an active user: `last_used_at` and the email as last seen are
  updated, the session is bound (`bind_user`, `Federated`, amr `fed`), the
  "new sign-in" email goes out as for a password, and `finish` decides the
  rest (second factor, verification, the code). A disabled user gets the
  "account disabled" page.
- Not linked, the provider vouches for the email (`email_verified`; Google's
  and Apple's flag, never Microsoft's, and only for an address on a domain
  the provider is the authority for: Google's `gmail.com` and
  `googlemail.com` or the Workspace domain it names in `hd`, Apple's own
  domains and its private relay) and no account has it: with
  self-registration, a new account (address verified, names from the
  provider, no password) and the link, in one transaction (`account_created`,
  `identity_linked`, `user.created`), then bound and finished.
- Not linked, vouched-for email of an existing account: nothing is linked.
  The identity waits on the row (`awaiting = link`, the account's id) and the
  "you already have an account" page asks the person to sign in to it
  (password or code, `P/login/password`, `P/login/code/send`, with a
  `sign_in` flow). When that sign-in is complete, second factor included,
  `finish` links the identity (`link_pending`), provided a first factor was
  proven in this session after the identity was stored. If another user's
  sign-in replaces the session, the waiting identity moves to the new session
  with the pending auth requests; it only ever links to the account it waits
  for.
- Not linked, email not vouched for: the address is proven by a code first
  (`P/federation/verify`), and the page is the same whether it has an account
  (rule 15). No account: a verification code, and the code creates the account
  (verified) and links. An active account: a sign-in code, and the code signs
  in to that account (`email`, as on the sign-in page) with the identity
  waiting as above. A disabled account or closed registration: a code that
  never matches.
- No email at all: the error page; nothing is created.

**Linked accounts** (`P/account/linked`): the user's identities (provider,
email as last seen, when linked and last used) and the enabled providers not
yet linked. Connecting starts a sign-in with `purpose=link`; its callback
links to the signed-in user who started it, in that session, or answers that
the identity is linked to another account (never moved). Disconnecting
(`P/account/linked/unlink`, recent factor) is refused when it would leave no
way to sign in: no password, no passkey and no other linked identity (an
email code doesn't count: a mailbox is a recovery channel, and an Apple relay
address stops forwarding once Apple is gone). Linking and unlinking append
`identity_linked` / `identity_unlinked` and `user.updated`. Refused callbacks
are audited `federation_failed` with a reason, never a secret.

A provider removed from the config is refused at once: its button goes, start
and callback answer as for any unknown provider, and a waiting identity of it
is never linked.

## Enterprise SSO

A workspace of WeldSuite signs its people in through its own identity
provider: OpenID Connect (phase 5a) or SAML 2.0 (phase 5b, "SAML" below).
Platform issuer only: the staff issuer has no SSO routes, no connections (a
database `check`) and never requires SSO. `weldid-core::sso` holds the domain
rules, `weldid-server::sso` the rest (rules 6, 7, 11 and 13).

**Connections** are managed by the WeldSuite backend through the admin API
(`/admin/v1/tenants/{tenantRef}/sso/…`, scope `weldid:sso`; see "Admin
API"). A connection belongs to one workspace (`tenant_ref`); every admin read
and write names the workspace as well as the id, so another workspace's
connection is a 404. The client secret is write-only (sealed, never returned;
the answer says `hasClientSecret`). A new connection is disabled until
`enabled` is set. Each connection has its own callback,
`{public_url}/sso/{connection id}/callback` (`redirectUri` in the API), which
the workspace registers at its IdP.

**Domains and their proof.** A connection serves email domains. A claimed
domain (`weldid_core::sso::normalize_domain`) is lowercase ASCII (IDNA), two
or more labels, not an IP address, not a public suffix on its own (`co.uk`,
the compiled-in Public Suffix List) and not a public mailbox provider's
(`gmail.com`, `outlook.com`, … `PUBLIC_MAILBOX_DOMAINS`). Each domain gets a
fresh 128-bit token; it is proven by a TXT record `_weldsuite-sso.<domain>` =
`weldsuite-sso-verification=<token>` (ADR SEC-010's record), looked up through
the system resolver (`sso::dns::SystemResolver`, hickory-resolver over
`resolv.conf`; tests inject `FakeDns`) as a fully qualified name (no search
domains). A check (`sso::domains::check_domain`) runs when the admin API asks
(`…/verify`) and from the jobs loop for every domain whose `next_check_at` is
due (`recheck_due`, every 5 minutes, 100 at a time): verified and suspended
domains hourly, pending ones hourly for their first 7 days and daily after,
a failed lookup again after 15 minutes. Found → verified (unless another
connection holds the domain verified: the unique index refuses it, the
domain stays as it was, the API answers 409 `domain_in_use`). Missing or
another value: a pending domain stays pending; a verified one records
`failing_since` and stays verified for a **72-hour grace period**, then is
suspended (audited `sso_domain_suspended`); a suspended one stays suspended
until the record is found again. A failed lookup (timeout, SERVFAIL) never
counts against a domain. A suspended domain routes nowhere and enforces
nothing, and another connection may verify it.

**Routing** (`sso::route_for`): an address on a domain verified for an
enabled connection. At `POST P/login` such an address gets the SSO page
(`LoginSso`: "Continue with {display name}", the address's domain named,
and, unless SSO is enforced, "Use a password or a code instead", which posts
the email step again with `method=other`). The decision uses the domain
only, so every address of the domain gets the same page whether or not it
has an account (rule 15); the page names neither the workspace nor the IdP.
It is a page with a button, not a redirect: the start is a POST (a GET never
changes state), and the page's CSP `form-action` allows the connection's
authorization endpoint (from its discovery document, cached an hour) and
issuer, which the email page can't know in advance.

**Start** (`POST P/sso/start`, `flow`, CSRF token): the `sign_in` flow of the
address; the connection is looked up again from the flow's address (never
taken from the form). As for social sign-in: rate-limited like authorization
requests, `Federation::begin` with the address as `login_hint`, a
`federation_states` row (`provider_id` = the connection id, purpose
`sign_in`, the flow's auth request), the binding cookie, a 303 to the IdP.

**Callback** (`GET P/sso/{connection}/callback`), in this order, any failure
being the same SSO error page (400, `ErrorPageKind::SsoFailed`; the IdP's
`error=` gives `SsoCancelled`), never a redirect and never the reason, which
goes to the audit trail (`sso_failed` with `reason`): (1) the state row by
`state_hash`; (2) consumed in one conditional `UPDATE`, first; (3) the row's
`provider_id` is a connection id, the route names that same connection, the
row's purpose is `sign_in`, and the connection is still enabled: a callback is
only ever validated against the connection its state names (IdP confusion,
Zitadel GHSA-x4c7-fpcx-w9q6), and a social state at an SSO route (or the other
way round) is refused and spent; (4) the binding cookie and the session; (5)
the pending authorization opens and `Federation::complete` redeems the code at
that connection's IdP and validates the ID token against its issuer (exact),
client id and the nonce (rule 7); (6) **the domain rule**: the ID token has an
`email`, the IdP vouches for it (`email_verified` literally `true`, or the
connection has `trust_emails`, for IdPs such as Entra ID that send none: never
against an explicit `false`, `FederatedIdentity::email_disputed`), the IdP is
the authority for its domain (an issuer anyone can sign up to vouches as its
owner does: Google's only for the Workspace domain `hd` names, Microsoft's
personal accounts for none), and its domain is a verified domain of **this**
connection. Pointing a connection at another IdP (issuer, client id, SAML
entity id, a signing certificate it didn't list) puts its domains back to
pending with new records (`admin::sso::changes_the_idp`). A workspace's IdP
therefore never creates, links or signs in an address of another domain.

**Outcome.** The account is found by the IdP's (`iss`, `sub`) under the
connection's id first (`federated_identities`), so an address changed at the
IdP keeps its link, as long as the linked account's own address is on a
verified domain of the connection: a link whose account has moved off them
stands for nobody, and goes (audited `identity_unlinked`); the sign-in then
continues by the address the IdP asserts; a link to a disabled account is the "account disabled"
page. Else by the address: an active account is **linked** (the domain proof is
what allows linking here, unlike social sign-in; `identity_linked`,
`user.updated`; an account whose address was never verified was never proven
by its owner, so it is reset as it is claimed: the address marked verified,
its password removed, its other sessions and refresh tokens revoked,
`session.revoked` each), or a
new account is **created** (verified, names from the IdP, no password,
`account_created` + `identity_linked`, `user.created`; the issuer's
self-registration switch doesn't apply, and no sign-up rate limit: the
workspace provisions its people through its IdP). Then the session is bound
(`bind_user` with `FactorKind::Sso`, amr `fed`), `sso.signed_in` goes to the
outbox, the "new sign-in" email goes out for an unknown device of an existing
account, and `finish` decides the rest: a second factor the account has or
the issuer requires still applies.

**Enforce** (`enforce_sso` on a connection): an address of its verified
domains signs in through the IdP only (`sso::is_enforced`).

- the SSO page offers no other way, and `method=other` is ignored;
- `P/login/password`, `P/login/code/send`, `P/login/code`, `P/reset`,
  `P/reset/resend` answer the SSO page (403) before looking at the password
  or the code (`sso::signin::enforced_page`), and `P/forgot` and `P/signup`
  answer it instead of sending a code or creating an account;
- `bind_user` refuses every first factor but `Sso` for such an address
  (`AppError::sso_required`, 403 "Sign in through your organization"),
  whatever proved it: a passkey, a social account, a code started before
  enforcement;
- the assessment counts only an SSO sign-in as the first factor
  (`UserState::sso_required`), so existing sessions and refresh tokens stop
  at their next request (a passkey still counts as a second factor);
- social accounts can't be connected, and the SSO sign-in can't be
  disconnected on `P/account/linked` (`err.unlink_sso_enforced`).

Recovery when the IdP breaks is an admin action: `PATCH …/connections/{id}`
with `enforceSso: false` (or `enabled: false`). Accounts SSO created have no
password and use "Forgot password" or an email code afterwards.

**Linked accounts.** `P/account/linked` lists SSO sign-ins under the
connection's display name with a "Single sign-on" badge; one whose
connection enforces SSO for the user's address shows "Required by your
organization" instead of "Disconnect". SSO identities are linked at sign-in
only, never from this page. Deleting a connection deletes the identities
linked through it, in the same transaction.

**SAML** (phase 5b; `weldid-federation::saml`, `weldid-server::sso::saml`).
A SAML connection is created and updated from its IdP's metadata, given as
`metadataXml` or as `metadataUrl` (fetched by the outbound client, rule 11,
when the admin asks and only then; fetching the same URL again is how a new
IdP key is picked up). WeldID keeps the IdP's entity id, its HTTP-Redirect
single sign-on URL and its signing certificates; metadata that requires
signed requests, has no redirect binding or no signing certificate is
refused (`invalid_metadata`). WeldID's side is per connection and derived
from `public_url`: the entity id `{public_url}/sso/{id}/saml/metadata`
(which also serves WeldID's SP metadata, public, for a disabled connection
too) and the ACS `{public_url}/sso/{id}/saml/acs`; the admin registers both
at the IdP (`saml.entityId`, `saml.acsUrl` in the API).

- **Start** (`POST P/sso/start` for a SAML connection): an `AuthnRequest`
  (unsigned; `ID` 256 random bits; no `Subject`, which Entra ID refuses)
  over HTTP-Redirect, `RelayState` = the state; the state row holds the
  request's `ID` sealed; the binding cookie is `SameSite=None`, because the
  response comes back by a cross-site POST.
- **ACS** (`POST P/sso/{connection}/saml/acs`, no session, no CSRF token,
  like Apple's `form_post`): the state row by `RelayState`, consumed first;
  the route and the row name the same enabled SAML connection; the binding
  cookie; then `saml::verify_response` (off the executor) against that
  connection's IdP entity id and certificates, its SP entity id and ACS
  URL, the request's `ID` and the server's clock; then the assertion's `ID`
  is recorded once per connection (`saml_assertion_uses`, until it could no
  longer pass the time rules). The identity is sealed on the row (AAD
  `weldid:sso-saml-identity:{row id}`) and the browser goes to the finish
  step (303). Every failure is the SSO error page, never the request's
  values (Zitadel's `/saml-post` XSS).
- **Finish** (`GET P/sso/{connection}/saml/finish?s=`): the row completed,
  unused and of this session; then the domain rule and the outcome exactly
  as for OpenID Connect. SAML has no `email_verified`, so only `trust_emails`
  vouches for the address. The email is an email attribute (`email`,
  `mail`, Entra ID's and ADFS's `…/claims/emailaddress`, LDAP's OID), else
  a `NameID` in the email format; the link is the `NameID` (never
  transient), under the IdP's entity id.
- **The profile** (rule 7, `saml::verify_response`): on the document as
  received, a namespace-aware reader that refuses DTDs, entities,
  comments, processing instructions and CDATA, an XML declaration in any
  but the grammar's own form and a `<` in an attribute value (quick-xml and
  libxml2's recovery read those differently), then a grammar (one
  `Response`, exactly one `Assertion` anywhere and as its child, with its
  own enveloped signature over exactly its `ID`; no `Advice`,
  `Extensions`, `Object`, encrypted parts or `xml:id`; RSA or ECDSA with
  SHA-2; only enveloped and exclusive-canonicalization transforms;
  `Destination` and `InResponseTo` exact; `Status` success); then libxml2
  reads the document once strictly (no recovery, no network access) and must
  find the same `samlp:Response`, since samael parses with recovery on and
  xmlsec fetches what that parse holds; then xmlsec verifies every signature with the connection's certificates and reduces
  the document to what they cover; then, from that only: the assertion is
  the one the grammar saw, issuer, audience (every restriction), bearer
  confirmation (`Recipient`, `InResponseTo`, `NotOnOrAfter` required),
  conditions (`NotOnOrAfter` required), issued at most 5 minutes ago and not
  in the future, 60 seconds of skew.
- **Build.** samael needs xmlsec1, libxml2 and OpenSSL (the image's build
  stage installs them for the target architecture and copies the runtime
  libraries into the distroless image). Windows builds leave samael out:
  there `verify_response` answers `Unavailable` and no SAML sign-in
  succeeds; Linux and macOS (CI, the image) have it.

**For WeldSuite** (the contract with its SSO settings and membership sync):

- the admin API below;
- the outbox event `sso.signed_in` on **every** successful SSO sign-in
  (after the session is bound, before any second factor WeldID asks for: the
  IdP's word on a proven domain is what membership rests on), `userId` the
  account, `data` = `{ "userId", "email" (the account's address), "tenantRef",
  "connectionId", "created" (the account was created by this sign-in),
  "linked" (the IdP identity was linked by it: true when created) }`. For a
  new account `user.created` comes first. WeldSuite adds the person to the
  workspace `tenantRef` with the workspace's default role when they aren't a
  member (idempotent: the event repeats every sign-in); WeldID knows no roles.

## Registered clients (MCP)

WeldSuite's MCP server publishes protected-resource metadata pointing at the
platform issuer; MCP clients then need a `client_id` here. The MCP
authorization spec prefers client ID metadata documents and keeps RFC 7591
registration as a fallback; WeldID offers both, each off until
`[registration.platform]` turns it on. The staff issuer never takes either:
`Config::registration_of(Staff)` is always `None`, the table refuses
`[registration.staff]`, and `registered_clients` refuses any issuer but
`platform`.

`registration::resolve_client` is the one lookup of a client by id (authorize,
code issuance, consent, the token and revocation endpoints, `id_token_hint`,
logout): a config client; else, on an issuer that takes them, a `dcr_…` id from
`registered_clients`, or an `https://` id as a metadata document. Whatever its
source, such a client is public (PKCE S256, no secret, no per-client rate
limit; `token_endpoint_auth_method` `none`, except that a metadata document may
add `private_key_jwt`, below), has `authorization_code` and, if it asked,
`refresh_token`, the scopes it
asked for within `scopes` (read again at every use, so a smaller allow-list
applies at once), `audience` as its `aud`, no post-logout redirects, and is
never `first_party`. Redirect URIs follow rule 9 like config clients (exact,
the loopback port aside), with no custom schemes and never WeldID's own origin
(`weldid_core::config::check_dynamic_redirect_uri`). One parser checks
registration requests and metadata documents alike
(`weldid_core::client_metadata`): a JSON object of at most 8 KiB; public
clients (a registration: `token_endpoint_auth_method` `none` or absent, no
`jwks`, no `jwks_uri`; a metadata document: that, or `private_key_jwt` with a
`jwks_uri` on its own origin, see "Client ID metadata documents") and the code
flow only (`grant_types` must hold `authorization_code`;
`implicit`, `password` and `client_credentials` are refused; an extension
grant type, an absolute URI such as the
`urn:ietf:params:oauth:grant-type:jwt-bearer` in Claude's metadata document, is
not granted and otherwise ignored, so a registration's answer lists only
`authorization_code` and `refresh_token`); 1 to 10 redirect URIs; a `client_name` of 1 to
100 visible characters (no control, zero-width or bidirectional characters);
`client_uri`, `logo_uri`, `policy_uri`, `tos_uri` https URLs that are stored
and echoed, never fetched or shown; `scope` within the allow-list; what WeldID
would have to fetch, encrypt or trust (`jwks`, `jwks_uri` but a metadata
document's for `private_key_jwt`, `request_uris`,
`sector_identifier_uri`, logout URIs, encryption, DPoP, mutual TLS, software
statements) refused; anything else unknown ignored (RFC 7591 section 2).

- **RFC 7591** (`POST P/register`, JSON): rate-limited per IP; `201` with the
  registered metadata and a random `dcr_…` id, no secret. RFC 7592 (read,
  update, delete a registration) is not offered: there is no registration
  access token. A client that needs other metadata registers again; one
  nobody used for `unused_days` is deleted by the purge job with the grants
  people gave it. Its last use (a code, a refresh) is written at most hourly.
- **Client ID metadata documents**: an `https://` id in canonical form
  (default port, a path, no query, fragment, credentials or dot segments) is
  fetched through the outbound client (rule 11: public addresses only after
  DNS, no redirects, 10 s), at most 8 KiB, `200` with a JSON content type; its
  `client_id` must equal the URL and it holds no `client_secret`. The result
  (or a refusal, for a minute) is cached per replica for the document's
  `max-age` within 1 and 10 minutes (5 without one), at most 1000 entries; a
  fetch for an authorization request counts against the browser's IP
  (`metadata_fetch_ip`). A document that can't be used makes the client
  unknown: the error page, never a redirect.
  **`private_key_jwt` documents** (ChatGPT's: `https://chatgpt.com/oauth/client.json`):
  a document may declare `token_endpoint_auth_method` `private_key_jwt` with a
  `jwks_uri` that is an `https://` URL in the same canonical form as a client
  id, on the document's own origin (scheme, host, port:
  `client_metadata::is_same_origin_jwks_uri`), so whoever serves the document
  serves its keys and naming a client id makes WeldID fetch from no other
  origin. `token_endpoint_auth_signing_alg`, if present, is ES256, RS256 or
  `EdDSA`, and the client's assertions must then use it;
  `token_endpoint_auth_methods_supported`, if present, is an array of strings,
  of which only `none` counts. Inline `jwks`, a `jwks_uri` on another origin or
  over http, `private_key_jwt` without a `jwks_uri`, a `jwks_uri` without
  `private_key_jwt`, and any other method make the client unknown, and a
  registration (`P/register`, which has no origin to tie keys to) refuses all
  of them as before. Such a client stays public in everything else (PKCE S256
  on every code, consent, never first-party, "self-described"); at the token
  and revocation endpoints it authenticates with an assertion verified against
  its key set (see "Client authentication"), or, only when its document lists
  `none` in `token_endpoint_auth_methods_supported` (ChatGPT's does), comes
  without one as a PKCE-only public client. The key set (`registration::jwks`)
  is fetched by the same outbound client, at most 64 KiB, `200` with a JSON
  content type, an object with `keys`; only signing keys WeldID can verify
  with are kept (`use` absent or `sig`, `key_ops` with `verify` if present,
  P-256, RSA of 2048 to 8192 bits or Ed25519, a matching `alg` if named, no
  private members), and a set with none is refused. It is cached per replica
  by `jwks_uri` like a document (`max-age` within 1 and 10 minutes, 5 without,
  a refusal for a minute, at most 1000 sets); an assertion whose `kid` the
  cached set doesn't have fetches it again, at most once a minute per
  `jwks_uri`, before it is refused. Every fetch counts against the caller's IP
  (`metadata_fetch_ip`).
- **Resource indicators** (RFC 8707): MCP clients send `resource` on the
  authorization and token requests. On the platform issuer a resource in
  `resources` (exact, or under an entry ending in `/`, compared in canonical
  form) is accepted for a client whose audience covers `audience`, and the
  access token's `aud` becomes `audience`; anything else is `invalid_target`,
  and the staff issuer takes none. The token endpoint checks it before a code
  is used or a refresh token rotated. The accepted resource is stored with
  the auth request; with `tenant_selection_url` set it brings the tenant
  selection step (see "Tenant selection").
- Registered and metadata-document clients get no CORS on the token,
  revocation and userinfo endpoints (MCP clients redeem codes from a server or
  a native process), and the sign-in pages never name them ("continue to
  {name}" is for config clients): only the consent page shows their name, as
  theirs.

## Consent

A client that isn't `first_party` (registered, a metadata document, or a
config client with `first_party = false`) gets an authorization code only for
scopes the person allowed it. `oidc::complete::issue_authorization_code` (the
one place a code is made) asks `signin::consent::needs_consent`: no grant, a
grant that doesn't cover the auth request's scopes, a grant given for another
redirect host than the request's, or `prompt=consent` → a 303 to
`P/consent?ar=` (with `prompt=none`: `consent_required` at the redirect URI).
The host is part of what was allowed: a registered or metadata-document client
lists redirect URIs on any hosts, so consent shown for one host never sends a
code to another without asking. Such a client's errors at `P/oauth/authorize`
(validation, `login_required`, `consent_required`, …) go to its redirect URI
only once the signed-in person has a grant for it on that host; before, the
error page (RFC 9700 section 4.11.2: an open redirect otherwise). A custom
scheme (a mobile app's `weldhr://sso-callback`) gets a code only after the
person did something in that very request: a factor proven since the auth
request was made, or the consent page, first-party clients included (RFC 8252
section 8.6: any app on the device can claim the scheme). The page names the
scheme as the redirect's place and says it's an app on this device.

`GET P/consent` shows, for a session that passes the assessment for that auth
request (else `finish` decides): the client's name with its initials (no logo is
fetched), the redirect URI's host prominently, "an app on this computer" for a
loopback redirect, that the app named itself and isn't made by the install's
owner (registered and metadata-document clients), "use {product} as you" when
its tokens have an audience, and each scope in plain words (new ones marked).
The form posts `ar`, the session's CSRF token, `decision` (`allow` or `deny`)
and a consent token: HMAC-SHA-256 under a key derived from the master key
(`weldid:consent:v1`) over the issuer, the session id, its CSRF token, the auth
request id, client id, redirect URI and scopes. The POST recomputes it for the
auth request it names, so a page shown for one request can't approve another,
nor one of another session; then it re-runs the assessment and re-reads the
client. Allow: the grant is recorded (scopes added to earlier ones, never
removed, with the redirect host shown; `consent_given` audited) and the code issued (without asking again,
even for `prompt=consent`). Deny: the auth request is completed and the browser
goes to the redirect URI with `access_denied`, `state` and `iss`
(`consent_denied`).

The token endpoint checks the grant again for such a client when it redeems a
code and on every refresh (a missing or narrower grant revokes the family), and
records its last use (at most once a minute). **Connected apps**
(`P/account/apps`) lists the user's grants (name, redirect host, scopes, first
allowed, last used, "third-party" for self-described clients);
`P/account/apps/revoke` deletes one of the user's own grants and revokes that
client's refresh tokens of the user in one transaction (`app_disconnected`).
It only takes access away, so it needs no recent factor. Neither consent nor
revocation goes to the outbox: grants aren't part of the user WeldSuite mirrors.

## Tenant selection

WeldID knows people, not workspaces, yet WeldSuite's MCP server needs to know
which workspace an MCP client's token is for. So the relying party asks: an
authorization request for a resource (RFC 8707, see "Registered clients")
goes, after its consent check, through a page of the relying party that asks
which tenant (WeldSuite: workspace) the grant is for, and WeldID puts the
answer in the grant's access tokens. Platform issuer only, and only with
`registration.platform.tenant_selection_url` set (an https URL; read whether
or not registration is on, for config clients too). WeldID never interprets
the tenant: `tenantRef` is opaque, 1 to 64 of `[A-Za-z0-9_-]` (WeldSuite's
`workspaces.id`), as on SSO connections, and WeldID never learns its name.

1. **The step.** `oidc::complete::issue_authorization_code`, after the
   consent check passed, for a request with a resource and no tenant chosen
   for the session's user: no code. A challenge (`wtc_` + 256 random bits,
   base64url; only its SHA-256 stored on the auth request, unique) is made
   for the session's user, valid 10 minutes and never past the auth request,
   replacing any earlier challenge and decision; the browser gets a 303 to
   `tenant_selection_url` with `challenge=` added to its query. With
   `prompt=none`: no challenge, `interaction_required` ("The user must
   choose a workspace, which can't be done without interaction.") with
   `state` and `iss` at the redirect URI. The sign-in pages of such a
   request add the page's origin to `form-action` (a form posted there may
   end in this redirect).
2. **The relying party** (`/admin/v1/tenant-selections/{challenge}`, scope
   `weldid:tenants`, see "Admin API") reads the request with the challenge
   (who, which client, which resource), checks on its side that the person
   signed in to it is that user, asks, and records `allow` with a
   `tenantRef` or `deny`. One statement clears the challenge (single use)
   and records the decision, the audit event in the same transaction
   (`tenant_selected` with `{auth_request, tenant_ref}`, or
   `tenant_selection_denied` with `{auth_request}`; user, session and the
   request's client). The answer is the continuation
   `{public_url}/tenant?ar=`, where the relying party sends the browser.
   A challenge that is unknown, expired or decided, whose auth request is
   completed or expired, or whose sign-in ended (the session revoked or now
   another user's) is a 404 either way.
3. **The continuation** (`GET P/tenant?ar=`, `signin::tenant`), for the
   session that owns the auth request (else the expired page, never a
   redirect to the client): `deny` completes the request and sends
   `access_denied` ("The user didn't choose a workspace.") with `state` and
   `iss` to the redirect URI; otherwise `finish` decides as after any step
   (the assessment again), and `issue_authorization_code` issues the code
   with the tenant chosen for the session's user, or, without one, makes a
   new challenge and sends the browser to the page again. A tenant chosen
   for the request stands for the consent it passed (the step only follows
   a passed consent check), so `prompt=consent` isn't asked twice; a grant
   that no longer covers the scopes still is. The code takes the tenant the
   request holds as it is completed.
4. **The tokens.** The code carries `tenant_ref`; its access token gets the
   claim `tenant`, and so does every access token refreshed from the family
   it starts (`refresh_tokens.tenant_ref`, copied at every rotation). Not in
   the ID token, not at userinfo. A tenant chosen is not a membership: the
   relying party checks the user's membership of `tenant` on every use.
   `code_issued` records the tenant.

## New addresses

Somebody without an email address can sign up where `[new_addresses]` is
set (platform issuer only): they choose an address on the install's own mail
domain, which becomes their login. The mail service behind the domain hands
addresses out and keeps them; WeldID keeps every credential and decision.

1. **Choosing.** `P/signup` links to `P/signup/new-address`: the name and the
   address, looked up through the address API; once it is free, the password
   on a second page, whose form carries the first one's fields. Everything is
   checked again there.
2. **The account.** WeldID claims the address, inserts the user (address
   verified: nobody had it before), and has the API write down whose it is
   (`attach`) inside the same transaction, so no account exists without its
   recovery code. If anything fails, the claim is released. The session is
   bound (`pwd`), the recovery code shown once, and `P/mfa/continue` goes on.
3. **Recovering.** The mailbox opens with the same password, so a code sent
   there helps nobody who forgot it. `P/forgot` answers an address on the
   domain with `P/recover`: the address, the recovery code and a new
   password. The API says whose code it is; WeldID resets that account only
   if it is active and signs in with that address still, exactly as `P/reset`
   does. The API then gives a new code for the used one, shown once. If that
   fails, the old code still works, and none is shown.

The API (`weldid-server::address_api`): `POST {url}/{call}`, JSON,
`{ "data": … }` with `200`; anything else is a failed call and shows "try
again in a moment". Each call carries `Authorization: Bearer` a JWT (ES256,
the platform issuer's key) with `iss`, `sub` `weldid`, `aud`
`weldid-new-addresses`, `iat`, `exp` (60 seconds) and `jti`; the service
verifies it with the issuer's JWKS.

| Call | Body | `data` |
|---|---|---|
| `offer` | | `available`: whether addresses are handed out now |
| `check` | `name` | `email`, or `reason`: `invalid`, `reserved` or `taken` |
| `claim` | `name` | as `check`; holds the address for a while |
| `release` | `email` | lets go of a claimed address without an account |
| `attach` | `email`, `userId` | `recoveryCode` |
| `recover` | `email`, `code` | `userId`, or null |
| `replace-code` | `userId`, `code` | `recoveryCode`, or null when it was replaced already |

## HTTP surface

Public listener. Requests whose `Host` isn't `public_url`'s host are answered
`421 Misdirected Request` (one `Host` header, equal to `public_url`'s
authority case-insensitively and otherwise exactly). Absolute URLs always come
from `public_url`, never from `Host` or `X-Forwarded-*`. `X-Forwarded-For` is
read `trusted_proxy_hops` deep for the client IP (rate limits, audit) only.
Bodies are limited to 64 KiB, requests to 30 seconds.

Language of a page: `?lang=` (the links in the account pages' menu;
the sign-in pages have none; remembered in the
`weldid_locale` cookie for a year) > `?ui_locales=` > the `weldid_locale`
cookie > `Accept-Language` > English. A sign-in page of an auth request uses
the request's stored `ui_locales` unless the person chose a language.

`GET /.well-known/security.txt` (RFC 9116), once for the origin (both
issuers): `Contact` and `Policy` from `[security_txt]`, `Canonical` from
`public_url`, `Expires` 180 days ahead (the running server writes it from
its configuration, so it never goes stale), `Preferred-Languages: en, nl`.
Plain text, cached for a day.

`GET /avatars/v1/{colour}-{letter}.svg`, once for the origin (both issuers):
a letter avatar (see "Letter avatars").

### Letter avatars

A user without a picture of their own gets a letter avatar as their
`picture`, as Google does: a coloured square with one white letter in the
middle (`weldid_core::avatar`).

- **Never stored.** `picture_url` stays empty. Wherever a user is shown
  (ID token, userinfo, the admin API and the outbox) `picture` is
  `picture_url` when set, else `{public_url}/avatars/v1/{colour}-{letter}.svg`.
  A picture set through the admin API or brought by a social or SSO sign-in
  replaces it; clearing that brings the letter back.
- **Colour**: one of 12 (`PALETTE`, each with a contrast ratio of at least
  4.5:1 against the white letter), picked by the SHA-256 of the user id, so
  the same for one person every time.
- **Letter**: the first letter or digit (after NFC) of the given name, else
  of the name, else of the email address, in uppercase when that is one
  character. Read when the user is shown, so a rename gives a new URL, on the
  same colour.
- **The route** reads no account: the file name says everything it draws
  (the colour's index in decimal, the letter's code point in lowercase hex),
  so it answers the same for anyone and tells nothing about who has an
  account. Only the one file name each picture has is served (no leading
  zeros, a letter the rule above can give); anything else is a `404`. The
  SVG has no script, style element or external reference, and the letter is
  a character reference. `Cache-Control: public, max-age=31536000,
  immutable` (a new drawing gets a new version in the path) and
  `Cross-Origin-Resource-Policy: cross-origin`, since clients show it on
  their own origin; no cookie. The fonts are the viewer's system fonts, so
  every script draws.

### OIDC (per issuer, prefix `P`)

| Method | Path | Notes |
|---|---|---|
| GET | `P/.well-known/openid-configuration` | Discovery |
| GET | `P/.well-known/oauth-authorization-server` | RFC 8414, same document; the staff issuer's is also at `/.well-known/oauth-authorization-server/staff` (RFC 8414 section 3) |
| GET | `P/oauth/jwks` | Keys whose `created_at <= now < expires_at` |
| GET, POST | `P/oauth/authorize` | Rate-limited per IP (300 per 5 minutes). Client known for this issuer (`registration::resolve_client`: config, registered or metadata-document clients) with the code flow, and `redirect_uri` exact (loopback port aside) → else the error page, never a redirect. Then errors go back as a 303 with `error`, `error_description`, `state`, `iss`: `response_type=code` and `response_mode=query` only; `request`, `request_uri`, `registration` → `request_not_supported`, `request_uri_not_supported`, `registration_not_supported`; a parameter sent twice → `invalid_request`; PKCE S256 required of every public client and of confidential clients unless `require_pkce = false` (only the conformance suite's clients set that); scopes = asked ∩ the client's (unknown ones dropped, none left → `invalid_scope`; without `openid` plain OAuth, no ID token); `prompt` `none`, `login`, `select_account` (the chooser, see "Several accounts in one browser"; not with `none`), `create`, `consent`; `max_age`, `login_hint`, `ui_locales`, `acr_values` (`mfa`), `id_token_hint` (must be ours; its `sub` must be the session's user, after switching to that account when the browser has it). `resource` (RFC 8707) checked as in "Registered clients" (`invalid_target`) and stored with the request. A client that isn't `first_party` gets its code after consent (see "Consent"; `consent_required` with `prompt=none`); a request with a resource, where `tenant_selection_url` is set, after the tenant selection step (see "Tenant selection"; `interaction_required` with `prompt=none`). Stores an `auth_requests` row bound to the session (`prompt=none` never creates a session), then judges it with `requirement_for`: satisfied → code; `prompt=none` and not satisfied → `login_required` (`interaction_required` when only verification or a second factor is missing); else → the next step (`P/login?ar=`, `P/verify?ar=`, `P/mfa?ar=`; `prompt=create` → `P/signup?ar=`) |
| POST | `P/oauth/token` | `resource` first (RFC 8707: `invalid_target`, nothing used; an allowed one makes `aud` the MCP audience). `authorization_code` (consumed atomically; bound to client, redirect URI, PKCE verifier; 60 s; reuse revokes every refresh token the code started, marks the code (userinfo then refuses the access tokens its client got in that session up to the reuse) and is audited `code_reused`; user, session and assessment re-checked; a client that isn't first-party needs its grant still; a verifier for a code issued without a challenge is refused), `refresh_token` (bound to its client; scope may narrow, never widen, and the new refresh token keeps the full grant; rotation; reuse of a rotated token revokes the family, except within `tokens.refresh_reuse_grace_seconds` of its first rotation, when the same client gets another rotation, audited `refresh.reuse_within_grace`, and except within `tokens.refresh_lost_reply_minutes` of it while no token issued for it was ever used, when the same client gets a new token and the unused ones are superseded (using one of those is reuse), audited `refresh.lost_reply_retry`; user active, session active (for a native app with its own refresh lifetimes, not revoked: see "Sessions and the assessment"), the assessment re-run and (not first-party) the grant still covering the token's scope, else the family is revoked; a refresh counts as activity of the session; the new ID token keeps `auth_time`, `amr`, `acr`, no `nonce`), `client_credentials` (confidential clients; scopes asked ∩ the client's, all of them when none asked; no refresh or ID token). Anything else → `unsupported_grant_type`. `Cache-Control: no-store`, `Pragma: no-cache` |
| GET, POST | `P/oauth/userinfo` | Bearer access token (header, or `access_token` in a POST form); this issuer's, a user's (not `client_credentials`), scope `openid`, user still active. Not a token its client got in that session before one of the client's codes there was used twice (RFC 6749 4.1.2). Claims per scope from the user as stored now |
| POST | `P/oauth/revoke` | RFC 7009, client authentication as at the token endpoint. A refresh token of the client → it and its family revoked. Unknown, foreign or access tokens → `200` as well (no oracle); access tokens can't be revoked and expire within `access_token_minutes` |
| GET, POST | `P/oauth/logout` | RP-initiated logout 1.0. `id_token_hint` verified with our keys even when expired (signature, `iss`, issued to a client of this issuer); client from the hint or `client_id` (they must agree); `post_logout_redirect_uri` exact match for that client, else the error page; `state` passed through. Hint's `sid` = one of this browser's sessions (that one ends, the others stay), or no session → signed out at once (session and its refresh tokens revoked, cookie cleared, `sign_out` audited, `session.revoked` in the outbox) and a 303 to `post_logout_redirect_uri` (or `P/login`). Otherwise the sign-out confirmation (`LogoutConfirm` posting back here with `confirm`, the CSRF token and the request, validated again). `logout_hint` (a `sid` or `sub` of this browser) names the account to confirm, for a client that sends no ID token; `all_accounts=1` (ours, first-party clients only) ends every account of the browser |
| POST | `P/register` | RFC 7591 (see "Registered clients"): the platform issuer where `registration.platform.dynamic` is on, else a JSON `404`; 20 per IP per hour; JSON of at most 8 KiB; `201` with a `dcr_…` id, no secret; errors `invalid_redirect_uri`, `invalid_client_metadata`, `invalid_software_statement`; `Cache-Control: no-store`. No CORS |

Access token: JWT, `typ: at+jwt`, ES256, claims `iss sub aud exp iat jti
client_id sid auth_time amr acr scope`, and `tenant` only for a grant that
went through the tenant selection step (the opaque tenant the relying party
recorded, on every access token of the grant, refreshed ones included; never
in the ID token or at userinfo; see "Tenant selection"). `aud` is the
client's `audience`, or the issuer URL when it has none (a string when there is
one value, an array otherwise); `sub` is the client id for
`client_credentials`. ID token (`typ: JWT`, RS256 unless the client chose
ES256, as long-lived as an access token): `iss sub aud exp iat auth_time nonce
sid amr acr azp at_hash` plus `email email_verified` (scope `email`) and `name
given_name family_name picture locale` (scope `profile`; `picture` falls back
to the letter avatar, see "Letter avatars"). Staff issuer only,
scope `roles` (Grafana, the admin console): a `roles` claim (array) in the
ID token, the access token and userinfo, read from the user's
`metadata.roles` at issuance; values that aren't `^[a-z0-9][a-z0-9_.:-]{0,63}$`
are dropped (an empty array when none are left). Refresh token:
opaque `wrt_…`; authorization code: opaque, 60 seconds. The authorization
response is a `303` to the exact registered `redirect_uri` with `code`,
`state` and `iss` (RFC 9207) appended to its query.

Discovery and JWKS are public: `Access-Control-Allow-Origin: *` and
`Cache-Control: public, max-age=300`. Discovery lists `client_secret_basic`,
`client_secret_post`, `private_key_jwt` and `none` as client authentication
(a config client uses the one its config names; a metadata-document client
`none`, or `private_key_jwt` and, if its document lists it, `none`), assertion algorithms ES256,
RS256 and EdDSA, `prompt` values
`none login create consent`, the `roles` scope and claim on the staff issuer,
`registration_endpoint` and `client_id_metadata_document_supported` where
`[registration.platform]` turns them on (never on staff),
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

Client authentication (token and revocation endpoints), after the caller's
per-IP rate limit: `client_secret_basic` (RFC 6749 2.3.1 form-decoding; an unknown
client costs the same Argon2id verify), `client_secret_post` (`client_id` and
`client_secret` in the form body, OIDC Core 9; the same verify),
`private_key_jwt` (RFC 7523: `iss` = `sub` = client id; `aud` the token
endpoint, the endpoint called or the issuer URL; `exp` at most 5 minutes
ahead; `iat`/`nbf` not in the future; a `jti` never seen, recorded in
`client_assertions`; a key of the client's JWKS with ES256, RS256 or EdDSA,
never `none` or HMAC), or none for a public client. A client authenticates
only with the method its config names (a `client_secret_basic` client's
secret in a form body is refused, and the other way round), and a request
that uses two methods is `invalid_request` (RFC 6749 2.3). A metadata-document
client that declared `private_key_jwt` (see "Registered clients") is found by
the assertion's `iss` through `registration::resolve_client` (its document
fetched or cached, counted against the caller's IP), and its assertion is
checked by the same code and rules as a config client's, with the keys of its
document's `jwks_uri` (cached; an unknown `kid` fetches them again, at most
once a minute per `jwks_uri`) and, when the document names one, only its
`token_endpoint_auth_signing_alg`. Without an assertion such a client is
accepted as a public client (PKCE only) when its document lists `none` in
`token_endpoint_auth_methods_supported`, else `invalid_client`; an assertion
that fails is `invalid_client`, never a fall-back to `none`. PKCE S256 is
required of its codes either way.
Redirect URIs match exactly; a public client's loopback redirect
(`http://127.0.0.1`, `http://[::1]`, `http://localhost`) may differ in the port
only (RFC 8252 7.3).

### Sign-in UI (per issuer, prefix `P`)

| Method | Path | Fields | Page / effect |
|---|---|---|---|
| GET | `P/login` | `?ar=` | Email step (the auth request's `login_hint` prefilled). Never finishes a sign-in |
| POST | `P/login` | `email`, `ar`, `method` | Starts a `sign_in` flow (the address is not looked up) → methods page. Platform issuer: an address on a domain verified for an enabled SSO connection → the SSO page instead (by domain only); `method=other` → the methods, unless the connection enforces SSO. With SSO enforced, the password, code, reset and sign-up steps answer the SSO page before checking anything (see "Enterprise SSO") |
| POST | `P/login/password` | `flow`, `password` | Rate-limited per account and IP; Argon2id verify (a dummy one without an active account with a password); "email or password is incorrect"; success binds the session (`pwd`), rehashes if needed, emails "new sign-in" for an IP + user agent not in the last 20 sign-ins, then `finish` |
| POST | `P/login/code/send` | `flow` | 5 per address per hour; a code to an active account, a decoy code otherwise; the same code page either way |
| POST | `P/login/code` | `flow`, `code` | Rate-limited like passwords; success verifies the address, binds the session (`email`), `finish` |
| GET, POST | `P/signup` | `given_name`, `family_name`, `email`, `password`, `ar` | Only with `self_registration` (page and handler). New address: unverified user + `sign_up` flow + code. Existing address: "someone tried to sign up" email to it and a flow with a decoy code. The same verify page either way; 10 per IP per hour |
| GET, POST | `P/signup/new-address` | `given_name`, `family_name`, `address`, `ar` | Only with `[new_addresses]` and `self_registration` (else 404 / sign-up closed). Free → the password page; else the reason at the field. Changes nothing; 60 look-ups per IP per 10 minutes |
| POST | `P/signup/new-address/password` | the same, `password` | Creates the account (see "New addresses"), 5 per IP per day; binds the session (`pwd`) and shows the recovery code; then `P/mfa/continue` |
| GET, POST | `P/recover` | `email`, `code`, `password`, `ar` | Only with `[new_addresses]`. The password first, then the code, rate-limited like passwords. Success as `P/reset`, the session bound with `pwd`, and a new recovery code |
| GET | `P/verify` | `?ar=` | For a signed-in unverified account (where `finish` sends it): a `verify_email` flow, code to its address (a reload reuses it) |
| POST | `P/verify`, `P/verify/resend` | `flow`, `code` | The code marks the address verified, then binds the session (`email`; a signed-in session adds the factor) and `finish` |
| GET, POST | `P/forgot` | `email`, `ar` | `reset_password` flow; code to an active account, a decoy otherwise; the reset page either way. An address on the `[new_addresses]` domain → the recovery page (by domain only) |
| GET | `P/reset` | `?flow=` | The reset page of a flow of this session |
| POST | `P/reset`, `P/reset/resend` | `flow`, `code`, `password` | The password is checked first (a refused one costs no attempt), then the code. Success: new password, every session and refresh token of the user revoked, `password_reset` audit, "password changed" email, a fresh session bound (`email`), `finish` |
| POST | `P/passkey/login/options`, `P/passkey/login` | JSON; `credential`, `ar` | Sign in with a passkey (discoverable; the button and the email field's autofill). Options rate-limited per IP like authorization requests; the answer per IP, then per account once the credential names one. Success binds the session (`Passkey`: possession and user verification, so MFA), "new sign-in" email, `finish`. A failure shows the email step with a message |
| GET | `P/mfa` | `?ar=`, `?method=totp\|passkey\|recovery` | For `NeedSecondFactor` (also a step-up whose second factor is older than the auth request's `max_age` or `prompt=login` allow: asked again although the session has one): the challenge with the chosen (else the first) of the account's methods and links to the others. `NeedEnrollment` → `P/mfa/enroll`; anything else → `finish` decides. Without a signed-in session → `P/login` |
| POST | `P/mfa`, `P/mfa/recovery` | `code`, `ar` | An authenticator code (a time step once) or a recovery code (once). Rate-limited per account and IP before the check; success adds the factor to the session (`mfa_verified` audit; `recovery_code_used` with the codes left) and `finish` |
| POST | `P/mfa/passkey/options`, `P/mfa/passkey` | `?ar=`, JSON; `credential`, `ar` | A passkey of the signed-in user as the second step (`allowCredentials` = the user's passkeys), judged with the auth request's requirement (the page puts `?ar=` on the options URL); rate-limited like codes |
| GET | `P/mfa/enroll` | `?ar=` | For `NeedEnrollment` (the issuer or `acr_values` with `mfa` and without `1` needs a second factor and the account has none) with a first factor proven in the last 10 minutes (`may_enroll`; else `P/login`): choose an authenticator app or a passkey |
| POST | `P/mfa/enroll/totp`, `P/mfa/enroll/totp/confirm` | `ar`; `setup`, `code` | Starts a setup (a POST; a GET never does) and shows the QR code and key; the first code confirms it (rate-limited), proves it in the session and shows the recovery codes once |
| POST | `P/mfa/enroll/passkey/options`, `P/mfa/enroll/passkey` | `?ar=`, JSON; `credential`, `name`, `ar` | Registers a passkey, proves it in the session, shows the recovery codes once. The options are judged with the auth request's requirement (`acr_values` may be why the enrolment is needed) and only checked: an options request never moves the sign-in on |
| POST | `P/mfa/continue` | `ar` | After the recovery codes: `finish` |
| GET | `P/accounts` | `?ar=`, `?user=` | The accounts of this browser: choose one for the auth request or add another; without `ar`, open one's account page or sign out of it. `?user=usr_…` switches to that account, when the browser has it, and opens `P/account`. None → `P/login` |
| POST | `P/accounts` | `account`, `action`, `ar` | `account` is a session id, accepted only when the browser sent that session's token; else the list again. Switches to it, then `finish` (without `ar` → `P/account`); `action=sign_out` revokes it instead and shows the list |
| GET | `P/logout` | | Sign-out confirmation (GET signs nobody out) |
| POST | `P/logout` | | Revokes the session and its refresh tokens, clears the cookie, `session.revoked`, → `P/login`, or `P/accounts` while the browser has other accounts |
| GET | `P/consent` | `?ar=` | The consent page of a client that isn't first-party (see "Consent"), for a session the assessment accepts for that request; else `finish` decides |
| POST | `P/consent` | `ar`, `consent`, `decision` | The consent token must be the one of this auth request in this session. `allow`: grant recorded, code issued. `deny`: request completed, `access_denied` at the redirect URI |
| GET | `P/tenant` | `?ar=` | Back from the tenant selection page (see "Tenant selection"), for the session that owns the auth request (else the expired page). `deny` recorded: request completed, `access_denied` at the redirect URI. Otherwise `finish`: the code with the tenant chosen for the session's user (consent not asked again, even with `prompt=consent`), or a new challenge and the selection page again |
| POST | `P/federation/{provider}/start` | `ar`, or `purpose=link` | An enabled provider of this issuer (else 404); rate-limited like authorization requests. Stores the state row, sets the binding cookie, 303 to the provider (see "Federation") |
| GET | `P/federation/{provider}/callback` | `state`, `code` or `error` | Google, Microsoft: the callback checks (state row, consumed first, provider, binding cookie and session), then the outcome |
| POST | `P/federation/{provider}/callback` | `state`, `code`, `user` | Apple's `form_post`: **no CSRF token** (cross-site); state row and binding cookie instead. Stores the identity, 303 to the finish step |
| GET | `P/federation/{provider}/finish` | `?s=` | Apple's second step, same-site with the session: uses the stored identity once, for the session that started the sign-in |
| POST | `P/federation/verify`, `P/federation/verify/resend` | `flow`, `code` | The code to an address the provider didn't vouch for: creates the account and links, or signs in to the existing account and links once that sign-in is complete |
| POST | `/sso/start` | `flow` | Platform only. The `sign_in` flow of an address whose domain routes to an SSO connection (looked up again); rate-limited like authorization requests. Stores the state row, sets the binding cookie, 303 to the IdP (see "Enterprise SSO") |
| GET | `/sso/{connection}/callback` | `state`, `code` or `error` | Platform only. The callback checks (state row, consumed first, the connection the state names and the route names, enabled; binding cookie and session; the ID token; the domain rule), then the account (linked, linked now, or created), `sso.signed_in`, `finish`. Every refusal: the SSO error page (400) |
| POST | `/sso/{connection}/saml/acs` | `SAMLResponse`, `RelayState` | Platform only. The SAML IdP's cross-site POST: no session, no CSRF token; the state row by `RelayState` (consumed first), the connection it names (the route names the same, enabled, SAML), the binding cookie, the strict profile, the replay cache; 303 to the finish step, else the SSO error page (400) |
| GET | `/sso/{connection}/saml/finish` | `s` (the row id) | Platform only. The same-site step after the ACS: the row completed and unused, of this session; the domain rule; the sign-in |
| GET | `/sso/{connection}/saml/metadata` | — | Platform only, public. WeldID's SP metadata for a SAML connection (`application/samlmetadata+xml`): entity id, ACS (HTTP-POST), `WantAssertionsSigned`; 404 for anything else |
| GET | `P/account` | | Profile (signed in, assessed on every request) |
| POST | `P/account/profile` | `given_name`, `family_name` | `user.updated`, `profile_updated` |
| POST | `P/account/email` | `new_email` | Recent factor. `change_email` flow, code to the **new** address |
| POST | `P/account/email/verify`, `P/account/email/resend` | `flow`, `code` | The code changes the address (verified); taken meanwhile → generic error; "email changed" to the old address; `user.email_changed` |
| GET, POST | `P/account/password` | `current_password`, `new_password` | The current password, or a recent factor; policy; every other session revoked; "password changed" email |
| GET | `P/account/sessions` | | The user's signed-in sessions with a device label: the active ones, and expired ones a native app's refresh token still needs |
| POST | `P/account/sessions/revoke`, `P/account/sessions/revoke-others` | `session_id` | Recent factor; only the user's own sessions; `session.revoked` |
| GET | `P/account/security` | | The user's audit events of the last 90 days, user-facing kinds only |
| GET | `P/account/linked` | `?done=` | Linked accounts: the user's outside identities (SSO sign-ins under the connection's name), and the enabled providers to connect (`P/federation/{provider}/start`, `purpose=link`; none where SSO is enforced) |
| POST | `P/account/linked/unlink` | `identity` | Recent factor; only the user's own; refused when it is the last way to sign in, or an SSO sign-in the user's connection enforces; `identity_unlinked`, `user.updated` |
| GET | `P/account/apps` | `?done=` | Connected apps: the user's grants (name, redirect host, scopes, allowed, last used) |
| POST | `P/account/apps/revoke` | `grant` | Only the user's own; deletes the grant and revokes that client's refresh tokens of the user; `app_disconnected` |
| GET | `P/account/two-step` | | The authenticator app, the passkeys (name, added, last used, synced) and the recovery codes left |
| POST | `P/account/two-step/totp`, `…/totp/confirm`, `…/totp/remove` | `setup`, `code` | Recent factor (and the account's existing second factor, through the assessment). Set up an app (as during sign-in; the recovery codes when it is the first factor) or remove it |
| POST | `P/account/two-step/passkey/options`, `…/passkey` | JSON; `credential`, `name` | Recent factor (options: `403 {"error":"reauth_required"}` otherwise). Add a passkey |
| POST | `P/account/two-step/passkey/rename`, `…/passkey/remove` | `passkey`, `name` | Recent factor; only the user's own passkeys (every query names the user) |
| POST | `P/account/two-step/recovery-codes` | | Recent factor; a new set, shown once; the old codes stop working |
| GET | `P/assets/*` | | Hashed static files (CSS, JS), long cache |

Every form also posts `csrf`; the passkey options requests (JSON) send it in
`X-CSRF-Token`. "Recent factor": a factor proven in the last 10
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
an https redirect URI or of a loopback one, or `scheme:` for a custom scheme;
the sign-in, sign-up and linked-accounts pages add the authorization
endpoints' origins of the issuer's social providers, the SSO page those of
its connection (its authorization endpoint and issuer), and the pages of an
auth request with the tenant selection step the selection page's origin.
Every POST checks the CSRF token (constant time) and, when present, that
`Origin` is `public_url`'s origin (`null` refused). The one exception is
Apple's `form_post` callback (see "Federation").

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
| GET | `/admin/v1/users/{id}/sessions` | `weldid:sessions` (signed-in sessions, as on the account page; `active: false` for an expired one a native app's refresh token still needs) |
| GET | `/admin/v1/sessions/{id}` | `weldid:sessions` (any state: `active` false once revoked or expired) |
| DELETE | `/admin/v1/sessions/{id}` | `weldid:sessions` (204, also when already revoked) |
| GET | `/admin/v1/events?after={id}&limit={n}` | `weldid:events.read` (outbox, ascending id; `after` default 0, `limit` 1–500, default 100) |
| GET | `/admin/v1/tenants/{tenantRef}/sso/connections` | `weldid:sso` (the workspace's connections with their domains; a list, no paging) |
| POST | `/admin/v1/tenants/{tenantRef}/sso/connections` | `weldid:sso` (`protocol` `oidc` (default): `displayName`, `issuer`, `clientId`, optional `clientSecret`, `scopes`; `protocol` `saml`: `displayName`, `metadataXml` or `metadataUrl`; both: `trustEmails`, `enabled`, `enforceSso`; 201, disabled unless `enabled`; 400 `invalid_metadata`, `metadata_unreachable`, `unsupported_protocol`. A SAML connection's answer has `saml`: `entityId`, `acsUrl`, `metadataUrl`, `idpEntityId`, `idpSsoUrl`, `idpMetadataUrl`, `idpCertificates` (SHA-256, subject, dates)) |
| GET | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}` | `weldid:sso` |
| PATCH | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}` | `weldid:sso` (the same fields, each optional; `clientSecret: null` removes the secret; a SAML connection takes new `metadataXml` or `metadataUrl` (fetched again) and no OpenID Connect field, and the other way round; also switches `enabled` and `enforceSso`) |
| DELETE | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}` | `weldid:sso` (204; its domains and the identities linked through it go too) |
| POST | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains` | `weldid:sso` (`domain`; 201 pending, with the record to publish; 400 `invalid_domain`, `public_mailbox_domain`, `public_suffix`; 409 `domain_exists`) |
| DELETE | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains/{domainId}` | `weldid:sso` (204) |
| POST | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains/{domainId}/verify` | `weldid:sso` (looks the record up now: 200 with the domain; 409 `domain_in_use` when another connection holds it verified) |
| GET | `/admin/v1/tenant-selections/{challenge}` | `weldid:tenants` (see "Tenant selection": 200 `{userId, clientId, clientName, redirectHost, resource, expiresAt}`, the object itself, no `data` envelope; `clientName` as the consent page names the client, else its id; `expiresAt` the challenge's; 404 for a challenge that can't be used, whatever the reason) |
| POST | `/admin/v1/tenant-selections/{challenge}` | `weldid:tenants` (`{"decision": "allow", "tenantRef"}` or `{"decision": "deny"}`; 200 `{redirectTo}` = `{public_url}/tenant?ar=…`, no envelope; once: the challenge is cleared; 400 `invalid_tenant_ref` (not 1 to 64 of `[A-Za-z0-9_-]`), `invalid_request` (another decision, unknown fields, a `tenantRef` with `deny`); 404 as GET; `tenant_selected` / `tenant_selection_denied` audited) |

Bodies are JSON in camelCase. A user: `{id, email, emailVerified, name,
givenName, familyName, picture, locale, status, metadata, createdAt,
updatedAt, deletedAt}`, `picture` being the letter avatar when the user has
none of their own ("Letter avatars"); a session: `{id, userId, active, factors, authTime,
createdAt, lastSeenAt, idleExpiresAt, absoluteExpiresAt, revokedAt, ip,
userAgent}`; an event: `{id, at, kind, userId, data}` (`id` a number;
`pagination.cursor` the page's last id as a string, `null` for an empty
page); an SSO connection: `{id, tenantRef, protocol, displayName, issuer,
clientId, hasClientSecret, scopes, trustEmails, enabled, enforceSso,
redirectUri, domains, createdAt, updatedAt}` (never the secret); a domain:
`{id, domain, status (pending | verified | suspended), recordName,
recordValue, lastCheck (found | missing | mismatch | lookup_failed | null),
checkedAt, verifiedAt, failingSince, createdAt}`. The SSO routes are scoped
by `tenantRef` (WeldSuite's `workspaces.id`, 1 to 64 of `[A-Za-z0-9_-]`):
another workspace's connection or domain is a 404. Every write appends its
audit and outbox events in its transaction.

Responses follow WeldSuite's shape: `{ "data": … }`, list `{ "data": [...],
"pagination": { "hasMore", "cursor" } }`, error `{ "error": { "code",
"message" } }`. The tenant selection routes are the exception: their answer
is the object itself (the contract the relying party's page was built
against). Neither goes to the outbox (like consent, a tenant choice isn't
part of the user WeldSuite mirrors).

Outbox kinds: `user.created`, `user.updated`, `user.email_changed`,
`user.deleted`, `session.revoked`, `sso.signed_in` (see "Enterprise SSO":
`data` = `{userId, email, tenantRef, connectionId, created, linked}`).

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
attempts per account (10 per 15 min: one budget for every unfamiliar network,
and one each for the networks of the account's last 20 sign-ins, so guesses
from elsewhere can't lock the person out where they usually sign in) and per
IP (50 per 15 min), counted for
every factor (password, email code, authenticator code, recovery code,
passkey, and the first code of an authenticator-app setup) before the check
and given back when the check succeeds (`Limiter::release`), so they cap
failed guesses (a code check counts only when its flow holds a usable code:
a guess at a flow without one can't succeed), code sends
per email (5 per hour), code checks per flow (the code's own 5 attempts),
sign-ups per IP (10 per hour), accounts with a new address per IP (5 per
day) and look-ups of such addresses per IP (60 per 10 minutes), client registrations per IP (20 per hour),
client ID metadata documents and the key sets of their `private_key_jwt`
clients fetched per IP (30 per 5 minutes, counted on a cache miss or a
refetch for an unknown `kid`), token and revocation requests per IP (600 per minute, counted
before the client authenticates) and per confidential client (600 per
minute, once it has authenticated; a public client has none, so nobody can
spend the web app's budget for every user), new anonymous sessions per IP (600
per hour), authorization requests per IP (300 per 5 minutes). Second-factor checks at the
sign-in's second step (authenticator and recovery codes, passkeys) count
against a per-account budget of their own instead, one for every network (10
per 15 min), and against 50 per day per account: a network becomes familiar
with a first factor alone, so whoever has the password must not get a fresh
budget of code guesses on each network they sign in from. Fixed windows;
keys are hashed (SHA-256) before they are kept. A per-IP key is the IPv4
address, or an IPv6 address's /64 (one subscriber's network), so rotating
addresses inside a /64 gets no fresh budget. Sign-ups count against the
address's code sends too (each emails it). Every Argon2id run (passwords,
client secrets, the dummy verify) waits for one of `ARGON2_CONCURRENCY` (8)
permits per replica, so a burst queues instead of exhausting memory.
When Valkey can't answer within 500 ms, credential rules (sign-in, code sends,
sign-ups) and registrations refuse and the others (token endpoint, anonymous
sessions, authorization requests, metadata fetches) allow.
Lockouts are temporary; there is no permanent lock.

## Server internals (`weldid-server`)

```
src/
  lib.rs          build_app(AppState) -> Router (public listener) = with_middleware(routes(&state), state);
                  routes_with (extra routes per issuer, for tests), for_issuer; build_ops_app; serve(Config)
  state.rs        AppState (Clone): config, store, ui, mailer, keys (KeyManager), limiter, clock, passwords
                  (PasswordHasher), sealer, clients (ClientRegistry), codes (CodeHasher), mail_branding,
                  social (signin::federation::SocialRuntime);
                  AppOptions (Argon2id cost, dev preview, RSA key source, a test federation client); helpers rate_limit, verify_password
                  and hash_password (blocking pool), send_auth_email, user_state
  error.rs        AppError -> HTML error page (IntoResponse + the error-page middleware), OAuthError (token,
                  revoke), BearerError (userinfo), AdminError (admin): fixed codes and messages, err_ references
  middleware/     host.rs (421 on foreign Host), headers.rs (security headers, CspNonce per request,
                  FormActionSources response extension), session.rs (BrowserSession, OptionalBrowserSession,
                  SignedIn, CurrentIssuer, bind_user, add_factor, assess_session, the response-cookie slot),
                  accounts.rs (the browser's other sessions: list, switch_to, use_named, sign_out, end),
                  csrf.rs (CsrfForm<T>: Origin + token, then the form), client_ip.rs, locale.rs
  render.rs       RequestCtx extractor, PageCtx, render_page; the error-page middleware; P/assets/*; /dev/preview
  ratelimit.rs    Limiter trait, Rule (limit, window, fail mode), MemoryLimiter, ValkeyLimiter
  keys.rs         KeyManager: ensure_keys, rotate, sign, jwks, verify_jwt, ready
  tokens.rs       mint_access_token, mint_id_token, opaque tokens (refresh, authorization code, tenant challenge),
                  verify_access_token (userinfo, admin API), verify_id_token_hint (authorize, logout),
                  staff_roles (the `roles` claim)
  clients.rs      ClientRegistry (from config), Client (redirect URI matching, ClientSource, RemoteKeys of a
                  private_key_jwt metadata document), ClientCredentials, authenticate_client (one assertion
                  check for config keys and a document's jwks_uri)
  registration/   resolve_client (config, registered, metadata-document clients), register (RFC 7591),
                  metadata (client ID metadata documents: fetch, checks, cache; the key sets' fetch and cache),
                  jwks (a private_key_jwt document's key set: what is kept, refetch on an unknown kid)
  oidc/           discovery, jwks, complete (issue_authorization_code, the consent check, the tenant
                  selection step), authorize, token,
                  userinfo, revoke, logout, cors (allowed origins, preflights), params (query or form,
                  duplicates refused), resource (RFC 8707)
  signin/         complete (finish, next_step, requirement_for); accounts (P/accounts, the chooser); consent (P/consent, ConsentKey, needs_consent);
                  tenant (P/tenant, back from the tenant selection page); mod (flow steps, codes and decoy codes,
                  rate limits, background emails, sign_in = consume flow + bind_user + finish); login,
                  signup, new_address (P/signup/new-address, P/recover), verify, mfa (the second step and forced enrolment), passkey (passkey
                  sign-in, the passkey second step and enrolment), reset, logout; federation (social
                  sign-in: SocialRuntime, the providers per issuer and the one Federation client; start,
                  callbacks, Apple's finish step, the code for an unvouched email, link_pending, which
                  finish calls)
  address_api.rs  the mail service's address API (`[new_addresses]`): the calls and their signed token
  factors.rs      second factors shared by signin and account: may_enroll, TOTP setups and checks,
                  recovery codes, removal (the last factor rule), WebAuthn (the relying party, sealed
                  ceremonies, registration, assertions, counter checks), CsrfJson (the script's JSON POSTs)
  account/        profile, email, password, sessions, security, linked, two_step, apps (connected apps) (behind SignedIn;
                  require_recent for sensitive actions), device (user agent → "Firefox on Windows")
  admin/          AdminAuth (bearer, audience, client token, scope per route), users, sessions, events,
                  sso (a workspace's SSO connections and domains, scoped by tenantRef), tenant_selections
                  (read and decide a tenant challenge);
                  cli (what the `weldid admin …` and `check-config` commands do)
  sso/            enterprise SSO: SsoRuntime (the outbound client, the DNS resolver), route_for, is_enforced,
                  provider_config; dns (TxtResolver, SystemResolver on hickory-resolver, FakeDns); domains
                  (check_domain, next_state, recheck_due); signin (the SSO page, P/sso/start, the callback); saml (the SAML start, ACS, finish and SP metadata)
  ops.rs, audit.rs (Audit builder), jobs.rs (key check, purge, retention, SSO domain checks), startup.rs
                  (passkey RP ID guard)
  testing.rs      (feature `testing`) TestApp, TestClient, TestResponse, pkce_pair
tests/            End-to-end through the Router (tower::ServiceExt) with TestDb, MemoryMailer and FixedClock:
                  full authorization-code flows, refresh, logout, admin API, and the rules in docs/rules.md
```

The issuer of a route comes from the route itself (`for_issuer` layers an
`Extension<Issuer>` on each issuer's router), never from a path check.

`signin::complete::finish(state, issuer, session, auth_request) -> Response`
is the one path from "a factor was just proven" to "redirect the browser": it
re-reads the user, runs the assessment with what the auth request asks for
(`requirement_for`: `max_age`, `prompt=login`, `acr_values` with `mfa` and
without `1`), and either
redirects to the next step (`P/verify`, `P/mfa`, `P/login`, with `?ar=`; a
step-up whose second factor is too old goes to `P/mfa`, not back to
`P/login`, so it can't loop), to
`P/account` (no auth request), or issues the authorization code through
`oidc::complete::issue_authorization_code`, the one place a code is made. That
function checks the auth request belongs to the session and issuer, the
client still exists with that redirect URI and the code flow, and the
satisfied user is the session's; asks for consent when the client isn't first-party (see "Consent"); then, for a request with a resource, the tenant selection step (see "Tenant selection"); then, in one transaction, completes the auth
request (once) and stores the code.

## Security rules

`docs/rules.md` maps every bug class from Zitadel's advisories to the rule that
prevents it here and the test that proves it. A change that touches auth code
keeps that table true.
