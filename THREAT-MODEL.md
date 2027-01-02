# WeldID threat model

This document describes what WeldID protects, who might attack it, where the
trust boundaries are, and which design decision counters each threat. It is
written for reviewers and penetration testers, and it is kept current: a
change that moves a boundary, adds an asset or adds an endpoint updates it in
the same PR.

WeldID is pre-1.0. Parts of the design below are not built yet; the phase is
named where that matters. Section references such as "ARCHITECTURE § Flows"
point to [ARCHITECTURE.md](ARCHITECTURE.md). "Rule 8" points to row 8 of
[docs/rules.md](docs/rules.md), the bug classes taken from Zitadel's advisories.

## System overview

WeldID is the OpenID Connect provider of one WeldSuite install on Kubernetes
(the EU edition, or a self-hosted install). It authenticates people and issues
tokens. It does not know workspaces, members or roles; WeldSuite keeps those
and checks them on every request.

One server runs two issuers with separate users, sessions, keys and clients
(ARCHITECTURE § Issuers):

- **platform**, `https://auth.<domain>`, for the web app, the mobile apps and
  the desktop app;
- **staff**, `https://auth.<domain>/staff`, for WeldSuite's own staff console
  and Grafana. MFA is required and self-registration is off.

```mermaid
flowchart LR
  B[Browser / mobile / desktop] -- HTTPS --> T[Traefik<br>TLS termination]
  RP[Relying parties:<br>SPA, apps, console, Grafana] -- HTTPS --> T
  WS[WeldSuite backend] -- HTTPS, private_key_jwt --> T
  T -- HTTP :8080 --> W[WeldID pods<br>public listener]
  P[Prometheus, kubelet] -- HTTP :9090 --> O[WeldID<br>ops listener]
  W --> PG[(Postgres)]
  W -.optional.-> VK[(Valkey)]
  W --> MTA[SMTP: the install's MTA]
  W -- phase 3 and 5 --> IDP[Google, Microsoft, Apple,<br>customer IdPs]
  W -- phase 5 --> DNS[The cluster's DNS resolver:<br>SSO domain proofs]
  W -- phase 4 --> MD[MCP clients' hosts:<br>metadata documents, their key sets]
```

## Assets

| Asset | Where it lives | Protection |
|---|---|---|
| Passwords | Never stored. Argon2id hashes in `users`; until its first sign-in, an account imported from Clerk holds Clerk's bcrypt digest | Argon2id with OWASP parameters, rehashed when parameters go up. A minimum length and a breached-password list shipped in the image. An imported bcrypt digest (cost 4 to 14) is replaced with Argon2id at the first sign-in; it was made under the earlier provider's rules, so it may be shorter or more common than WeldID allows |
| Sessions | Browser cookie (`__Host-` prefix, HttpOnly, Secure, SameSite=Lax) | 256-bit random token; only its SHA-256 is in `sessions`. Rotated when the first factor is proven. 7 days idle, 30 days absolute (ARCHITECTURE § Sessions and the assessment) |
| One-time codes (email sign-in, verification, reset) | Email; HMAC-SHA-256 in `codes`, under a key derived from the master key and bound to the flow | 6 digits, 10 minutes, 5 attempts, single use, bound to a flow and its session (ARCHITECTURE § Flows) |
| Authorization codes, refresh tokens | Client; SHA-256 in `authorization_codes`, `refresh_tokens` | 256-bit random. Codes live 60 seconds and are bound to client, redirect URI, PKCE verifier and session. Refresh tokens rotate; reuse revokes the family (ARCHITECTURE § OIDC) |
| Access and ID tokens | Clients and resource servers; not stored by WeldID | ES256 JWTs, 10-minute access tokens, `typ: at+jwt`, audience per client |
| Signing keys | `signing_keys`, private key sealed | AES-256-GCM under the master key, AAD bound to the key id. Rotated every 90 days (ARCHITECTURE § Signing keys) |
| Master key `WELDID_MASTER_KEY` | Environment, from OpenBao through External Secrets | Never in the database, config or logs. It seals every other secret at rest |
| TOTP secrets | `totp_credentials`, sealed | AES-256-GCM under the master key, AAD bound to issuer, user and credential (a row copied to another user doesn't open). A time step is accepted once, and never one at or before the last accepted step (ARCHITECTURE § Second factors) |
| Passkey credentials | `webauthn_credentials`: public keys, counters, flags | Bound to the RP ID (`passkeys.rp_id`) and the origin `public_url`; a counter that goes backwards is refused and audited |
| Passkey ceremony state | `passkey_ceremonies`, sealed | Never sent to the browser. Sealed with the master key (AAD: issuer, ceremony, session, purpose), bound to the session, single use, 5 minutes |
| Recovery codes | `recovery_codes`: HMAC-SHA-256 under a key derived from the master key, bound to the user | 10 one-time codes of 49 bits, shown once; each used with one UPDATE |
| Federation secrets (phase 3 and 5) | Social providers' client secrets and Apple's `.p8` key: environment (`WELDID_SOCIAL_*`); SSO connections' client secrets: `sso_connections`, sealed | Never logged or shown. Apple's client secret is signed per request from the `.p8` key and lives five minutes. An SSO secret is sealed with the master key (AAD `weldid:sso-client-secret:{connection}`: a row copied to another connection doesn't open) and write-only through the admin API (`hasClientSecret`, never the value; the audit trail names the field only) |
| SSO domain proofs (phase 5) | `sso_domains`: the domain, its status and token | The token is public (it is in the DNS); what matters is that a domain is verified for one connection at a time (a unique index) and only after the TXT record was found |
| Started outside sign-ins | `federation_states`: SHA-256 of the state and of the binding cookie; the nonce and PKCE verifier, and a verified identity waiting for its next step, sealed | Sealed with the master key, AAD bound to the row (`weldid:federation-state:{id}`, `weldid:federation-identity:{id}`). 10 minutes, consumed once; the browser holds only the `__Host-weldid_fed` binding cookie |
| Linked identities | `federated_identities`: provider, the provider's `iss` and `sub`, the email it gave last | The key of a link is the provider's id of the person, never the email. Removed with the user |
| Client credentials | `client_secret_basic` and `client_secret_post`: environment, hashed with Argon2id in memory at start; a client authenticates only with the method its config names. `private_key_jwt`: public keys in the config | Secrets never logged. Assertion `jti` replay cache in `client_assertions` |
| Remote key sets (phase 4) | A metadata-document client that declares `private_key_jwt` (ChatGPT): the public keys at its document's `jwks_uri`, cached in memory per replica | Public keys only (a key with private members is skipped). The `jwks_uri` must be on the document's own origin, in canonical https form, so the keys speak for nobody but whoever serves the document. Fetched by the one outbound client (rule 11), 64 KiB; cached at most 10 minutes; assertions checked as a config client's (`iss`, `sub`, `aud`, `exp`, `jti` replay cache) |
| Grants (phase 4) | `client_grants`: which non-first-party client a person allowed, for which scopes | Read and changed only for the signed-in user they belong to; revoking one revokes that client's refresh tokens of the user. Checked at code issuance, code redemption and every refresh |
| Registered clients (phase 4) | `registered_clients` (RFC 7591, platform only); metadata documents cached in memory | No secrets: public clients only (a metadata document may add `private_key_jwt` with public keys on its own origin, see "Remote key sets"). Whatever a client says about itself (name, URLs) is untrusted text, shown as the client's own words |
| Tenant challenges and choices | The browser (`challenge=` on the way to the relying party's page); SHA-256 of the challenge and the decision on `auth_requests`; the chosen tenant on `authorization_codes`, `refresh_tokens` and in access tokens (`tenant`) | A challenge is a short-lived (10 minutes, never past its auth request), single-use bearer value of 256 bits, bound to one auth request and the user it was made for, readable and decidable only with the admin scope `weldid:tenants`. The tenant is opaque to WeldID and never a membership |
| Personal data | `users` (email, names, picture, locale), `audit_events` (IP, user agent) | Returned only to the user, to clients by scope, and to the WeldSuite backend through the admin API |
| Audit trail | `audit_events`, shipped to Loki | Append-only: a trigger refuses UPDATE, and DELETE is reserved for the retention job |
| Configuration | `weldid.toml` (ConfigMap rendered by Helm) | Clients, redirect URIs and policy. Whoever can change it can register a client; it is part of the operator's trust |
| Availability of sign-in | All of the above | Every WeldSuite user needs WeldID to sign in. Rate limits, request size and time limits |

## Actors

| Actor | Can | Wants |
|---|---|---|
| Anonymous internet user | Send any HTTP request to the public listener; register an account on the platform issuer when self-registration is on; send links to victims | Take over accounts, learn which emails have accounts, abuse WeldID to reach internal services, send mail through it |
| Signed-in user | Everything above, with a valid session and tokens for their own account | Reach other users' data, keep access after deletion, get staff access, raise their own `amr`/`acr` |
| Malicious relying party | Act as a registered client: send any authorize request, redeem codes, call userinfo and revoke. From phase 4, where an install turns it on, anyone can register a client (RFC 7591) or name one by a metadata document URL, with any name | Get tokens for another client, redirect users to its own site, read more claims than its scopes allow, use a code or token issued to another client; phish consent by posing as the install's own app ("WeldSuite"); make WeldID fetch internal URLs; fill the database with registrations |
| Compromised WeldSuite backend credential | Hold the `private_key_jwt` key of the backend's admin client | Read and change users, revoke sessions, read the event feed, choose the tenant of a pending MCP sign-in whose challenge it holds. It cannot read passwords, codes, sealed secrets or sign tokens, nor list or guess challenges |
| Operator | Run the cluster: read and write the database, read the master key, change the config and the image | Trusted. The threats here are mistakes (a wrong RP ID, a lost master key, an exposed ops port) and the audit trail as evidence |
| Outside identity provider (phase 3 and 5) | Return any token or SAML response to the callback; a customer IdP is configured by a workspace admin and may be hostile, and controls the claims (`email`, `email_verified`, names) of everyone it signs in | Sign in as a user of another connection, provider or domain; take over accounts of another company by asserting their addresses; reach WeldID's internal network through discovery URLs |
| Workspace admin (phase 5, through WeldSuite) | Create SSO connections for their workspace with any issuer, client and display name, add any domain, ask for verification, enable and enforce | Route another company's people to their IdP (claim a domain they don't own), lock people out by enforcing a broken IdP, phish with a display name |
| Attacker with a foothold on a sibling host | Run script on another subdomain of the install's domain (an XSS in some app) | Set or read WeldID cookies, fix a session, ask for a passkey assertion for the shared RP ID |

## Trust boundaries

1. **Internet to Traefik to WeldID.** Traefik terminates TLS and forwards to
   the public listener. WeldID trusts nothing in the request that names its own
   address: absolute URLs come from `public_url`, and a request for any other
   `Host` gets 421 (ARCHITECTURE § HTTP surface, rule 1).
   `X-Forwarded-For` is used for the client IP only, `trusted_proxy_hops`
   deep, and only feeds rate limits and the audit trail.
2. **The ops listener.** `/healthz`, `/readyz` and `/metrics` on a separate
   port with no Host check (ARCHITECTURE § Ops listener). It must never be
   routed from the ingress; the chart exposes it only inside the cluster.
3. **WeldID to Postgres.** Its own database, reached with credentials from the
   environment. The database is trusted storage, but a stolen dump or backup
   alone must not give access: tokens and codes are stored as hashes and
   secrets are sealed with the master key, which is not in the database.
4. **WeldID to Valkey (optional).** Rate-limit counters only; no secrets and
   no sessions. A compromised Valkey can lift or trip rate limits, nothing more.
5. **WeldID to SMTP.** Emails carry codes. The MTA is trusted to deliver
   them; the links in them are built from `public_url` only.
6. **WeldID to outside IdPs (phase 3 and 5).** Every response from an IdP is
   untrusted input: tokens and assertions are verified, and discovery, token
   and JWKS URLs go through one outbound client that refuses internal
   addresses (rules 7 and 11). The browser's return from an IdP is untrusted
   too: it is bound to the browser and session that started the sign-in by a
   single-use state row and a binding cookie (rule 6, ARCHITECTURE §
   Federation).
   The address API of `[new_addresses]` is called through the same client, at
   one URL from the config, with a token WeldID signs; its answers are
   trusted for addresses on its own domain only (see "New addresses").
7. **Browser to WeldID.** Cookies are `__Host-` prefixed, every POST carries a
   CSRF token, every page sends a strict CSP (ARCHITECTURE § Sign-in UI).
8. **Relying parties to WeldID.** Plain OAuth 2.0 and OpenID Connect, with
   exact redirect URIs and PKCE. Clients that register themselves or name a
   metadata document (phase 4, platform issuer, opt-in) are on the far side of
   this boundary entirely: everything they say about themselves is untrusted.
9. **WeldSuite backend to the admin API.** `client_credentials` with
   `private_key_jwt`, audience `weldid-admin`, a scope per route
   (ARCHITECTURE § Admin API).
10. **WeldID to client metadata hosts (phase 4).** A metadata document's URL is
   chosen by the client, so fetching it is the same outbound boundary as the
   IdPs' (6): one SSRF-safe client, public addresses only after DNS, no
   redirects, 8 KiB, short timeouts, a short cache, a per-IP fetch limit. A
   document that declares `private_key_jwt` names a key set on its own
   origin, fetched the same way (64 KiB), so it adds no host the client id
   didn't already name; what the set says is trusted for that one client
   only.
11. **WeldID to DNS (phase 5).** The TXT record that proves an SSO domain is
   read through the pod's resolver (the cluster DNS) with a fully qualified
   name, so a search domain never answers. WeldID trusts the answer it gets;
   it does not validate DNSSEC itself. A failed lookup never counts against a
   domain, and a verified domain is re-checked hourly.

## Threats by component (STRIDE)

S spoofing, T tampering, R repudiation, I information disclosure, D denial of
service, E elevation of privilege.

### Authorize and token endpoints

ARCHITECTURE § OIDC. Includes userinfo, revoke, discovery and JWKS.

| | Threat | Counter |
|---|---|---|
| S | Code injection: a stolen or leaked code is redeemed by another client or with another redirect URI | Code bound to client, redirect URI, PKCE verifier (S256, required for every client) and session; 60 seconds; reuse revokes what it issued (rule 8) |
| S | A refresh token stolen from one client is used by another | Refresh tokens bound to their client and session, rotated, reuse revokes the family (rule 8) |
| S | A refresh token taken from a phone keeps working for months: a native app with its own refresh lifetimes outlives the browser session's expiry (up to `refresh_absolute_days`, at most 365) | Only a client the operator configures, and only a native one (public, redirect URIs all custom schemes or loopback; never a web app or a registered client); rotated at every use, so once both the thief and the app have used it, reuse revokes the family; the assessment runs at every refresh (a deleted or disabled user, enforced SSO, a new second factor stop it); the session stays on the account page and in the admin API, and revoking it (there, by a password reset or a sign-out) ends the app's sign-in (rule 8) |
| I | A foreign website reads token, userinfo or revocation responses from a victim's browser | CORS only for the exact origins of the issuer's public clients' redirect URIs, never `*`, never with credentials, never on HTML routes; the token endpoint needs a code with its PKCE verifier or a refresh token anyway |
| S | A client authenticates with a replayed `private_key_jwt` assertion, or one signed with a removed key | `jti` replay cache, `exp` and audience checked, keys only from the current config, or for a metadata-document client from its document's `jwks_uri` as cached at most 10 minutes ago (rule 8) |
| T | A token is truncated or edited and still accepted | Opaque tokens looked up by the SHA-256 of the whole value; JWTs verified with ES256 against keys inside their validity window; no encrypted-but-unsigned tokens (rule 8) |
| T | `redirect_uri` is changed to an attacker's URL | Exact match on registered values; an unknown client or bad redirect gets an error page, never a redirect (rule 9) |
| R | A user denies a sign-in, or a client denies receiving tokens | `audit_events` records every sign-in, token issuance and failure, append-only, shipped to Loki |
| I | Tokens carry more than the client's scopes allow | Claims chosen per scope from a fixed list; no workspace claim but the opaque `tenant` the relying party chose for a grant (§ Tenant selection); `sub` is a random id |
| I | An error response reveals internal details | Fixed error codes, generic `server_error` (rule 19) |
| D | Token endpoint flooding; every `client_secret_basic` or `client_secret_post` request costs an Argon2id verify, a made-up client id too (and each made-up id is a fresh per-client bucket) | At most `ARGON2_CONCURRENCY` (8) Argon2id runs at once per replica, sign-in's included, so a burst queues instead of holding 19 MiB per run past the pod's memory limit; a per-IP limit (600 per minute), applied before any secret is checked; a confidential client's own limit (600 per minute) once it has authenticated, and none for a public client, so nobody can spend the shared web app's budget for every user by naming it; request size and time limits. Clients that call often should use `private_key_jwt`. Residual: bursts from many networks still compete with real sign-ins for those runs (CPU) |
| E | A session that has not proven the required factors gets tokens, e.g. by abandoning the second-factor step, or with `prompt=none` | `assess()` runs at code issuance and again at the token endpoint and at refresh, never cached; `prompt=none` without a satisfied session returns `login_required` (rule 2) |
| E | A deleted user or removed client keeps getting tokens | User and client re-read at every issuance and refresh (rule 16) |
| E | A platform token is accepted by the staff console | Separate issuers with separate keys, users and clients; `iss` differs (rule 13) |
| E | A grant type WeldID doesn't intend to support (token exchange, device code, password) is accepted | Only `authorization_code`, `refresh_token` and `client_credentials`; anything else is `unsupported_grant_type` (rule 17) |

### Sign-in UI

ARCHITECTURE § Sign-in UI, § Flows.

| | Threat | Counter |
|---|---|---|
| S | Session fixation: an attacker plants a session cookie, the victim signs in on it | `__Host-` cookie that no subdomain can set; the session token rotates when the first factor is proven; a session of another user is revoked or set aside, never reused (rule 5) |
| S | On a shared computer the next person gets the last one's account, because the browser keeps several | Keeping is opt-in: only a sign-in that asked to choose an account (`select_account`) sets the session in use aside, any other sign-in as someone else revokes it; the chooser lists every account with a sign-out (rule 5). Remaining: whoever uses an unlocked browser can use each account signed in there, as they could the one |
| E | Another account of the browser is used through its session id, or takes over factors or a sign-in of the one in use | An account counts only when the browser sends its session token; choosing is a CSRF-checked POST; every session keeps its own factors and the assessment judges the chosen one; flows and pending links don't move (rules 2, 5 and 6) |
| S | A site switches the browser's account with `login_hint` or `P/accounts?user=` | It only changes which of the person's own signed-in accounts is in use; a code still goes only to a registered redirect URI, and the client reads the account from the ID token's `sub` |
| S | Login CSRF: the victim's browser is made to finish the attacker's sign-in | CSRF token on every POST, `Origin` checked; flows bound to the session; federation state bound to the browser (rules 5 and 6) |
| S | Brute force of passwords and codes, including parallel requests | 5 attempts per code counted atomically, limits per account and per IP (every check counted before it runs; only a check that succeeds gives its count back, so parallel guesses can't exceed them), constant-time comparison (rule 4). Lockout as a weapon: a code guess at a flow without a code costs nothing, and a network the account signed in from lately has a per-account budget of its own, so guesses from elsewhere can't lock the person out where they usually sign in. Not for the second factor: a network becomes familiar with a first factor alone, so second-factor checks have one per-account budget for every network, plus 50 a day, or whoever has the password would get a fresh budget of code guesses per network |
| S | Password reset link points to an attacker's host | Links built from `public_url` only; `Host` checked (rule 1) |
| T | A flow step is skipped or replayed (verify, reset), or a step's proof is forged | A flow is a server-side row bound to one session, refused when expired or consumed; "verified" set only by the code check (rule 14) |
| T | Script injection through parameters, names or `login_hint` | Autoescaping templates, CSP with nonces, no uploaded content (rule 10) |
| R | A user says they never signed in | Audit trail with IP and user agent; "new sign-in" email |
| I | Account enumeration through answers or timing | Same pages, codes and similar timing for known and unknown emails; dummy Argon2id verify; one normalisation (rule 15) |
| I | The public letter-avatar route (`/avatars/v1/…`) tells who has an account or what their name is | It reads no account: the file name holds the colour and the letter it draws, so every name answers the same for anyone; only a user's `picture` (by scope, or through the admin API) says which picture is theirs (ARCHITECTURE § Letter avatars) |
| T | Script or markup injected through the letter of a letter avatar | Only a letter or digit is served, written into the SVG as a numeric character reference; the SVG has no script, style element or external reference, and gets the same CSP and `nosniff` as every response |
| I | Codes leak through a response or a log | No API returns a code; secrets never logged (rule 4) |
| D | Mass sign-ups, code emails as a spam cannon | Sign-ups per IP (10 per hour); code sends per email (5 per hour), sign-ups included (each emails its address: a code, or "someone tried to sign up"); per-IP limits key an IPv6 client by its /64; lockouts are temporary only, so an attacker can delay a user but not lock them out for good |
| E | Acting on an account after typing only its email (enrolling a factor, renaming, linking) | An identified user lives in the flow, not the session; every change needs a proven factor (rules 3 and 12) |
| E | A policy switched off in the config (self-registration, a method) is still reachable by direct request | Checked by the handler that does the work (rule 2) |
| E | A session that proved only a password gets tokens where a second factor is needed (issuer policy, an enrolled factor, `acr_values=mfa`): by abandoning the second step and starting a new request, with `prompt=none`, or by refreshing after the account got a second factor or the issuer started requiring one | The assessment reads the user's enrolled factors on every call (authorize, code issuance, token endpoint, refresh, account pages) and is never cached; `prompt=none` answers `interaction_required` (rule 2) |
| S | Brute force of authenticator or recovery codes, or a code seen over someone's shoulder replayed | Every check counts against the sign-in limits per account and IP before it runs; a TOTP time step and a recovery code are used with one atomic UPDATE, so each works once even when requests race (rule 4) |
| E | Forced enrolment used to add an attacker's factor: an identify-only session, a stale one, or one that hasn't proved the factor the account already has | `may_enroll`: a factor proven in the last 10 minutes and, when the account has a second factor, that factor; setups and ceremonies are bound to the session that started them (rule 3) |
| S | A passkey assertion made for another site or RP ID, by a cloned key, or replayed | The origin must be `public_url`, the RP ID hash `passkeys.rp_id`, user verification is required, the challenge comes from the session's single-use sealed ceremony, the counter must move forward; the credential must belong to the user (second step) or carry a user handle of this issuer (passkey sign-in) |

### Account pages

ARCHITECTURE § Sign-in UI (`P/account`).

| | Threat | Counter |
|---|---|---|
| S | Someone at an unlocked, signed-in browser changes the password, email or factors | Sensitive actions need a factor proven in the last 10 minutes; adding or removing a factor sends the user an email (rule 3) |
| D | A user removes their last second factor where the issuer requires one, and can't sign in again | Refused, in the transaction that locks the user's factors |
| E | A passkey id from another account renames or removes that passkey | Every passkey query names the signed-in user and the issuer (rule 13) |
| T | A link or cross-site form changes settings (enrolling a factor on page load) | POST only, CSRF token, `Origin` check, explicit user action; a GET never changes state (rule 3) |
| T | The email is changed to an address the user does not control and marked verified | The code goes to the new address; only the code check sets `email_verified` (rule 14) |
| R | A user denies changing a factor | Audit trail; factor added and removed emails |
| I | The session list shows another user's sessions | Queries filter on issuer and on the user from the session (rule 13) |
| D | Signing out every other session by mistake | Only the user's own sessions; the current one stays |
| E | A user reaches another user's account data through an id in the request | No account route takes a user id; the user comes from the session (rule 13) |

### Admin API

ARCHITECTURE § Admin API. Platform issuer only.

| | Threat | Counter |
|---|---|---|
| S | A forged or replayed client assertion | `private_key_jwt` with `jti` replay cache; access tokens from `client_credentials` with `aud` containing `weldid-admin` |
| T | The backend's credential is used to change what it should not (mark an email verified, set a password) | PATCH accepts only name fields, locale, picture and metadata; no route sets credentials or factors (rule 14) |
| R | Who changed or deleted a user | Every admin call is in the audit trail with the client id |
| I | Bulk export of users, totals, other issuers' users | Lookup by id or exact email only, platform issuer only, scope per route, no totals (rule 13) |
| I | The event feed leaks more than the backend needs | Outbox kinds are fixed (`user.created`, `user.updated`, `user.email_changed`, `user.deleted`, `session.revoked`, `sso.signed_in`) and carry ids and profile fields, no credentials |
| E | One workspace reads or changes another's SSO connection (Zitadel GHSA-cpf4-pmr4-w6cx, GHSA-wr6r-59xg-4pj2) | Every SSO route names the workspace (`tenantRef`) and every query filters on it as well as the id: another workspace's connection or domain is a 404, as an unknown one is (rule 13) |
| I | An SSO connection's client secret is read back | Write-only: sealed at once, never in a response (`hasClientSecret`), the audit trail names the field only |
| D | A runaway backend job hammers the API | Per-client rate limits on the token endpoint (once the client has authenticated) and on the admin API; page size limit on lists and the feed |
| E | A token without the right scope, or for another audience, reaches a route | Scope checked per route; route inventory test (rule 12) |

Residual: a stolen backend credential can delete users and revoke sessions,
and point a workspace's SSO connection at another IdP. That is a denial of
service on accounts, not a takeover: the API cannot set passwords, factors
or verified emails, and a connection pointed at another IdP (issuer, client
id, SAML entity id, a signing certificate it didn't list) has its domains
proven again by new DNS records before anyone signs in through it. Rotate
the key in the config to cut it off.

### Federation (phase 3 social, phase 5 enterprise SSO)

ARCHITECTURE § Federation, § Enterprise SSO. Social sign-in (Google,
Microsoft, Apple) and enterprise SSO over OpenID Connect (phase 5a) and SAML
2.0 (phase 5b) are built. SAML is the part the outside review looks at
hardest: its rows are marked SAML.

| | Threat | Counter |
|---|---|---|
| S | An attacker's IdP identity is linked to a victim's account by email (Zitadel GHSA-992q-9gwp-7r79), including through an IdP that doesn't verify emails (Microsoft's `email` claim) | Never linked by email: the link is (provider, `iss`, `sub`). A vouched-for email of an existing account gets the "sign in to connect" page, and the identity links only after that account's sign-in completes in the same session, second factor included, with a first factor proven after the identity arrived. An email the provider doesn't vouch for is proven by a code to the mailbox before anything is created or linked. Exception (phase 5): an SSO connection on its DNS-proven domain (rule 6) |
| S | Pre-account takeover: an attacker creates an account (or a link) for a victim's address before the victim signs up | A provider's email becomes an account only when the provider vouches for it and is the authority for its domain (Google: `gmail.com`, `googlemail.com`, or the Workspace domain it names in `hd`; Apple: its own domains and the private relay), or the mailbox answered a code: a consumer account made with another domain's address (a former employee's) proves nothing about who holds that mailbox now. A later sign-up with a password for that address finds it taken and goes through sign-in. An SSO sign-in, an emailed sign-in code, or a code proving a provider's address, that claims an account whose address was never verified removes that account's password and revokes its other sessions and refresh tokens as it verifies the address: whoever signed it up with a password of their own, and waited, loses it |
| S | A callback started in the attacker's browser is finished in the victim's (login CSRF, Zitadel GHSA-fphg-99ff-7qrp), or replayed (GHSA-g4r8-mp7g-85fq) | The state row is consumed first, in one conditional `UPDATE`, lives 10 minutes, and is bound to the provider, the binding cookie (only its hash stored) and, for a GET, the session. Every refusal is the error page, never a redirect (rule 6) |
| S | An identity linked on an identify-only session, or to someone who only typed an email (Zitadel GHSA-g8gj-gq47-xgf4, GHSA-738m-7888-jfv8) | Linking from the account page needs a signed-in user with a factor proven in the last 10 minutes; its callback links only to that user in that session. There is no "external account not found, register it" step a request can forge: the identity never leaves the server |
| S | A forged or replayed proof of an outside sign-in (Zitadel GHSA-jh3m-cr2x-qp88) | The browser never carries one: the identity stays sealed on the state row (AEAD, AAD bound to the row) and is used once, by the session that started the sign-in. Apple's cross-site `form_post` stores it and hands over to a same-site `GET` that checks the session; a finish URL in another browser is refused |
| S | A provider the operator turned off still signs people in or links them (Zitadel GHSA-j4g7-v4m4-77px) | The provider is read from the config at every start, callback, finish, code check and pending link; a removed one is refused at once |
| S | An ID token or SAML assertion from one IdP is accepted for another connection (IdP confusion, Zitadel GHSA-x4c7-fpcx-w9q6) | A callback is only ever validated against the connection its state row names: the route must name the same connection, and the ID token is checked against that connection's issuer (exact), client id and the row's nonce, with the keys of that issuer's JWKS. A social state at an SSO route or the other way round is refused and spent. SAML: the `RelayState` names the row, the ACS route must name the same enabled SAML connection, the assertion's issuer must be that connection's IdP entity id (exact) and its signature must verify with that connection's certificates (never a certificate the document carries); each connection has its own SP entity id and ACS URL, so an assertion for another connection fails its audience, destination and recipient (rule 7) |
| S | A workspace's IdP (hostile, or merely misconfigured) asserts an address of another company and takes over that account, or creates one in its name | The domain rule: the asserted `email` must be vouched for (`email_verified` literally `true`, or the connection explicitly trusts its IdP's emails) **and** its domain must be a verified domain of this very connection. Anything else is refused before an account is looked up; a subdomain is another domain. Within its own proven domains a workspace's IdP does speak for the people there: that is the point of SSO (residual below) |
| S | DNS spoofing: a forged TXT answer proves a domain for someone who doesn't own it | The record is read with a fully qualified name (no search domains) through the cluster's resolver; the operator points that at a DNSSEC-validating resolver (docs/deploy.md). A proven domain is re-checked hourly, so a one-off forged answer lapses within the grace period once the real zone answers again. A domain verified for one connection can't be verified for another until it is suspended there. Residual below |
| T | Apple's unsigned `user` field names someone else | Read only to prefill a new account's name, never to identify anyone |
| E | A person locks themselves out by disconnecting their only way in | Unlinking needs a recent factor and is refused when no password, passkey or other linked identity is left |
| T | A token without `exp`, `iat` or `aud` | Missing claims are rejected (rule 7) |
| S | SAML: XML signature wrapping, where a signed assertion stays in the document and a forged one sits where the SP reads (the bug class behind most SAML library advisories) | The strict profile (`weldid_federation::saml`): exactly one `Assertion` in the whole document, in any namespace, as the response's own child; it must carry its own enveloped signature over exactly its own `ID`; `ID` only on the response and the assertion, no `xml:id`, no `Advice`, `Extensions`, `Object` or unknown elements, and no namespace-qualified attribute but `xsi:type`, `xsi:nil` and `xml:lang` (libxml2 and xmlsec look attributes up by local name, the profile by namespace and name: a `ds:URI` beside `URI` would be one value to each). Then every value is read from what xmlsec verified (`samael`'s reduction to signed content), and its `ID` must be the one the shape check saw. Tested with five wrapping variants (rule 7) |
| S | SAML: a response replayed, or sent unsolicited (IdP-initiated, a login CSRF vector) | `InResponseTo` (response and bearer confirmation) must be the `ID` of the request this sign-in sent, kept sealed on the single-use state row; a response without it is refused. The assertion's `ID` is used once per connection (`saml_assertion_uses`, insert-is-the-check) for as long as it could pass the time rules |
| T | SAML: weak or downgraded crypto, or transforms that run code (XSLT) or expensive queries (XPath) | RSA or ECDSA with SHA-256, -384 or -512 only, checked by the profile and again by xmlsec; exclusive canonicalization; only the enveloped-signature and exclusive-canonicalization transforms; `KeyInfo` may not ask for anything to be fetched (`RetrievalMethod`) |
| T | SAML: XML parser attacks (external entities, billion laughs, comment truncation of a `NameID`, CVE-2017-11427) | The profile's reader refuses any DTD, entity reference other than the predefined ones, comment, processing instruction or CDATA; the XML declaration only in the grammar's own form and no `<` in an attribute value (quick-xml ends a declaration at `?>` where libxml2's recovery ends it at a bare `>`, and the two read a `<` in a value differently); then libxml2 reads the document once strictly, without recovery or network access, and must find the same `samlp:Response` before samael and xmlsec see it, so xmlsec never verifies or fetches the references of a document the profile didn't check; size (256 KiB), depth and element limits. Fuzzed (`fuzz/`: `saml_response`, `saml_metadata`) |
| S | SAML: an assertion for the wrong audience, destination or recipient, or outside its time window | Audience exactly this connection's SP entity id in every `AudienceRestriction` (at least one); `Destination` and `Recipient` exactly its ACS URL; issued at most 5 minutes ago and not in the future; `NotBefore`/`NotOnOrAfter` of the conditions and the confirmation's `NotOnOrAfter` required and checked on the server's clock with 60 seconds of skew; a transient `NameID` is refused (it can't link anyone) |
| T | SAML: Zitadel's `/saml-post` XSS (GHSA-pr34-2v5x-6qjq): a value of the posted form reflected into a page | The ACS answers with a redirect to the same-site finish step or the fixed SSO error page; it never renders `SAMLResponse`, `RelayState` or anything from the assertion. Tested with script payloads in both fields |
| I | SAML: a metadata URL pointing into the cluster | Fetched once, on the admin's request, by the same outbound client as discovery (https, public addresses only, no redirects, 10 seconds, 256 KiB) (rule 11) |
| R | A workspace admin denies changing an SSO connection | Every connection and domain change through the admin API is audited with the client, the workspace, the connection and the fields changed; domain status changes and refused SSO sign-ins (`sso_failed` with a reason) too |
| I | A hostile customer IdP's discovery URL, or the endpoints a provider's discovery document names, point into the cluster | One outbound client (`weldid-federation::SafeHttpClient`) that resolves names itself and refuses private, loopback, link-local, CGNAT and other internal addresses after DNS, follows no redirects, https only; no request parameter names a URL, except a client ID metadata document's `client_id` where an install turns those on, which gets the same client, a canonical-URL check and a per-IP limit; NetworkPolicy egress limits (rule 11) |
| I | The callback URL (code, state) leaks through a page | Pages after a callback never repeat its code or state; the state is spent anyway, and the code is useless without the PKCE verifier on the server |
| D | A slow or huge IdP response ties up workers | Timeouts and response size limits on the outbound client |
| E | A workspace claims a domain it does not own and takes over its users | Domain proven by DNS TXT record (`_weldsuite-sso.<domain>` with a fresh 128-bit token per claim) before the connection is used for routing, linking or enforcing; public mailbox domains and public suffixes can't be claimed at all; one connection at a time holds a domain verified (a unique index) |
| E | A domain that changed hands (sold, expired, moved to another workspace) keeps routing its people to the old owner's IdP | Verified domains are re-checked hourly; a record missing for 72 hours suspends the domain, which then routes and enforces nothing and may be proven by its new owner. A failed lookup (timeout, SERVFAIL) never counts, so a resolver outage doesn't suspend anyone |
| D | Enforce lockout: a workspace enforces SSO and its IdP breaks (expired secret, deleted app), or enforces it before the IdP works | Enforcement is per connection and lifted through the admin API (`enforceSso: false` or `enabled: false`), which WeldSuite's staff can do for a locked-out workspace; nothing about the accounts changes, so passwords and codes work again at once. SSO-created accounts have no password and use "Forgot password" or a code. A domain whose record is gone stops enforcing after the grace period |
| E | With SSO enforced, a person keeps signing in with a password, a code, a passkey or a social account (Zitadel GHSA-gx82-3gqq-j4h5, GHSA-25rw-g6ff-fmg8: a policy only on one path), or by moving their address off the connection first | The address can't be changed to one outside its connection while it enforces SSO (checked when the change starts and when its code is entered). Checked by the handlers before any credential is looked at, by `bind_user` (the one place a session gets a user) for every other first factor, and by the assessment (`sso_required`), which runs at every token issuance, refresh and account request: existing sessions and refresh tokens stop too (rule 2) |
| S | The SSO page tells an anonymous visitor which addresses have accounts, or which workspace or IdP a domain uses | The page depends on the domain only, the same for every address of it; it names the display name the workspace chose, not the workspace or the IdP (rule 15) |
| S | A display name chosen to phish ("WeldSuite password reset") | One visible line of at most 64 characters (no control, zero-width or bidirectional characters), shown as the button's label only on the SSO step of an address of that workspace's own proven domain |

### Registered clients, metadata documents and consent (phase 4)

ARCHITECTURE § Registered clients, § Consent. For MCP clients; platform
issuer only, each mechanism off until the install turns it on.

| | Threat | Counter |
|---|---|---|
| S | Consent phishing: a client registers as "WeldSuite" (or names itself so in a metadata document) and asks people to allow it | Every non-first-party client goes through the consent page, which shows the redirect URI's host prominently (the one thing an impostor can't fake: the code goes there), says that the app named itself and isn't made by the install's owner, and lists what it gets in plain words. Names are one line of visible characters (no zero-width or bidirectional tricks). No logo is fetched or shown (initials only; the CSP allows no outside images). The sign-in pages never show a self-described client's name. A grant covers the redirect host it was given for: a client that lists another host (or changes its metadata document) is asked again, so consent given on a page that showed a well-known app's host can't send a code to the client's own host (with `prompt=none`: `consent_required`) |
| S | App impersonation through a custom scheme: an app on the phone claims the scheme of one that isn't installed (`weldhr://`) and opens a sign-in with `prompt=none` and its own PKCE (RFC 8252 section 8.6) | A code goes to a custom scheme only after the person did something in that very request (signed in, or allowed it on the consent page, which names the scheme and says it's an app on this device): never silently from a browser signed in before, first-party clients included; `prompt=none` gets `consent_required`. Residual: someone who signs in, or allows the page, for an app they didn't start; the apps move to claimed https redirects (App Links, Universal Links) |
| S | Open redirect: `/oauth/authorize` with a self-registered client's redirect URI and an invalid request bounces a visitor anywhere from WeldID's origin (RFC 9700 section 4.11.2) | Past the client and redirect check, a registered or metadata-document client gets errors at its redirect URI only once the signed-in person consented to it for that host; before, the error page |
| S | Loopback impersonation: any program on the person's computer can listen on 127.0.0.1 and claim to be a CLI client | The consent page says "an app on this device" for loopback redirects and asks to continue only for something the person just started. Codes need the PKCE verifier of the app that started the request. Residual: see below |
| S | A consent page shown for one request approves another (consent fixation), or another site posts "Allow" | The form carries a consent token: an HMAC under a master-key-derived key over the session, its CSRF token, the auth request, client, redirect URI and scopes; the POST is refused unless it matches the auth request it names. Plus the CSRF token, `Origin` check and `frame-ancestors 'none'` |
| E | A registered client gets more than an MCP client needs: a secret, `client_credentials`, the implicit grant, admin scopes, the admin audience, the staff issuer | Public clients only (a metadata document's `private_key_jwt` only adds a way to prove its id at the token endpoint: no secret, grant, scope or audience comes with it, and its codes still need PKCE); the code and refresh grants only; scopes within `registration.platform.scopes` (which may never hold `weldid:*` or `roles`) and audience `registration.platform.audience` (never `weldid-admin`), both read again at every use; never first-party; the staff issuer has no registration at all (config, discovery, the route, the database `check`) |
| T | A registered redirect URI sends codes somewhere unexpected: a custom scheme any app can claim, plain http, a wildcard, a fragment, WeldID itself | https or http to a loopback host only, exact strings (the loopback port aside, RFC 8252), no fragments, wildcards, credentials or custom schemes, never WeldID's own origin (rule 9) |
| I | SSRF through a metadata document URL (the client chooses it) | Only a canonical `https://` URL with the default port is fetched, through the one outbound client: public addresses only after DNS, no redirects, no proxy, 10 s, 8 KiB; a per-IP fetch limit; refusals cached a minute (rule 11) |
| T | A metadata document claims another client's id, or carries a secret | Its `client_id` must equal its URL exactly; a document with `client_secret` is refused |
| S | A metadata document names someone else's keys, or keys elsewhere vouch for a client (an attacker's `jwks_uri` behind ChatGPT's client id, or ChatGPT's keys behind an attacker's id) | The `jwks_uri` must be on the document's own origin (scheme, host, port; no subdomain, no http, no other port), in the canonical form of a client id: the keys come from whoever serves the document, and only the document at the client id's own URL can name them. An assertion counts only for the client its `iss` and `sub` name (and the `client_id` sent, if any), with its own audience, `exp` and `jti` checks; the `jti` replay cache is per client. Inline `jwks` in a document and any key material in a registration are refused |
| S | Someone redeems or refreshes as ChatGPT without its key | Only ChatGPT's private key signs a valid assertion. ChatGPT's document lists `none` too, so a request without an assertion is accepted, but only as a public client's: the code still needs its PKCE verifier and exact redirect URI, and a refresh token is bound to the client (rule 8). A document that doesn't list `none` gets `invalid_client` without an assertion |
| T | A failed assertion falls back to the public-client path, or an algorithm the client didn't choose is accepted | An assertion that is sent is the method: if it fails, the answer is `invalid_client`, never `none`. Assertions use ES256, RS256 or `EdDSA` only (never `none`, never HMAC), the key's own algorithm and `alg`, and the document's `token_endpoint_auth_signing_alg` when it names one. Two methods in one request are `invalid_request` |
| T | A key set changed in transit, or served from a redirect | https only through the one outbound client (TLS verified, no redirects, no proxy); only public signing keys are kept (`use` `sig` or absent, `key_ops` with `verify`, no private members, known curves and RSA sizes) |
| I | SSRF through a `jwks_uri` | It can only name the origin the client id already names, which the document fetch went to; the same outbound client (public addresses only after DNS), 64 KiB, the per-IP fetch limit (rule 11) |
| D | Made-up `kid`s make WeldID fetch a key set on every request, or many documents fill memory | An unknown `kid` fetches the set again at most once a minute per `jwks_uri`; a failed fetch is remembered a minute; every fetch counts against the caller's IP (30 per 5 minutes, with the documents); a replica keeps at most 1000 key sets |
| D | Registration as free storage or a database flood; metadata fetches as a traffic amplifier | 20 registrations per IP per hour (fails closed without Valkey; an IPv6 client by its /64), 8 KiB per registration, unused registrations deleted after `unused_days`; fetches limited per IP wherever a client id is taken (authorize, token, revocation, logout) and cached; a replica caches at most 1000 documents |
| E | A grant outlives the person's wish: they disconnect an app but its refresh token keeps working | Revoking deletes the grant and revokes that client's refresh tokens of the user in one transaction; every refresh and code redemption checks the grant again |
| E | A `resource` parameter gets a token for an API the client wasn't given | Resources must be on the platform's allow-list; the resulting audience must already be among the client's own; anything else is `invalid_target` (staff takes none) |
| R | Who allowed or disconnected which app | `client_registered`, `consent_given`, `consent_denied`, `app_disconnected` in the audit trail; the person sees the last two under Security activity |

Residual: a malicious program already running on the person's computer can
receive a loopback redirect meant for another app. WeldID can't tell local
apps apart (RFC 8252 8.6); the warning on the consent page is what remains.
Access tokens of a disconnected app stay valid until they expire (at most
`access_token_minutes`). Whoever controls a metadata document's origin
controls the client (its redirect URIs and its keys alike): the same-origin
rule ties the keys to the document, not the document to an owner. A key a
client removed from its set is accepted until the cached set expires (at
most 10 minutes per replica); an assertion without a `kid` never triggers a
refetch.

### Tenant selection

ARCHITECTURE § Tenant selection. Platform issuer only, off until
`registration.platform.tenant_selection_url` is set. A request for a
resource goes, after its consent check, to the relying party's page with a
one-time challenge; the relying party reads and decides it through the admin
API (`weldid:tenants`), and the grant's access tokens carry the tenant as
`tenant`.

| | Threat | Counter |
|---|---|---|
| S | A stolen or leaked challenge (a log, a referrer, history) is used to choose the tenant of someone else's connection | A challenge is only an admin API key for one pending auth request: reading or deciding it needs a `weldid:tenants` client token, so only the relying party's backend can use it, and it checks that the person signed in to it is the request's `userId`. It is 256 random bits, stored as its SHA-256, single use (cleared as the decision is recorded), lives 10 minutes and never past its request, and dies with the session (revoked, or now another user's). The code still goes only to the browser session that owns the auth request, after the assessment, to the registered redirect URI |
| E | The tenant chosen for one person ends up in another's tokens (the browser signs in as someone else midway) | A challenge is made for the session's user; a decision counts only for that user, the admin API answers 404 once the session belongs to another, and the code takes the tenant the auth request holds as it is completed |
| E | A token's `tenant` is taken as proof of membership | It is the relying party's own opaque choice, recorded through its admin credential; WeldID never checks or knows memberships. The relying party must check the user's membership of `tenant` on every use (a person removed from a workspace keeps the claim until the grant ends) |
| T | The continuation (`P/tenant?ar=`) is used to finish another session's request, or to skip consent | It acts only for the session that owns the auth request (else the expired page, never a redirect to the client) and goes through `finish` (the assessment again). A chosen tenant stands in only for `prompt=consent`, because the step follows a passed consent check of the same request; a grant that no longer covers the scopes is asked again |
| T | The selection page is used to send people elsewhere | The URL comes from the config only (https, no fragment); WeldID adds only `challenge=`, and the continuation it hands back is built from `public_url` |
| R | Who chose which tenant for which app | `tenant_selected` (with the tenant) and `tenant_selection_denied`, in the decision's transaction; `code_issued` names the tenant |

### New addresses

ARCHITECTURE § New addresses. Platform issuer only, off until
`[new_addresses]` is set. A person without an email address chooses one on
the install's own mail domain at sign-up. The mail service hands it out over
an API WeldID calls, and a recovery code takes the place of emailed codes.

| | Threat | Counter |
|---|---|---|
| S | Someone else calls the address API as WeldID, to claim addresses or to read or replace a recovery code | Every call carries a token the platform issuer signs for that API alone (`aud` `weldid-new-addresses`, `sub` `weldid`, one minute). No client can be configured with that audience or id, and such a token opens nothing at WeldID. The service checks it against the published keys, so there is no shared secret to leak |
| S | The mail service (or someone who took it over) names an account to recover | It decides only about addresses on its domain: WeldID resets the account that signs in with that very address and whose id the service named, and no other. Whoever runs that mail service can read those mailboxes anyway, and so could reset their passwords with an emailed code. The account's second factor is still asked for |
| S | An account squats on an address of the domain before it is handed out | `P/signup` refuses the domain, so an account with such an address comes from the address API only (or from the admin API or an import, both the operator's) |
| T | The service answers an address on another domain, which would count as verified | Only an address on the configured domain is accepted; anything else is a failed call |
| I | Looking up names tells which addresses exist | True of every mail provider. 60 look-ups per IP per 10 minutes; `P/recover` answers a wrong code, an unknown address and an address elsewhere the same |
| D | Bots take up addresses | 5 accounts per IP per day, counted closed; the service can stop handing them out at once |
| E | A recovery code is guessed or used twice | 125 bits in WeldSuite's service, stored as a hash there; checks count against the sign-in limits per account and IP before the call; the code is replaced once used |
| R | Who recovered an account | `password_reset` and `sign_in` in the audit trail, a failed code as `sign_in_failed`; "password changed" is emailed to the mailbox |

Residual: whoever loses both the password and the recovery code can't get
back in by themselves.

### Key management

ARCHITECTURE § Signing keys, § Configuration.

| | Threat | Counter |
|---|---|---|
| S | Tokens signed with a key an attacker holds | Only keys WeldID generated are used; JWKS publishes only keys inside their validity window (rule 8) |
| T | A sealed key row is swapped for another key's row | AES-256-GCM with AAD `weldid:signing-key:{kid}`: a row moved to another id fails to decrypt |
| R | Which key signed a token | `kid` in every JWT; a retired key stays in JWKS for one day after it stops signing |
| I | A database dump or backup reveals private keys | Private keys are sealed with the master key, which lives outside the database |
| I | The master key leaks into logs, errors or the config | Read from the environment only; never logged (ARCHITECTURE § Crates) |
| D | Rotation fails and the current key expires | The next key is created and published 7 days before the current one retires; an hourly check; `weldid keys rotate` forces a rotation; `/readyz` fails when no key is loaded |
| E | A retired key keeps signing | Validity windows enforced at signing and at verification (rule 8) |

## Residual risks and assumptions

- **The passkey RP ID is permanent.** Passkeys are bound to `passkeys.rp_id`.
  Changing it orphans every passkey, so the chart refuses to change it after
  first start. Choosing it wrong at install time can only be fixed by having
  every user enrol again.
- **The RP ID is the registrable domain.** Any origin under it, such as the
  app's host, can ask the browser for an assertion for that RP ID. WeldID
  accepts an assertion only when its client data names WeldID's own origin,
  but a compromised sibling host can still phish a user with a passkey prompt.
  The platform and staff issuers share the RP ID; a credential is looked up
  per issuer, so a platform passkey never signs in to the staff issuer.
- **Passkeys need the page's script.** The passkey forms stay hidden without
  it, and every page works without passkeys. The options requests are JSON
  POSTs with the CSRF token in a header, rate-limited per IP; a sign-in page
  with autofill (conditional mediation) starts one ceremony per load, which
  replaces the session's previous one.
- **Recovery codes are a way in.** Whoever holds a written-down code and the
  password gets in, once per code. They are shown once, and the user is
  emailed when a new set is made.
- **Losing the master key loses every sealed secret.** Signing keys (new ones
  can be generated; every signed-in user signs in again), TOTP secrets (users
  enrol again), federation secrets (entered again). Back it up outside the
  cluster. Rotating the master key is not designed yet.
- **The master key plus a database dump is everything.** Whoever has both can
  sign tokens and read sealed secrets. They still cannot read passwords
  (Argon2id) or redeem codes and tokens (stored as hashes).
- **The refresh reuse grace window.** A refresh token presented again by
  its client within `tokens.refresh_reuse_grace_seconds` (10 seconds by
  default) of its first rotation rotates again instead of revoking the
  family, so two tabs refreshing at once don't sign the person out. A thief
  who replays a stolen token inside that window gets tokens too, and the
  theft goes unnoticed. The window is audited (`refresh.reuse_within_grace`),
  capped at 60 seconds, and `0` turns it off.
- **A retry after a lost reply.** When the reply to a refresh never reaches
  the app, the old refresh token is all it has. Its client may present that
  token again within `tokens.refresh_lost_reply_minutes` (10 minutes by
  default) of its first rotation, only while none of the tokens issued for it
  was ever used. It gets a new token and the unused ones are superseded.
  WeldID can't tell a reply that got lost from one that arrived and whose
  token is waiting for its first use, so a thief with a copy of the previous
  token can get tokens in that window, where reuse would otherwise have
  revoked the family at once. Unlike in the grace window, that doesn't go
  unnoticed: the app is left with a superseded token, and its next refresh
  revokes the family, the thief's token included. For an app in use that is
  within `access_token_minutes`; for one nobody opens, the thief keeps access
  until it is opened or the family's absolute expiry. Once a successor was
  used, the old token is reuse, as always. A retry is audited
  (`refresh.lost_reply_retry`), the window is capped at 60 minutes, and `0`
  turns it off.
- **Native apps stay signed in for months.** A native app the config gives
  its own refresh lifetimes (WeldSuite's mobile apps: 90 days idle, 365
  at most) keeps its sign-in after the browser session it was made in
  expires. A refresh token copied off the device works until the app and
  the copy have both used it (reuse then revokes the family), the person
  signs the session out, or the idle expiry passes. Phones keep the token
  in the platform keychain or keystore; the web app keeps the session's
  lifetimes.
- **Access tokens can't be revoked.** They are self-contained JWTs. A deleted
  user, revoked session or rotated refresh family keeps a valid access token
  for at most 10 minutes. Resource servers that need faster revocation must
  check with WeldSuite's own session or membership state.
- **Without Valkey, rate limits are per replica.** With N replicas an attacker
  gets up to N times the limit, and counters reset when a pod restarts. Code
  attempts are counted in Postgres, so the 5-attempt limit per code holds
  regardless.
- **Timing is similar, not constant.** Known and unknown emails run the same
  work, but network jitter and database caching can still leak a small
  signal over many requests. Rate limits bound how many requests that takes.
- **Email is a recovery channel.** Whoever controls a user's mailbox can reset
  their password. With a second factor enrolled, the assessment still asks for
  it after the reset.
- **One region, one database.** An outage of Postgres or of the cluster stops
  every sign-in. Access tokens already issued keep working until they expire.
- **The operator is trusted.** Someone with database superuser rights can
  bypass the append-only trigger on `audit_events`. Shipping events to Loki
  keeps a copy outside the database.
- **Traefik is trusted to set `X-Forwarded-For` correctly.** A wrong
  `trusted_proxy_hops` lets clients choose the IP that rate limits and the
  audit trail see. It never affects URLs or authentication.
- **The ops listener must stay internal.** It has no Host check and no
  authentication. Routing it from the ingress exposes metrics and readiness.
- **Clocks.** Token lifetimes, code expiry and key rotation assume synchronised
  clocks (NTP on the nodes).
- **Volumetric denial of service** is handled in front of WeldID, not by it.
  Argon2id makes each password check expensive by design.
- **Social providers are US companies.** Whether an install shows Google,
  Microsoft and Apple is an install setting (OPS-012): a provider is on only
  when the operator lists it, and none are listed by default.
- **A provider account is as strong as the provider.** Whoever controls a
  person's Google, Microsoft or Apple account signs in as them once linked;
  WeldID's own second factor still applies on top when enrolled or required.
  Microsoft never vouches for emails and Apple's relay addresses stop
  forwarding when the person removes WeldID at Apple: an account made that way
  is told to keep another way in (unlinking the last one is refused).
- **A workspace's IdP speaks for its own domains.** Once a workspace has
  proven a domain, its IdP can sign in (and link, and create) the account of
  any address of that domain, existing accounts included, and so can whoever
  controls that IdP. That is what SSO is for; the domain rule keeps it to the
  proven domains, and WeldID's own second factor still applies on top where
  the account has one or the issuer requires one.
- **DNS is trusted.** WeldID doesn't validate DNSSEC itself; whoever can forge
  the cluster resolver's answers (or the upstream path of an unsigned zone)
  can prove a domain for a workspace they control. The counter is operational:
  a DNSSEC-validating upstream, the hourly re-checks, and the audit trail of
  every domain that becomes verified.
- **`sso.signed_in` comes before WeldID's second factor.** WeldSuite adds the
  person to the workspace when the IdP's answer is accepted, before a second
  factor the account has is proven. Membership grants no tokens: the session
  still has to pass the assessment.
- **Enforced SSO depends on the IdP.** While it is broken, the people of its
  domains can't sign in until a workspace admin (or WeldSuite staff) turns
  enforcement off.
- **The binding cookie of an Apple or SAML sign-in is `SameSite=None`.**
  Apple's `form_post` and a SAML IdP's POST are cross-site, so that cookie is
  sent on cross-site requests for its 10 minutes. It grants nothing alone: it
  only matches one state row, and the finish step also needs the session
  cookie.
- **SAML signatures are verified by C code.** xmlsec1, libxml2 and OpenSSL
  (through `samael`) parse and verify what an IdP posts. The profile's own
  reader refuses DTDs, entities, comments and anything outside the grammar
  first, the documents are small, both parts are fuzzed, and the image takes
  those libraries from Debian's security updates; still, a memory-safety bug
  in them is reachable by anyone who can post to an ACS URL. The outside
  review covers this path specifically.
- **SAML has no `email_verified`.** A SAML connection signs people in only
  when the workspace admin set `trustEmails`, which says the IdP's addresses
  are its people's; the domain rule still applies. For an OpenID Connect IdP,
  `trustEmails` stands in only when it says nothing: an explicit
  `email_verified: false` (a self-service profile at a Keycloak, Auth0 or
  Okta tenant) is refused, and so is an address at a provider anyone can
  sign up to (Google's issuer without a matching `hd`, Microsoft's personal
  accounts).
- **An IdP's metadata is the admin's statement.** WeldID doesn't check a
  signature on it, and fetches a metadata URL only when the admin asks (no
  automatic refresh): after a key rollover at the IdP, sign-ins fail until the
  admin fetches or uploads the new metadata. Certificate dates are shown, not
  enforced, as in every SAML deployment.
- **Dependencies are trusted.** rustls on aws-lc-rs, RustCrypto `argon2`,
  `jsonwebtoken`, `sqlx`, `minijinja`, `webauthn-rs` (RustCrypto, no
  OpenSSL), `totp-rs`, `qrcodegen`, `hickory-resolver` (the SSO domain proofs), `psl`
  (the Public Suffix List), `quick-xml` (the SAML profile's reader) and `samael` (SAML
  signatures, on xmlsec1 and OpenSSL: the only OpenSSL in WeldID, which cargo-deny
  allows through samael alone). cargo-deny, a daily cargo-audit and Renovate keep them
  current (rule 18).
- **Not built yet.** Most of this document describes the design. Until the
  tests in docs/rules.md exist, a rule is a decision, not a guarantee.
