-- Social sign-in (federation). See ARCHITECTURE.md ("Federation") and the
-- contract in crates/weldid-federation/src/lib.rs.

-- An outside identity linked to a user. The key is the provider's own id of
-- the person (`provider_id`, the provider's `iss`, `sub`), never the email:
-- `email` is only what the provider said last, for the account page.
create table federated_identities (
    id               text primary key,                   -- fid_…
    issuer           text not null check (issuer in ('platform', 'staff')),
    user_id          text not null references users (id),
    provider_id      text not null,                      -- google | microsoft | apple
    provider_issuer  text not null,                      -- the ID token's `iss` (Microsoft: names the tenant)
    subject          text not null,                      -- the ID token's `sub`
    email            text,
    created_at       timestamptz not null default now(),
    last_used_at     timestamptz
);
create unique index federated_identities_subject
    on federated_identities (issuer, provider_id, provider_issuer, subject);
create index federated_identities_user on federated_identities (issuer, user_id);

-- One row per started outside sign-in. Nothing in the browser but the
-- session cookie and the binding cookie (`__Host-weldid_fed`): the state
-- itself, the PKCE verifier and the nonce never leave the server, and the
-- verified identity stays here too (GHSA-jh3m-cr2x-qp88).
--
-- Life of a row: started (`begin`), consumed once by its callback (the
-- `consumed_at` update is the first thing the callback does, so a state
-- works once, whatever happens next), then, when the identity has to wait
-- for a later request, completed with the sealed identity and what it waits
-- for (`awaiting`), and used once by that request (`used_at`):
--
-- - `finish`: Apple's `form_post` callback (a cross-site POST without the
--   session cookie) stored it; the same-site GET of `P/federation/apple/finish`
--   that carries the session cookie uses it.
-- - `link`: an account with the identity's (verified) email exists; the
--   person signs in to that account (`link_user_id`) in this session, and
--   the identity is linked once that sign-in is complete.
-- - `verify`: an unverified email; the code emailed to it creates the
--   account and links the identity.
--
-- After the callback, `expires_at` bounds the stored identity (10 minutes
-- from the callback).
create table federation_states (
    id               text primary key,                   -- fst_…
    issuer           text not null check (issuer in ('platform', 'staff')),
    state_hash       bytea not null unique,              -- SHA-256 of the `state` sent to the provider
    session_id       text not null references sessions (id) on delete cascade,
    binding_hash     bytea not null,                     -- SHA-256 of the binding cookie
    provider_id      text not null,
    purpose          text not null check (purpose in ('sign_in', 'link')),
    auth_request_id  text references auth_requests (id) on delete set null,
    link_user_id     text references users (id),         -- link: the signed-in user; sign_in: the account offered
    pending_sealed   bytea not null,                     -- PendingAuthorization, AAD weldid:federation-state:{id}
    identity_sealed  bytea,                              -- FederatedIdentity, AAD weldid:federation-identity:{id}
    awaiting         text check (awaiting in ('finish', 'link', 'verify')),
    created_at       timestamptz not null default now(),
    expires_at       timestamptz not null,
    consumed_at      timestamptz,
    completed_at     timestamptz,
    used_at          timestamptz,
    check (purpose = 'sign_in' or link_user_id is not null),
    check ((identity_sealed is null) = (awaiting is null) and (awaiting is null) = (completed_at is null))
);
create index federation_states_session on federation_states (session_id);
create index federation_states_expiry on federation_states (expires_at);
