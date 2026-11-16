-- Phase 4: clients WeldID learns at runtime, and what people allowed the
-- clients that aren't first-party. See ARCHITECTURE.md ("Registered
-- clients", "Consent").

-- A client registered through RFC 7591 (`P/register`). Platform issuer
-- only: the staff issuer never takes registered clients. Always public
-- (PKCE, no secret), the code and refresh grants only, never first-party;
-- what it may ask for is the registration's allow-list at most. Deleted
-- when nobody used it for `registration.platform.unused_days` (the purge
-- job), with the grants people gave it.
create table registered_clients (
    id                text primary key,                   -- dcr_…, the client_id
    issuer            text not null check (issuer = 'platform'),
    client_name       text not null,
    redirect_uris     jsonb not null check (jsonb_typeof(redirect_uris) = 'array'),
    grant_types       jsonb not null check (jsonb_typeof(grant_types) = 'array'),
    scope             text not null,                      -- space-separated
    application_type  text not null check (application_type in ('web', 'native')),
    id_token_alg      text not null check (id_token_alg in ('RS256', 'ES256')),
    -- Stored and echoed in the registration response; never fetched, never shown.
    client_uri        text,
    logo_uri          text,
    policy_uri        text,
    tos_uri           text,
    software_id       text,
    software_version  text,
    created_at        timestamptz not null default now(),
    last_used_at      timestamptz
);
create index registered_clients_unused on registered_clients (issuer, (coalesce(last_used_at, created_at)));

-- What a person allowed a client that isn't first-party (a registered
-- client, a client ID metadata document, or a config client with
-- `first_party = false`): one row per user and client, holding every scope
-- allowed so far. A wider scope set asks again; revoking deletes the row
-- and revokes the client's refresh tokens of that user.
create table client_grants (
    id             text primary key,                      -- grt_…
    issuer         text not null check (issuer in ('platform', 'staff')),
    user_id        text not null references users (id),
    client_id      text not null,                         -- a config id, a dcr_… id or a metadata document URL
    client_name    text not null,                         -- as shown when it was allowed
    redirect_host  text not null,                         -- where it sent the person back to, as shown
    scope          text not null,                         -- space-separated, sorted
    created_at     timestamptz not null default now(),    -- first allowed
    updated_at     timestamptz not null default now(),    -- last allowed
    last_used_at   timestamptz                            -- last code issued or refresh
);
create unique index client_grants_user_client on client_grants (issuer, user_id, client_id);
create index client_grants_client on client_grants (issuer, client_id);
