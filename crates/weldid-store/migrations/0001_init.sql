-- WeldID initial schema. See ARCHITECTURE.md ("Data model").
-- Every table carries `issuer`; every query filters on it.

create table users (
    id                  text primary key,
    issuer              text not null check (issuer in ('platform', 'staff')),
    email               text not null,
    email_normalized    text not null,
    email_verified_at   timestamptz,
    name                text not null default '',
    given_name          text,
    family_name         text,
    picture_url         text,
    locale              text,
    status              text not null default 'active' check (status in ('active', 'disabled', 'deleted')),
    password_hash       text,
    password_changed_at timestamptz,
    metadata            jsonb not null default '{}',
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    deleted_at          timestamptz
);
create unique index users_issuer_email on users (issuer, email_normalized) where deleted_at is null;

create table sessions (
    id                  text primary key,               -- ses_…, the `sid` claim
    issuer              text not null check (issuer in ('platform', 'staff')),
    token_hash          bytea not null unique,          -- SHA-256 of the cookie token
    csrf_token          text not null,
    user_id             text references users (id),
    factors             jsonb not null default '[]',    -- [{ "kind": "...", "at": "rfc3339" }]
    auth_time           timestamptz,
    created_at          timestamptz not null default now(),
    last_seen_at        timestamptz not null default now(),
    idle_expires_at     timestamptz not null,
    absolute_expires_at timestamptz not null,
    revoked_at          timestamptz,
    ip                  text,
    user_agent          text
);
create index sessions_user on sessions (user_id) where revoked_at is null;
create index sessions_expiry on sessions (absolute_expires_at);

create table auth_requests (
    id                    text primary key,             -- ar_…
    issuer                text not null,
    session_id            text not null references sessions (id) on delete cascade,
    client_id             text not null,
    redirect_uri          text not null,
    scope                 text not null,
    state                 text,
    nonce                 text,
    code_challenge        text not null,
    prompt                text,
    max_age               integer,
    login_hint            text,
    ui_locales            text,
    acr_values            text,
    created_at            timestamptz not null default now(),
    expires_at            timestamptz not null,
    completed_at          timestamptz
);
create index auth_requests_expiry on auth_requests (expires_at);

create table flows (
    id                text primary key,                  -- flw_…
    issuer            text not null,
    session_id        text not null references sessions (id) on delete cascade,
    kind              text not null check (kind in ('sign_in', 'sign_up', 'reset_password', 'verify_email', 'change_email')),
    auth_request_id   text references auth_requests (id) on delete set null,
    email_normalized  text,
    user_id           text references users (id),
    data              jsonb not null default '{}',
    created_at        timestamptz not null default now(),
    expires_at        timestamptz not null,
    consumed_at       timestamptz
);
create index flows_expiry on flows (expires_at);

create table codes (
    id            text primary key,                      -- cod_…
    issuer        text not null,
    flow_id       text not null references flows (id) on delete cascade,
    purpose       text not null,
    code_hash     bytea not null,
    attempts      integer not null default 0,
    max_attempts  integer not null default 5,
    created_at    timestamptz not null default now(),
    expires_at    timestamptz not null,
    consumed_at   timestamptz
);
create index codes_flow on codes (flow_id);

create table authorization_codes (
    code_hash       bytea primary key,
    issuer          text not null,
    client_id       text not null,
    redirect_uri    text not null,
    user_id         text not null references users (id),
    session_id      text not null references sessions (id) on delete cascade,
    scope           text not null,
    nonce           text,
    code_challenge  text not null,
    auth_time       timestamptz not null,
    amr             jsonb not null,
    acr             text,
    created_at      timestamptz not null default now(),
    expires_at      timestamptz not null,
    consumed_at     timestamptz
);

create table refresh_tokens (
    id               text primary key,                   -- rt_…
    token_hash       bytea not null unique,
    family_id        text not null,                      -- rtf_…
    issuer           text not null,
    client_id        text not null,
    user_id          text not null references users (id),
    session_id       text references sessions (id) on delete set null,
    authorization_code_hash bytea,                       -- the code that started the family
    scope            text not null,
    auth_time        timestamptz not null,
    amr              jsonb not null,
    acr              text,
    created_at       timestamptz not null default now(),
    expires_at       timestamptz not null,               -- absolute, inherited by the whole family
    idle_expires_at  timestamptz not null,
    rotated_at       timestamptz,
    revoked_at       timestamptz
);
create index refresh_tokens_family on refresh_tokens (family_id);
create index refresh_tokens_user on refresh_tokens (user_id) where revoked_at is null;
create index refresh_tokens_session on refresh_tokens (session_id) where revoked_at is null;

create table signing_keys (
    kid             text primary key,                    -- key_…
    issuer          text not null,
    alg             text not null,
    public_jwk      jsonb not null,
    private_sealed  bytea not null,
    created_at      timestamptz not null default now(),
    activates_at    timestamptz not null,
    retires_at      timestamptz not null,
    expires_at      timestamptz not null
);
create index signing_keys_issuer on signing_keys (issuer, activates_at);

-- private_key_jwt assertion ids, to refuse replays until they expire.
create table client_assertions (
    issuer      text not null,
    client_id   text not null,
    jti         text not null,
    expires_at  timestamptz not null,
    primary key (issuer, client_id, jti)
);

create table audit_events (
    id          bigserial primary key,
    at          timestamptz not null default now(),
    issuer      text not null,
    kind        text not null,
    user_id     text,
    session_id  text,
    client_id   text,
    ip          text,
    user_agent  text,
    data        jsonb not null default '{}'
);
create index audit_events_user on audit_events (user_id, at desc);

create function weldid_forbid_update() returns trigger language plpgsql as $$
begin
    raise exception 'audit_events is append-only';
end
$$;
create trigger audit_events_append_only before update on audit_events
    for each row execute function weldid_forbid_update();

create table outbox_events (
    id       bigserial primary key,
    at       timestamptz not null default now(),
    issuer   text not null,
    kind     text not null,
    user_id  text,
    data     jsonb not null default '{}'
);
