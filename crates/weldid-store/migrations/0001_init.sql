-- WeldID initial schema. See ARCHITECTURE.md ("Data model").
-- Every table carries `issuer`; every query filters on it.
-- Indexes on foreign-key columns keep the cascades of the purge job cheap.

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
    metadata            jsonb not null default '{}' check (jsonb_typeof(metadata) = 'object'),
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
    factors             jsonb not null default '[]' check (jsonb_typeof(factors) = 'array'), -- [{ "kind": "...", "at": "rfc3339" }]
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
    issuer                text not null check (issuer in ('platform', 'staff')),
    session_id            text not null references sessions (id) on delete cascade,
    client_id             text not null,
    redirect_uri          text not null,
    scope                 text not null,
    state                 text,
    nonce                 text,
    code_challenge        text not null,
    prompt                text,
    max_age               integer check (max_age >= 0),
    login_hint            text,
    ui_locales            text,
    acr_values            text,
    created_at            timestamptz not null default now(),
    expires_at            timestamptz not null,
    completed_at          timestamptz
);
create index auth_requests_session on auth_requests (session_id);
create index auth_requests_expiry on auth_requests (expires_at);

create table flows (
    id                text primary key,                  -- flw_…
    issuer            text not null check (issuer in ('platform', 'staff')),
    session_id        text not null references sessions (id) on delete cascade,
    kind              text not null check (kind in ('sign_in', 'sign_up', 'reset_password', 'verify_email', 'change_email')),
    auth_request_id   text references auth_requests (id) on delete set null,
    email_normalized  text,
    user_id           text references users (id),
    data              jsonb not null default '{}' check (jsonb_typeof(data) = 'object'),
    created_at        timestamptz not null default now(),
    expires_at        timestamptz not null,
    consumed_at       timestamptz
);
create index flows_session on flows (session_id);
create index flows_auth_request on flows (auth_request_id) where auth_request_id is not null;
create index flows_expiry on flows (expires_at);

create table codes (
    id            text primary key,                      -- cod_…
    issuer        text not null check (issuer in ('platform', 'staff')),
    flow_id       text not null references flows (id) on delete cascade,
    purpose       text not null,
    code_hash     bytea not null,
    attempts      integer not null default 0 check (attempts >= 0),
    max_attempts  integer not null default 5 check (max_attempts > 0),
    created_at    timestamptz not null default now(),
    expires_at    timestamptz not null,
    consumed_at   timestamptz
);
create index codes_flow on codes (flow_id);
-- At most one usable code per flow and purpose: sending a new code replaces
-- the old one.
create unique index codes_one_active on codes (flow_id, purpose) where consumed_at is null;
create index codes_expiry on codes (expires_at);

create table authorization_codes (
    code_hash       bytea primary key,
    issuer          text not null check (issuer in ('platform', 'staff')),
    client_id       text not null,
    redirect_uri    text not null,
    user_id         text not null references users (id),
    session_id      text not null references sessions (id) on delete cascade,
    scope           text not null,
    nonce           text,
    code_challenge  text not null,
    auth_time       timestamptz not null,
    amr             jsonb not null check (jsonb_typeof(amr) = 'array'),
    acr             text,
    created_at      timestamptz not null default now(),
    expires_at      timestamptz not null,
    consumed_at     timestamptz
);
create index authorization_codes_session on authorization_codes (session_id);
create index authorization_codes_expiry on authorization_codes (expires_at);

create table refresh_tokens (
    id               text primary key,                   -- rt_…
    token_hash       bytea not null unique,
    family_id        text not null,                      -- rtf_…
    issuer           text not null check (issuer in ('platform', 'staff')),
    client_id        text not null,
    user_id          text not null references users (id),
    session_id       text references sessions (id) on delete set null,
    authorization_code_hash bytea,                       -- the code that started the family
    scope            text not null,
    auth_time        timestamptz not null,
    amr              jsonb not null check (jsonb_typeof(amr) = 'array'),
    acr              text,
    created_at       timestamptz not null default now(),
    expires_at       timestamptz not null,               -- absolute, inherited by the whole family
    idle_expires_at  timestamptz not null,
    rotated_at       timestamptz,
    revoked_at       timestamptz
);
create index refresh_tokens_family on refresh_tokens (family_id);
create index refresh_tokens_user on refresh_tokens (user_id) where revoked_at is null;
-- Not partial: deleting a session sets session_id to null on every token.
create index refresh_tokens_session on refresh_tokens (session_id);
create index refresh_tokens_code on refresh_tokens (authorization_code_hash) where authorization_code_hash is not null;
create index refresh_tokens_expiry on refresh_tokens (expires_at);

create table signing_keys (
    kid             text primary key,                    -- key_…
    issuer          text not null check (issuer in ('platform', 'staff')),
    alg             text not null,
    public_jwk      jsonb not null,
    private_sealed  bytea not null,
    created_at      timestamptz not null default now(),
    activates_at    timestamptz not null,
    retires_at      timestamptz not null,
    expires_at      timestamptz not null,
    check (activates_at < retires_at and retires_at <= expires_at)
);
create index signing_keys_issuer on signing_keys (issuer, activates_at);

-- private_key_jwt assertion ids, to refuse replays until they expire.
create table client_assertions (
    issuer      text not null check (issuer in ('platform', 'staff')),
    client_id   text not null,
    jti         text not null,
    expires_at  timestamptz not null,
    primary key (issuer, client_id, jti)
);
create index client_assertions_expiry on client_assertions (expires_at);

create table audit_events (
    id          bigserial primary key,
    at          timestamptz not null default now(),
    issuer      text not null check (issuer in ('platform', 'staff')),
    kind        text not null,
    user_id     text,
    session_id  text,
    client_id   text,
    ip          text,
    user_agent  text,
    data        jsonb not null default '{}'
);
create index audit_events_user on audit_events (issuer, user_id, at desc);
create index audit_events_at on audit_events (issuer, at);

-- Append-only: UPDATE and TRUNCATE are refused, and DELETE only passes in a
-- transaction that set `weldid.audit_retention` to `on` (the retention job,
-- `Store::purge_audit_events`). A guard against mistakes, not a privilege
-- boundary: anyone who can run SQL can set the variable.
create function weldid_audit_append_only() returns trigger language plpgsql as $$
begin
    if tg_op = 'DELETE' and current_setting('weldid.audit_retention', true) = 'on' then
        return null;
    end if;
    raise exception 'audit_events is append-only (% refused)', tg_op;
end
$$;
create trigger audit_events_append_only before update or delete or truncate on audit_events
    for each statement execute function weldid_audit_append_only();

-- The admin event feed, read with `id > after` in pages. With a plain
-- bigserial, a transaction that took id 10 can commit after one that took
-- id 11, and a reader that already saw 11 would skip 10 for good. So the id
-- is assigned by a trigger under a transaction-level advisory lock: the
-- next writer waits until the previous one commits or rolls back, and ids
-- become visible in increasing order. Append the outbox event last in a
-- transaction, so the lock is held briefly.
create sequence outbox_events_id_seq;
create table outbox_events (
    id       bigint primary key,                         -- set by outbox_events_assign_id
    at       timestamptz not null default now(),
    issuer   text not null check (issuer in ('platform', 'staff')),
    kind     text not null,
    user_id  text,
    data     jsonb not null default '{}'
);
alter sequence outbox_events_id_seq owned by outbox_events.id;
create index outbox_events_issuer on outbox_events (issuer, id);

create function weldid_outbox_assign_id() returns trigger language plpgsql as $$
begin
    perform pg_advisory_xact_lock(7765646964);           -- any constant; only this trigger takes it
    new.id := nextval('outbox_events_id_seq');
    return new;
end
$$;
create trigger outbox_events_assign_id before insert on outbox_events
    for each row execute function weldid_outbox_assign_id();
