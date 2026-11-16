-- Second factors (phase 2): authenticator apps (TOTP), passkeys (WebAuthn),
-- recovery codes, and passkey ceremonies in progress. See ARCHITECTURE.md
-- ("Second factors"). Every table carries `issuer`; every query filters on
-- it. Rows are only ever reached through the signed-in user of a session
-- (or, for a passkey sign-in, the credential id the authenticator returns).

-- An authenticator app. A row starts as a setup in progress, bound to the
-- session that started it (`setup_session_id`, `setup_expires_at`); a code
-- from the app confirms it. A user has at most one confirmed app.
create table totp_credentials (
    id                text primary key,                  -- otp_…
    issuer            text not null check (issuer in ('platform', 'staff')),
    user_id           text not null references users (id),
    -- The 160-bit secret, sealed with the master key (AES-256-GCM, AAD
    -- `weldid:totp:{issuer}:{user_id}:{id}`): a row copied to another user
    -- or credential fails to open.
    secret_sealed     bytea not null,
    created_at        timestamptz not null,
    confirmed_at      timestamptz,
    setup_session_id  text references sessions (id) on delete cascade,
    setup_expires_at  timestamptz,
    -- The highest time step accepted: a step at or below it is a replay.
    last_used_step    bigint check (last_used_step >= 0),
    last_used_at      timestamptz,
    check (confirmed_at is not null or (setup_session_id is not null and setup_expires_at is not null))
);
create unique index totp_credentials_one_per_user on totp_credentials (issuer, user_id) where confirmed_at is not null;
create index totp_credentials_user on totp_credentials (user_id);
create index totp_credentials_setup_session on totp_credentials (setup_session_id) where setup_session_id is not null;

-- A passkey or security key (WebAuthn, with user verification). The public
-- key, counter and flags live in `passkey` (webauthn-rs `Passkey`, JSON);
-- the columns beside it are what queries need.
create table webauthn_credentials (
    id               text primary key,                   -- pk_…
    issuer           text not null check (issuer in ('platform', 'staff')),
    user_id          text not null references users (id),
    credential_id    bytea not null,                     -- the authenticator's credential id
    user_handle      bytea not null check (length(user_handle) = 16), -- WebAuthn user.id, one per user
    passkey          jsonb not null check (jsonb_typeof(passkey) = 'object'),
    name             text not null check (length(name) between 1 and 64),
    sign_count       bigint not null default 0 check (sign_count >= 0),
    backup_eligible  boolean not null default false,
    backup_state     boolean not null default false,
    created_at       timestamptz not null,
    last_used_at     timestamptz
);
create unique index webauthn_credentials_credential on webauthn_credentials (issuer, credential_id);
create index webauthn_credentials_user on webauthn_credentials (user_id);

-- Recovery codes: one set of ten per user, each usable once. Only a keyed
-- HMAC (RecoveryCodeHasher, bound to the user) is stored.
create table recovery_codes (
    id          text primary key,                        -- rc_…
    issuer      text not null check (issuer in ('platform', 'staff')),
    user_id     text not null references users (id),
    code_hash   bytea not null,
    created_at  timestamptz not null,
    used_at     timestamptz
);
create unique index recovery_codes_hash on recovery_codes (issuer, user_id, code_hash);
create index recovery_codes_user on recovery_codes (user_id);

-- A WebAuthn ceremony between its options and its result: the challenge
-- state (webauthn-rs, JSON) sealed with the master key (AAD
-- `weldid:passkey-ceremony:{issuer}:{id}:{session_id}:{purpose}`), bound to
-- the session, single use (taken with `delete … returning`), 5 minutes. One
-- per session and purpose: a new one replaces the old.
create table passkey_ceremonies (
    id            text primary key,                      -- cer_…
    issuer        text not null check (issuer in ('platform', 'staff')),
    session_id    text not null references sessions (id) on delete cascade,
    user_id       text references users (id),            -- null for a passkey sign-in (who is unknown yet)
    purpose       text not null check (purpose in ('register', 'authenticate', 'sign_in')),
    state_sealed  bytea not null,
    created_at    timestamptz not null,
    expires_at    timestamptz not null
);
create unique index passkey_ceremonies_session_purpose on passkey_ceremonies (session_id, purpose);
create index passkey_ceremonies_expiry on passkey_ceremonies (expires_at);
