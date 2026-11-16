-- Settings of the install itself, written by the server, not by operators.
-- The one table without `issuer`: what it holds belongs to the whole install
-- (both issuers share one passkey RP ID, for example).
--
-- `passkeys.rp_id`: the WebAuthn relying party id recorded at first start.
-- Passkeys are bound to it, so the server refuses to start when the config
-- names another one (see ARCHITECTURE.md, "Instance settings").

create table instance_settings (
    key         text primary key,
    value       text not null,
    created_at  timestamptz not null default now()
);
