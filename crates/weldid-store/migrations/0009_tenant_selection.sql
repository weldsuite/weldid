-- Tenant selection: an authorization request for a resource (RFC 8707: an
-- MCP client and WeldSuite's MCP server) asks which tenant (workspace) the
-- grant is for, on the relying party's page. See ARCHITECTURE.md ("Tenant
-- selection"). WeldID never interprets the tenant: `tenant_ref` is opaque,
-- 1 to 64 of [A-Za-z0-9_-], as on SSO connections. Additive only.

-- The resource the authorization request was accepted for (as sent), and
-- the step's state:
-- - a challenge: the SHA-256 of a one-time value the browser carried to the
--   selection page (never the value), until when it works, and the user it
--   was made for (the session's user then);
-- - the decision the relying party recorded through the admin API with
--   that challenge: `allow` with a tenant, or `deny`.
alter table auth_requests
    add column resource text,
    add column tenant_challenge_hash bytea,
    add column tenant_challenge_expires_at timestamptz,
    add column tenant_user_id text,
    add column tenant_decision text check (tenant_decision in ('allow', 'deny')),
    add column tenant_ref text check (tenant_ref ~ '^[A-Za-z0-9_-]{1,64}$'),
    add column tenant_decided_at timestamptz,
    add constraint auth_requests_tenant_ref_of_allow check (
        case tenant_decision when 'allow' then tenant_ref is not null else tenant_ref is null end),
    add constraint auth_requests_tenant_challenge_expiry check (
        (tenant_challenge_hash is null) = (tenant_challenge_expires_at is null)),
    -- The staff issuer takes no resource, so it never has the step.
    add constraint auth_requests_tenant_platform_only check (
        issuer = 'platform' or (tenant_challenge_hash is null and tenant_decision is null));
create unique index auth_requests_tenant_challenge on auth_requests (tenant_challenge_hash)
    where tenant_challenge_hash is not null;

-- The tenant a code was issued for, carried to the refresh tokens it starts
-- (every token of a family has its first token's) and into the `tenant`
-- claim of every access token of the grant.
alter table authorization_codes
    add column tenant_ref text check (tenant_ref ~ '^[A-Za-z0-9_-]{1,64}$');
alter table refresh_tokens
    add column tenant_ref text check (tenant_ref ~ '^[A-Za-z0-9_-]{1,64}$');
