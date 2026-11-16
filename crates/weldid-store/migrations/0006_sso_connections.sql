-- Phase 5a: enterprise SSO over OpenID Connect. See ARCHITECTURE.md
-- ("Enterprise SSO"). Platform issuer only: the staff issuer has no SSO.
--
-- A connection belongs to one workspace of WeldSuite (`tenant_ref`, its
-- `workspaces.id`, opaque to WeldID) and serves one or more email domains,
-- each proven by a DNS TXT record before anything is routed to the
-- connection's identity provider or linked through it. People who sign in
-- through it get a linked identity in `federated_identities` with
-- `provider_id` = the connection id.

create table sso_connections (
    id                    text primary key,                      -- ssc_…
    issuer                text not null check (issuer = 'platform'),
    tenant_ref            text not null,                         -- WeldSuite's workspaces.id
    protocol              text not null check (protocol in ('oidc')),   -- 'saml' later
    display_name          text not null,                         -- "Continue with {display_name}"
    -- OpenID Connect: the IdP's issuer (discovery and the exact `iss`), and
    -- WeldID's client there. The secret is sealed with the master key, AAD
    -- weldid:sso-client-secret:{id}; never returned by the admin API.
    oidc_issuer           text,
    client_id             text,
    client_secret_sealed  bytea,
    scopes                text not null default '',              -- extra scopes, space-separated
    -- The IdP's emails count as verified without its `email_verified`
    -- (Entra ID sends none). The domain rule applies either way.
    trust_emails          boolean not null default false,
    enabled               boolean not null default false,
    -- Addresses of its verified domains sign in through the IdP only.
    enforce_sso           boolean not null default false,
    created_at            timestamptz not null default now(),
    updated_at            timestamptz not null default now(),
    check (protocol <> 'oidc' or (oidc_issuer is not null and client_id is not null))
);
create index sso_connections_tenant on sso_connections (issuer, tenant_ref);

-- An email domain a connection serves, and the proof of it: a TXT record
-- `_weldsuite-sso.{domain}` = `weldsuite-sso-verification={token}`, checked
-- by WeldID on request and again by the jobs loop.
--
-- - `pending`: added, not proven yet. Anyone may add a domain as pending.
-- - `verified`: the record was found. At most one connection, across every
--   workspace, holds a domain verified (`sso_domains_verified`).
-- - `suspended`: a verified domain whose record has been missing for the
--   grace period; nothing routes to it, and another connection may verify
--   the domain. Finding the record again verifies it again, unless another
--   connection holds it by then.
create table sso_domains (
    id              text primary key,                            -- ssd_…
    issuer          text not null check (issuer = 'platform'),
    connection_id   text not null references sso_connections (id) on delete cascade,
    domain          text not null,                               -- lowercase ASCII (xn-- for IDN)
    token           text not null,                               -- 32 hex; public (it is in the DNS)
    status          text not null check (status in ('pending', 'verified', 'suspended')),
    -- The outcome of the last check: found | missing | mismatch | lookup_failed.
    last_check      text check (last_check in ('found', 'missing', 'mismatch', 'lookup_failed')),
    checked_at      timestamptz,
    verified_at     timestamptz,
    -- A verified domain's record went missing at this time (cleared when it
    -- is found again); after the grace period the domain is suspended.
    failing_since   timestamptz,
    next_check_at   timestamptz not null,
    created_at      timestamptz not null default now(),
    constraint sso_domains_connection_domain unique (connection_id, domain)
);
create unique index sso_domains_verified on sso_domains (issuer, domain) where status = 'verified';
create index sso_domains_due on sso_domains (issuer, next_check_at);
