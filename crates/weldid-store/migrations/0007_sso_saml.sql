-- Phase 5b: enterprise SSO over SAML 2.0, next to OpenID Connect. See
-- ARCHITECTURE.md ("Enterprise SSO") and rule 7 of docs/rules.md.
--
-- A SAML connection keeps what WeldID takes from its IdP's metadata: the
-- entity id (the exact Issuer of its assertions), the single sign-on URL of
-- the HTTP-Redirect binding, and the certificates (DER) whose keys may sign
-- its assertions. Where the metadata came from, when it was a URL, so an
-- admin can fetch it again. WeldID's side (its entity id and ACS URL) is
-- derived from `public_url` and the connection id, never stored.

alter table sso_connections drop constraint sso_connections_protocol_check;
alter table sso_connections
    add constraint sso_connections_protocol_check check (protocol in ('oidc', 'saml'));

alter table sso_connections
    add column saml_idp_entity_id text,
    add column saml_sso_url       text,
    add column saml_certificates  bytea[],
    add column saml_metadata_url  text,
    add constraint sso_connections_saml check (
        protocol <> 'saml' or (
            saml_idp_entity_id is not null
            and saml_sso_url is not null
            and cardinality(saml_certificates) between 1 and 5
            and oidc_issuer is null
            and client_id is null
            and client_secret_sealed is null
        )
    ),
    add constraint sso_connections_oidc_has_no_saml check (
        protocol <> 'oidc' or (
            saml_idp_entity_id is null
            and saml_sso_url is null
            and saml_certificates is null
            and saml_metadata_url is null
        )
    );

-- The SAML replay cache: an assertion's ID is used once per connection,
-- until it could no longer pass the time rules anyway (`expires_at`). The
-- insert is the check: of two uses at once, exactly one wins.
create table saml_assertion_uses (
    issuer         text not null check (issuer = 'platform'),
    connection_id  text not null references sso_connections (id) on delete cascade,
    assertion_id   text not null,
    used_at        timestamptz not null,
    expires_at     timestamptz not null,
    primary key (connection_id, assertion_id)
);
create index saml_assertion_uses_expiry on saml_assertion_uses (expires_at);
