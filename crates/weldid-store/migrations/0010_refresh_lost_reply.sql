-- A retry after a lost reply (rule 8): when the reply to a refresh never
-- reaches the app, the old refresh token is all it has. The old token may be
-- presented again for a while, only as long as no token issued for it was
-- ever used. See ARCHITECTURE.md (the token endpoint). Additive only.
--
-- - predecessor_id: the token this one was issued for; null for the first of
--   a family and for tokens from before this migration (whose predecessor
--   then gets no retry). No foreign key: the purge deletes a rotated token
--   before the one that replaced it.
-- - superseded_at: a retry replaced this token before anyone used it. It is
--   revoked at the same moment, so everything that reads revoked_at refuses
--   it; this column says that its family lives on.
alter table refresh_tokens
    add column predecessor_id text,
    add column superseded_at timestamptz,
    add constraint refresh_tokens_superseded_is_revoked check (
        superseded_at is null or revoked_at is not null);
