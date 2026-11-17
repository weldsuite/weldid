-- A second use of an authorization code (rule 8) is marked on the code: the
-- access tokens its client got in that session up to then stop working at
-- userinfo. Consumed codes are kept for a day (maintenance), longer than any
-- access token lives (at most 60 minutes).
alter table authorization_codes add column reused_at timestamptz;
create index authorization_codes_reused on authorization_codes (session_id, client_id)
    where reused_at is not null;
